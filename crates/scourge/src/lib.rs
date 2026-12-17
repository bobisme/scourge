//! Shared CLI parsing, dispatch and output.

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fmt::Write as _,
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::{
    ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum, error::ErrorKind,
};
use scourge_core::{
    ids::EngagementId,
    response::{Context, exit_table},
    wire::{self, ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{self, Authority, WorkspaceError},
};

mod entry;
pub use entry::EntryArgs;
use entry::ORIENTATION;

mod boundary;
mod broker;
mod bundle;
mod coverage;
mod demo;
mod doctor;
mod engagement_check;
mod engagement_close;
mod engagement_draft;
mod engagement_stop;
mod finding;
mod handoff;
mod lead;
mod managed_guide;
mod map;
mod next;
mod operator;
pub mod qualification;
mod read;
mod relay;
mod repair;
mod report;
mod retest;
mod run;
mod verify;
mod work;
mod workers;
pub use broker::{SOCKET_ENV as BROKER_SOCKET_ENV, client as broker_client};
pub use demo::run_fixture_child_if_requested;
pub use read::{BoundReads, Depth, ListArgs, ObjectId, dispatch_read, dispatch_read_at};

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Format {
    Text,
    Pretty,
    Json,
}

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum Command {
    /// Read the workspace status.
    #[command(visible_aliases = ["tldr", "brief", "onboard"], after_help = "Examples:\n  scourge status\n  scourge status --format json\n  scourge status --details setup")]
    Status(EntryArgs),
    /// Inspect an explicit ID in the selected engagement.
    #[command(
        after_help = "Examples:\n  scourge show \"$lead_id\" --depth summary\n  scourge show \"$run_id\" --format json\n\nUse IDs returned by list or verify. Raw evidence is withheld."
    )]
    Show {
        /// A lead (L-...), finding (finding:L-...), run (R-...), record
        /// (V-...), or locally recorded Teapot flow (teapot:flow:N).
        #[arg(value_name = "ID")]
        id: Option<ObjectId>,
        /// Detail level for local metadata.
        #[arg(long, value_enum, default_value_t = Depth::Summary)]
        depth: Depth,
        /// Request a fresh derivation from retained originals.
        #[arg(long)]
        rederive: bool,
    },
    /// List a bounded page of IDs in the selected engagement.
    #[command(
        after_help = "Examples:\n  scourge list leads --limit 10\n  scourge list runs --status finalized --format json\n\nAgent workflow: follow next to advance a page, or pass a listed ID to show."
    )]
    List(ListArgs),
    /// Suggest up to three read-only actions with reasons, in a fixed order.
    #[command(
        after_help = "Examples:\n  scourge next\n  scourge next --engagement demo --format json\n\nOrder: runs with unknown effects, runs with owed cleanup, integrity problems, leads ready to verify, stalled leads, leads missing slots, findings awaiting retest or report, untested cells adjacent to a true result, then other untested cells by consequence. A lead is stalled when its latest verify runs at its current revision, since its last true or false result, reach the engagement's stall_after (3 when unset) with none valid: next names the repeated blocker (an acquisition failure's code and cause, or the oracle's reason codes) and the latest run, suggests another channel, a narrower claim with lead set, or a stop, and no longer suggests the lead for verify. A cell is adjacent when a published verify run read true on the same pair for the same resource with the other operation, or on another resource whose item read route has the same shape; next opens no evidence, so this is the run's result, not a verified finding. Other untested cells follow in a fixed consequence order: a write before a read, no login before another principal. A cell a lead already maps to, or that an operator-bound slot rules out, is not suggested. A cell's action is map, and its record field holds the lead add argv that would test it. No suggestion carries a probability. Every suggestion is a read that sends nothing. Next reads only local coordination metadata and the declaration: it opens no instrument, evidence or credential."
    )]
    Next,
    /// Print bounded continuation context for a successor agent.
    #[command(
        after_help = "Examples:\n  scourge handoff\n  scourge handoff --engagement demo --format json\n  scourge handoff --slice 2 --of 4\n\nWith --slice K --of N, hands off one worker's slice of the surface: the coverage cells of the resource classes slice K owns (a resource class is never split; the split is the same for one engagement revision and N), the authority the engagement grants, the bindings and the slice's next action. Names the target, the claim, the strongest caveat, runs with unknown effects, owed cleanup and the next action. Default bound 16 KiB; entries beyond --max-bytes are counted, not listed. Handoff reads only local coordination metadata, like next and status, and sends nothing."
    )]
    Handoff(handoff::HandoffArgs),
    /// List each coverage cell with its state and the leads and runs behind it.
    #[command(after_help = coverage::AFTER_HELP)]
    Coverage,
    /// Map the resource classes, the routes Teapot captured and the principals seen, with coverage.
    #[command(after_help = map::AFTER_HELP)]
    Map,
    /// Read the latest recorded checks for an engagement.
    #[command(
        after_help = "Examples:\n  scourge doctor\n  scourge doctor --engagement demo --format json\n\nAgent workflow: inspect the age, missing checks and recorded failures. Doctor runs no checks."
    )]
    Doctor,
    /// Print the Scourge version.
    #[command(after_help = "Examples:\n  scourge version\n  scourge version --format json")]
    Version,
    /// Create a workspace bound to an engagement declaration.
    #[command(
        after_help = "Operator command: scourge init PATH --engagement FILE [--runtime FILE]. Without --runtime the workspace has no verifier runtime: lead add and verify --plan work, live verify does not. With --runtime, Scourge checks the runtime file (every path outside the workspace, executables matching the pinned builds, one credential source per verifier session), stages the executables in the runtime home, provisions the verifier's Teapot project and evidence root there, starts the engine with the pass, and binds it. Credential values reach Teapot on standard input only. The response's host_steps holds the engine's stop command. A refused declaration or runtime file names the field in field_errors.\n\nClose other writers of AGENTS.md before installing the guide. A writer holding the old file open can still write to it after the atomic replacement."
    )]
    Init {
        path: Option<PathBuf>,
        /// Install the optional Scourge block in the workspace's AGENTS.md.
        #[arg(long)]
        managed_guide: bool,
        /// Operator runtime file (scourge.operator-runtime.v1) outside the
        /// workspace: pinned executables, pass, target origin, runtime home
        /// and credential sources. Binds a verifier runtime for an external
        /// target.
        #[arg(long, value_name = "FILE")]
        runtime: Option<PathBuf>,
    },
    /// Start a local development fixture and create a runnable tutorial workspace.
    #[command(
        after_help = "Examples:\n  scourge demo ./scourge-demo\n  scourge demo --stop ./scourge-demo\n\nAgent workflow: run the returned lead-add argv, then follow each response's next argv through verify --plan and verify."
    )]
    Demo(demo::DemoArgs),
    /// Manage engagement declarations.
    #[command(after_help = engagement_draft::PROPERTY_HELP)]
    Engagement {
        #[command(subcommand)]
        action: Option<EngagementCommand>,
    },
    /// Record or revise unverified leads.
    Lead {
        #[command(subcommand)]
        action: Option<LeadCommand>,
    },
    /// Object to a finding, withdraw an objection, or refute a lead.
    Finding {
        #[command(subcommand)]
        action: Option<finding::FindingCommand>,
    },
    /// Inspect, reconcile, cancel or dispose of one previously accepted run.
    Run {
        #[command(subcommand)]
        action: Option<run::RunCommand>,
    },
    /// Repair derived local state from its chain. Operator only.
    Repair {
        #[command(subcommand)]
        action: Option<repair::RepairCommand>,
    },
    /// Plan or execute verification of a lead.
    #[command(
        after_help = "Examples:\n  scourge verify \"$lead_id\" --plan\n\nUse a lead ID returned by lead add or list. Planning is read-only. Live verification requires complete operator runtime authority and defaults to two rounds. A verified lead's held reproduction (object key, read URL, reader and canaries, to cite in the report) is shown once, in every output format, as reproduction lines; scourge report --kind reproduction shows it again. retest FINDING --plan plans a fix comparison and retest FINDING runs it."
    )]
    Verify(verify::VerifyArgs),
    /// Plan or run a retest of a finding against its status record.
    #[command(
        after_help = "Example:\n  scourge retest \"finding:$lead_id\" --plan\n\nPlanning is read-only and sends nothing. The baseline is the finding's status record, its latest true verify record. Sequential mode, the default, is valid only while the baseline's oracle and experiment are unchanged; otherwise use --mode paired. An intermittent baseline plans its rounds against the one-sided 95% lower bound of its rate, so an unfixed target is missed with at most the engagement's retest_miss_threshold (0.05 by default). The plan prints the round count and its cost in requests. Without --plan the retest runs those rounds on the bound build and stores property_result and functional_result apart, never merged. --mode paired also re-runs the vulnerable build, which the operator binds as paired_baseline_origin in the runtime file; for a state-change claim each paired round plants, writes, reads back and cleans up on that build. A retest of an intermittent baseline runs under that baseline's profile and stores the miss probability of its rounds. A run longer than one record can cite is published as linked records that share its run ID."
    )]
    Retest(retest::RetestArgs),
    /// Write the review, reproduction or summary report for one named snapshot. Sends no traffic.
    #[command(after_help = report::AFTER_HELP)]
    Report(report::ReportArgs),
    /// Serve the broker socket for an isolated worker.
    #[command(
        after_help = "Operator command, run outside the worker boundary. The broker owns the stores and runs each forwarded command, and the verifier it starts, under this account. It prints one ready response and serves until stopped. A worker's scourge forwards every command here when SCOURGE_BROKER_SOCKET names the socket, and prints the broker's response unchanged. With --relay and --proxy it also forwards the worker's relay socket to the exploration project's proxy on loopback. scourge status --details setup prints the worker boundary for an isolated engagement; scourge never runs it.\n\nOperator commands are refused from the worker with AUTHORITY_REQUIRED and a typed advice reason, and nothing is committed or sent: init, demo, engagement add, check, draft, close and stop, repair index, run dispose, show teapot:flow:N, lead add --flow for a flow a verifier run recorded, and a disposition or rebinding of a lead with verification records. Run them directly, outside the worker boundary."
    )]
    Serve(broker::ServeArgs),
    /// Link external work items (Bones) to a slice or a finding, or list the links.
    Work {
        #[command(subcommand)]
        action: Option<work::WorkCommand>,
    },
    /// Check a reproduction bundle offline (no workspace needed), or export one.
    Bundle {
        #[command(subcommand)]
        action: Option<bundle::BundleCommand>,
    },
}

impl Default for Command {
    fn default() -> Self {
        Self::Status(EntryArgs::default())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum EngagementCommand {
    /// Select one engagement and show its binding status.
    Show,
    /// Add an explicitly named engagement to a bound workspace.
    #[command(
        after_help = "When the workspace already holds an operator-bound verifier runtime (for example the demo's), the engagement shares it if it names the same instrument project, pass and target version and only verifier sessions that runtime holds, with the operator's owner principal unchanged. Otherwise it is added without one, and verifier_runtime names the item that differs and the repair. The engagement file never supplies sockets, executables or credentials.\n\nscourge help engagement describes the property stanza: resource, read, plant (operation, id_from, fields), write, remove, readers, writers and policy."
    )]
    Add {
        file: Option<PathBuf>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Probe each principal and plant and remove each property once, naming
    /// stanzas that cannot support an oracle.
    #[command(
        after_help = "Examples:\n  scourge engagement check --plan\n\nOperator command, not on the agent's path. The effects are printed to stderr before anything is sent. Without --plan it persists a run, then sends each identity probe and each plant once through the operator's verifier runtime, and removes only objects whose creation the plant's response established. A removal answered with a 2xx other than 204 is followed by one read of the object as its owner, through the property's read route; only a 404 or 410 there completes it, and anything else leaves cleanup unknown (EFFECT_UNKNOWN). The read is never repeated.\n\nscourge help engagement describes the property stanza: resource, read, plant (operation, id_from, fields), write, remove, readers, writers and policy."
    )]
    Check(engagement_check::CheckArgs),
    /// Draft an engagement from the instrument's capture. Sends no traffic.
    #[command(after_help = format!("{}\n\n{}", engagement_draft::AFTER_HELP, engagement_draft::PROPERTY_HELP))]
    Draft(engagement_draft::DraftArgs),
    /// Stop the engagement: refuse new runs at once and request cancellation
    /// of the active one.
    #[command(after_help = engagement_stop::AFTER_HELP)]
    Stop(engagement_stop::StopArgs),
    /// Close the engagement once cleanup and unknown effects are resolved or
    /// accepted by name.
    #[command(after_help = engagement_close::AFTER_HELP)]
    Close(engagement_close::CloseArgs),
}

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum LeadCommand {
    /// Create one unverified lead in one call.
    #[command(
        after_help = entry::lead_add_after_help()
    )]
    Add(lead::LeadAddArgs),
    /// Append a lead revision.
    Set(lead::LeadSetArgs),
    /// Mark a lead withdrawn without deleting history.
    Withdraw(lead::LeadDispositionArgs),
    /// Defer a lead without deleting history.
    Defer(lead::LeadDispositionArgs),
    /// Block a lead the runtime could not test, with a reason code. Never counts as tested.
    Block(lead::LeadBlockArgs),
    /// Mark a lead as a duplicate of another lead.
    Duplicate(lead::LeadDuplicateArgs),
}

impl Command {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Show { .. } => "show",
            Self::List(_) => "list",
            Self::Doctor => "doctor",
            Self::Next => "next",
            Self::Handoff(_) => "handoff",
            Self::Coverage => "coverage",
            Self::Map => "map",
            Self::Version => "version",
            Self::Init { .. } => "init",
            Self::Demo(_) => "demo",
            Self::Engagement {
                action: Some(EngagementCommand::Add { .. }),
            } => "engagement add",
            Self::Engagement {
                action: Some(EngagementCommand::Show),
            } => "engagement show",
            Self::Engagement {
                action: Some(EngagementCommand::Check(_)),
            } => "engagement check",
            Self::Engagement {
                action: Some(EngagementCommand::Draft(_)),
            } => "engagement draft",
            Self::Engagement {
                action: Some(EngagementCommand::Stop(_)),
            } => "engagement stop",
            Self::Engagement {
                action: Some(EngagementCommand::Close(_)),
            } => "engagement close",
            Self::Engagement { action: None } => "engagement",
            Self::Lead {
                action: Some(LeadCommand::Add(_)),
            } => "lead add",
            Self::Lead {
                action: Some(LeadCommand::Set(_)),
            } => "lead set",
            Self::Lead {
                action: Some(LeadCommand::Withdraw(_)),
            } => "lead withdraw",
            Self::Lead {
                action: Some(LeadCommand::Defer(_)),
            } => "lead defer",
            Self::Lead {
                action: Some(LeadCommand::Block(_)),
            } => "lead block",
            Self::Lead {
                action: Some(LeadCommand::Duplicate(_)),
            } => "lead duplicate",
            Self::Lead { action: None } => "lead",
            Self::Finding {
                action: Some(finding::FindingCommand::Object(_)),
            } => "finding object",
            Self::Finding {
                action: Some(finding::FindingCommand::Refute(_)),
            } => "finding refute",
            Self::Finding { action: None } => "finding",
            Self::Run {
                action: Some(run::RunCommand::Show(_)),
            } => "run show",
            Self::Run {
                action: Some(run::RunCommand::Reconcile { .. }),
            } => "run reconcile",
            Self::Run {
                action: Some(run::RunCommand::Cancel { .. }),
            } => "run cancel",
            Self::Run {
                action: Some(run::RunCommand::Dispose { .. }),
            } => "run dispose",
            Self::Run {
                action: Some(run::RunCommand::Release { .. }),
            } => "run release",
            Self::Run { action: None } => "run",
            Self::Repair {
                action: Some(repair::RepairCommand::Index),
            } => "repair index",
            Self::Repair { action: None } => "repair",
            Self::Verify(_) => "verify",
            Self::Retest(_) => "retest",
            Self::Report(_) => "report",
            Self::Serve(_) => "serve",
            Self::Bundle {
                action: Some(bundle::BundleCommand::Check(_)),
            } => "bundle check",
            Self::Bundle {
                action: Some(bundle::BundleCommand::Export(_)),
            } => "bundle export",
            Self::Bundle { action: None } => "bundle",
            Self::Work {
                action: Some(work::WorkCommand::Link(_)),
            } => "work link",
            Self::Work {
                action: Some(work::WorkCommand::List),
            } => "work list",
            Self::Work {
                action: Some(work::WorkCommand::Start(_)),
            } => "work start",
            Self::Work { action: None } => "work",
        }
    }
}

/// Parsed selectors. A handler must resolve and authorize them before using
/// them as response identities or opening any dependency.
pub struct Invocation {
    pub command: Command,
    pub workspace: Option<PathBuf>,
    pub engagement: Option<EngagementId>,
    pub format: Format,
}

#[derive(Parser)]
#[command(name = "scourge", bin_name = "scourge", version, about = "Read Scourge workspace status", after_long_help = help_footer(), disable_help_flag = true, disable_help_subcommand = true)]
struct Args {
    /// Print help.
    #[arg(short, long, global = true)]
    help: bool,
    /// Output format. Defaults to FORMAT, then pretty on a terminal and text on a pipe.
    #[arg(long = "format", global = true, value_name = "FORMAT")]
    _formats: Vec<Format>,
    #[arg(long = "json", global = true, hide = true, action = clap::ArgAction::Count)]
    _json: u8,
    /// Select a workspace directory.
    #[arg(long, global = true, value_name = "PATH")]
    workspace: Option<PathBuf>,
    /// Select an engagement within the workspace.
    #[arg(long, global = true, value_name = "ID")]
    engagement: Option<EngagementId>,
    #[command(subcommand)]
    command: Option<ParsedCommand>,
}

/// Derive process-test seeds from the same Clap tree that parses the shipped
/// CLI. Braced values name fixture inputs that the process harness must
/// provide. A new command, visible alias, option or value-enum member therefore
/// enters the action-discovery test without a second command allowlist.
#[doc(hidden)]
pub fn cli_action_discovery_seeds() -> Vec<Vec<String>> {
    let command = Args::command();
    let mut seeds = BTreeSet::from([
        Vec::new(),
        vec!["--help".to_owned()],
        vec!["--version".to_owned()],
        vec!["--scourge-action-catalog-invalid".to_owned()],
    ]);
    catalog_subcommands(&command, &[], &mut seeds);
    seeds.into_iter().collect()
}

/// Every visible command path of the shipped CLI by its canonical name, in
/// declaration order, starting with the root (`[]`). The generated command
/// reference (docs/cli-reference.md) renders `scourge help PATH` for each.
#[doc(hidden)]
pub fn cli_command_paths() -> Vec<Vec<String>> {
    fn walk(command: &clap::Command, prefix: &[String], paths: &mut Vec<Vec<String>>) {
        for subcommand in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            if prefix.is_empty() && subcommand.get_name() == "help" {
                continue;
            }
            let mut path = prefix.to_vec();
            path.push(subcommand.get_name().to_owned());
            paths.push(path.clone());
            walk(subcommand, &path, paths);
        }
    }
    let mut paths = vec![Vec::new()];
    walk(&Args::command(), &[], &mut paths);
    paths
}

/// Whether the shipped CLI parses `argv` (without its program name) into a
/// command. Parsing runs no handler and opens nothing, so the documentation
/// check uses it to refuse an example that names an unbuilt command or flag
/// (INV-34).
#[doc(hidden)]
pub fn cli_argv_parses(argv: &[&str]) -> bool {
    let argv = std::iter::once("scourge").chain(argv.iter().copied());
    match Args::command().try_get_matches_from(argv) {
        Ok(mut matches) => Args::from_arg_matches_mut(&mut matches)
            .is_ok_and(|args| args.command.is_some() || args.help),
        Err(error) => error.kind() == ErrorKind::DisplayVersion,
    }
}

fn catalog_subcommands(
    command: &clap::Command,
    prefix: &[String],
    seeds: &mut BTreeSet<Vec<String>>,
) {
    for subcommand in command.get_subcommands() {
        for name in std::iter::once(subcommand.get_name()).chain(subcommand.get_visible_aliases()) {
            let mut path = prefix.to_vec();
            path.push(name.to_owned());
            catalog_variants(subcommand, &path, seeds);
            catalog_subcommands(subcommand, &path, seeds);
        }
    }
}

fn catalog_variants(command: &clap::Command, path: &[String], seeds: &mut BTreeSet<Vec<String>>) {
    seeds.insert(path.to_vec());
    for suffix in [["--help"], ["--scourge-action-catalog-invalid"]] {
        let mut seed = path.to_vec();
        seed.extend(suffix.map(str::to_owned));
        seeds.insert(seed);
    }
    for argument in command
        .get_arguments()
        .filter(|argument| !argument.is_global_set())
    {
        let prefix = if argument.is_positional() {
            Vec::new()
        } else if let Some(long) = argument.get_long() {
            vec![format!("--{long}")]
        } else if let Some(short) = argument.get_short() {
            vec![format!("-{short}")]
        } else {
            continue;
        };
        if argument.get_action().takes_values() || argument.is_positional() {
            let possible = argument.get_possible_values();
            let values = if possible.is_empty() {
                vec![format!(
                    "{{{}}}",
                    argument
                        .get_value_names()
                        .and_then(|names| names.first())
                        .map_or_else(|| argument.get_id().as_str(), |name| name.as_str())
                )]
            } else {
                possible
                    .into_iter()
                    .filter(|value| !value.is_hide_set())
                    .map(|value| value.get_name().to_owned())
                    .collect()
            };
            for value in values {
                let mut seed = path.to_vec();
                seed.extend(prefix.iter().cloned());
                seed.push(value);
                seeds.insert(seed);
            }
        } else {
            let mut seed = path.to_vec();
            seed.extend(prefix);
            seeds.insert(seed);
        }
    }
}

#[derive(Subcommand)]
enum ParsedCommand {
    #[command(flatten)]
    Dispatch(Command),
    /// Print help for Scourge or a subcommand.
    Help { path: Vec<String> },
}

fn help_footer() -> String {
    let mut help = String::from(
        "Examples:\n  scourge status\n  scourge --format json status\n  scourge version\n\n\
         Agent workflow: read status in JSON and follow the argv in next.\n\nExit codes:\n",
    );
    for (exit, code) in exit_table() {
        let label = code.map_or(
            "Completed, including reads with blockers",
            ErrorCode::as_str,
        );
        writeln!(help, "  {exit}  {label}").expect("write help to string");
    }
    help
}

/// The command an argv names, when it parses. Used for response context
/// outside the normal dispatch, such as the broker and its client.
fn command_name(argv: &[OsString]) -> Option<&'static str> {
    let mut matches = Args::command().try_get_matches_from(argv).ok()?;
    match Args::from_arg_matches_mut(&mut matches).ok()?.command? {
        ParsedCommand::Dispatch(command) => Some(command.as_str()),
        ParsedCommand::Help { .. } => None,
    }
}

/// The command a direct invocation of `argv` would dispatch to a handler.
/// `None` when it would print help or a version, or fail to parse; none of
/// those reaches a handler.
fn dispatched_command(argv: &[OsString]) -> Option<Command> {
    let mut matches = Args::command().try_get_matches_from(argv).ok()?;
    let args = Args::from_arg_matches_mut(&mut matches).ok()?;
    match args.command? {
        ParsedCommand::Dispatch(command) if !args.help => Some(command),
        _ => None,
    }
}

fn format_selection(args: &[OsString], env: Option<&OsStr>, terminal: bool) -> (Format, bool) {
    // Find presentation flags before parsing so an earlier invalid argument
    // cannot force a JSON caller to interpret a plaintext error.
    let mut explicit = None;
    let mut conflicting = false;
    let mut args = args.iter().skip(1).peekable();
    while let Some(argument) = args.next() {
        let value = match argument.to_str() {
            Some("--") => break,
            Some("--json") => Some("json"),
            Some("--format") => args
                .next_if(|value| !value.as_encoded_bytes().starts_with(b"-"))
                .and_then(|value| value.to_str()),
            Some(value) => value.strip_prefix("--format="),
            None => None,
        };
        if let Some(format) = value.and_then(|value| Format::from_str(value, false).ok()) {
            conflicting |= explicit.is_some_and(|selected| selected != format);
            if explicit != Some(Format::Json) {
                explicit = Some(format);
            }
        }
    }

    let env = env
        .and_then(OsStr::to_str)
        .and_then(|value| Format::from_str(value, false).ok());
    let default = if terminal {
        Format::Pretty
    } else {
        Format::Text
    };
    (explicit.or(env).unwrap_or(default), conflicting)
}

/// Parse, dispatch a command and publish one response. The handler runs only
/// after parsing. It returns an envelope without writing to the output streams.
pub fn run(
    argv: impl IntoIterator<Item = OsString>,
    format_env: Option<&OsStr>,
    stdout_is_terminal: bool,
    dispatch: impl FnOnce(Invocation) -> ResponseV1,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<u8> {
    let argv: Vec<_> = argv.into_iter().collect();
    let (format, conflicting) = format_selection(&argv, format_env, stdout_is_terminal);
    let response = if conflicting {
        usage_error("Select one output format.")
    } else {
        parse_and_dispatch(argv, format, dispatch)
    };

    emit_response(response, format, stdout, stderr)
}

fn parse_and_dispatch(
    argv: Vec<OsString>,
    format: Format,
    dispatch: impl FnOnce(Invocation) -> ResponseV1,
) -> ResponseV1 {
    let mut parser = Args::command().color(ColorChoice::Never);
    let args = match parser
        .try_get_matches_from_mut(argv.clone())
        .and_then(|mut matches| Args::from_arg_matches_mut(&mut matches))
    {
        Ok(args) => args,
        Err(error) => {
            // `--help` is a global flag, so a missing required argument is
            // reported before the flag is seen. Help needs no arguments.
            // Other errors (an unknown command or option) stay usage errors.
            if error.kind() == ErrorKind::MissingRequiredArgument
                && let Some(path) = requested_help_path(&parser, &argv)
            {
                return help_response(parser, path);
            }
            return match error.kind() {
                ErrorKind::DisplayVersion => version_response(),
                ErrorKind::UnknownArgument => usage_error("Unknown option."),
                ErrorKind::InvalidSubcommand => usage_error("Unknown command."),
                ErrorKind::InvalidValue | ErrorKind::ValueValidation | ErrorKind::InvalidUtf8 => {
                    usage_error("An argument has an invalid value.")
                }
                ErrorKind::MissingRequiredArgument => {
                    usage_error("A required argument is missing.")
                }
                _ => usage_error("Invalid arguments."),
            };
        }
    };
    let command = match args.command {
        Some(ParsedCommand::Help { path }) => return help_response(parser, path),
        Some(ParsedCommand::Dispatch(command)) => Some(command),
        None => None,
    };
    if args.help {
        return help_response(
            parser,
            command
                .iter()
                .flat_map(|command| command.as_str().split_whitespace()),
        );
    }
    let command = command.unwrap_or_default();
    match &command {
        Command::Version => version_response(),
        Command::Engagement { action: None } => usage_error("Choose an engagement command."),
        Command::Lead { action: None } => usage_error("Choose a lead command."),
        Command::Finding { action: None } => usage_error("Choose a finding command."),
        Command::Work { action: None } => usage_error("Choose a work command."),
        Command::Run { action: None } => usage_error("Choose a run command."),
        Command::Repair { action: None } => usage_error("Choose a repair command."),
        Command::Bundle { action: None } => usage_error("Choose a bundle command."),
        Command::Show { id: None, .. } => usage_error("Show requires an explicit ID."),
        Command::List(args) if !args.valid_status() => {
            usage_error("The status filter is invalid for this noun.")
        }
        _ => dispatch(Invocation {
            command,
            workspace: args.workspace,
            engagement: args.engagement,
            format,
        }),
    }
}

/// When argv asks for help before any `--`, the subcommand path it names.
/// Options that take a value skip that value, so `--engagement demo` never
/// selects the `demo` command.
fn requested_help_path(parser: &clap::Command, argv: &[OsString]) -> Option<Vec<String>> {
    let words: Vec<&str> = argv
        .iter()
        .skip(1)
        .map_while(|word| word.to_str())
        .take_while(|word| *word != "--")
        .collect();
    if !words.iter().any(|word| matches!(*word, "--help" | "-h")) {
        return None;
    }
    let mut current = parser;
    let mut path = Vec::new();
    let mut words = words.into_iter();
    while let Some(word) = words.next() {
        if let Some(option) = word.strip_prefix("--") {
            if option.contains('=') {
                continue;
            }
            let takes_value = current
                .get_arguments()
                .find(|arg| arg.get_long() == Some(option))
                .is_some_and(|arg| arg.get_action().takes_values());
            if takes_value {
                words.next();
            }
        } else if word.starts_with('-') {
            continue;
        } else if let Some(command) = current.find_subcommand(word) {
            path.push(command.get_name().to_owned());
            current = command;
        }
    }
    Some(path)
}

fn help_response(
    mut parser: clap::Command,
    path: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> ResponseV1 {
    parser.build();
    let mut target = &mut parser;
    let mut resolved = Vec::new();
    for name in path {
        let Some(command) = target.find_subcommand_mut(name) else {
            return usage_error("Unknown command.");
        };
        resolved.push(command.get_name().to_owned());
        target = command;
    }
    let context = Context {
        command: resolved.join(" ").parse().ok(),
        ..Context::default()
    };
    let mut response = context.success("help");
    response
        .extensions
        .insert("help".into(), target.render_long_help().to_string().into());
    response
}

fn version_response() -> ResponseV1 {
    let mut response = Context::for_command("version").success("version");
    response
        .extensions
        .insert("version".into(), env!("CARGO_PKG_VERSION").into());
    response
}

fn usage_error(message: &'static str) -> ResponseV1 {
    let context = Context::default();
    let mut response = context.failure(
        ErrorCode::UsageError,
        message,
        CommitStatus::NotCommitted,
        Effect::None,
    );
    response
        .next
        .push(context.action(ActionEffect::None, ["--help".parse().unwrap()]));
    response
}

pub(crate) fn state_root(create: bool) -> io::Result<PathBuf> {
    let path = std::env::var_os("XDG_STATE_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")))
        .ok_or_else(|| io::Error::other("state directory unavailable"))?;
    if !path.is_absolute() {
        return Err(io::Error::other("state directory must be absolute"));
    }
    if create {
        std::fs::create_dir_all(&path)?;
    }
    Ok(path)
}
fn declaration(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err(io::Error::other("declaration too large"));
    }
    Ok(bytes)
}
fn failure(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    let mut response = context.failure(code, message, CommitStatus::NotCommitted, Effect::None);
    response
        .next
        .push(context.action(ActionEffect::None, ["status".parse().unwrap()]));
    response
}
/// Replace a generic coordination message with the store file and what is
/// wrong with it when the store's files are the reason for the failure.
pub(crate) fn name_store_file(
    mut response: ResponseV1,
    error: Option<&scourge_core::store::StoreError>,
) -> ResponseV1 {
    if let Some(problem) = error.and_then(scourge_core::store::StoreError::file_problem)
        && let Ok(message) = problem.parse()
        && let Some(slot) = response.error.as_mut()
    {
        slot.message = message;
    }
    response
}

/// Append the underlying cause to a failure's generic message. The message
/// says what was being attempted; the cause says why it failed (a deadline,
/// a full disk, a busy lock), so an operator can tell a transient condition
/// from a broken record. The cause is an error's `Display`, never a path or
/// a credential.
pub(crate) fn name_cause(mut response: ResponseV1, cause: impl std::fmt::Display) -> ResponseV1 {
    if let Some(slot) = response.error.as_mut() {
        let text = format!("{} Cause: {cause}.", slot.message.as_str());
        if let Ok(message) = text.chars().take(480).collect::<String>().parse() {
            slot.message = message;
        }
    }
    response
}

fn workspace_failure(context: &Context, error: WorkspaceError) -> ResponseV1 {
    let code = error.code();
    let mut response = failure(
        context,
        code,
        match code {
            _ if matches!(error, WorkspaceError::Busy) => {
                "Another Scourge process is setting up this workspace. Retry after it finishes."
            }
            ErrorCode::EngagementRequired => "Select an engagement with --engagement.",
            ErrorCode::ObjectNotFound => "The engagement was not found.",
            ErrorCode::SchemaInvalid => "The engagement declaration is invalid.",
            ErrorCode::WorkspaceUnbound => "No valid operator binding was found.",
            ErrorCode::ConflictingRun => "The local coordination store is busy. Retry this read.",
            ErrorCode::IntegrityFailure => {
                "The bound coordination state failed an integrity check."
            }
            _ => "Workspace setup failed.",
        },
    );
    if matches!(error, WorkspaceError::Io(_))
        && let Some(error) = response.error.as_mut()
    {
        error.commit_status = CommitStatus::Unknown;
    }
    if code == ErrorCode::WorkspaceUnbound {
        response
            .extensions
            .insert("orientation".into(), ORIENTATION.into());
    }
    if let WorkspaceError::InvalidDeclaration(refusal) = &error {
        name_field(&mut response, refusal);
    }
    name_store_file(response, error.store())
}

/// Name the refused field in the error message and in `field_errors`, so an
/// operator can repair a declaration or runtime file without guessing. The
/// field path masks operator-chosen labels and the problem is fixed text.
pub(crate) fn name_field(response: &mut ResponseV1, refusal: &workspace::FieldRefusal) {
    let file = match refusal.source {
        "runtime" => "operator runtime file",
        _ => "engagement declaration",
    };
    if let Some(slot) = response.error.as_mut()
        && let Ok(message) = format!(
            "The {file} is invalid at {}: {}.",
            refusal.field, refusal.problem
        )
        .parse()
    {
        slot.message = message;
    }
    response
        .extensions
        .insert("field_errors".into(), serde_json::json!([refusal]));
}

/// Dispatch using only an operator binding for workspace authority.
pub fn dispatch(invocation: Invocation) -> ResponseV1 {
    let context = Context::for_command(invocation.command.as_str());
    if let Command::Bundle {
        action: Some(bundle::BundleCommand::Check(args)),
    } = &invocation.command
    {
        // A recipient's check: no workspace, binding or state is consulted.
        if invocation.workspace.is_some() || invocation.engagement.is_some() {
            return failure(
                &context,
                ErrorCode::UsageError,
                "bundle check takes only a bundle PATH, not --workspace or --engagement.",
            );
        }
        return bundle::check(context, args);
    }
    if let Command::Demo(args) = &invocation.command {
        if args.path.is_none() || invocation.workspace.is_some() || invocation.engagement.is_some()
        {
            return failure(
                &context,
                ErrorCode::UsageError,
                "Provide the demo workspace as a positional path.",
            );
        }
        return match state_root(false) {
            Ok(state) => demo::start(context, args, &state),
            Err(_) => workspace_failure(&context, WorkspaceError::Unbound),
        };
    }
    if let Command::Serve(args) = &invocation.command {
        if invocation.workspace.is_some() || invocation.engagement.is_some() {
            return failure(
                &context,
                ErrorCode::UsageError,
                "The broker takes no workspace or engagement selector.",
            );
        }
        return broker::serve(context, args, invocation.format);
    }
    let state = match state_root(matches!(invocation.command, Command::Init { .. })) {
        Ok(path) => path,
        Err(_) => {
            if matches!(invocation.command, Command::Status(_))
                && invocation.workspace.is_none()
                && invocation.engagement.is_none()
            {
                return entry::unbound(&context);
            }
            return workspace_failure(&context, WorkspaceError::Unbound);
        }
    };
    let cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(_) => {
            return failure(
                &context,
                ErrorCode::DependencyUnavailable,
                "Current directory unavailable.",
            );
        }
    };
    let mut added_runtime = None;
    let selected = match &invocation.command {
        Command::Init {
            path,
            managed_guide,
            runtime,
        } => {
            let Some(path) = path else {
                return failure(&context, ErrorCode::UsageError, "Provide a workspace path.");
            };
            let Some(file) = invocation.engagement.as_ref() else {
                return failure(
                    &context,
                    ErrorCode::InputRequired,
                    "Provide --engagement FILE.",
                );
            };
            let path_in = Path::new(file.as_str());
            let Some(name) = path_in
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
            else {
                return failure(
                    &context,
                    ErrorCode::UsageError,
                    "Engagement file needs a name.",
                );
            };
            let bytes = match declaration(path_in) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return failure(
                        &context,
                        ErrorCode::DependencyUnavailable,
                        "Cannot read engagement file.",
                    );
                }
            };
            if let Some(runtime) = runtime {
                return operator::init(
                    context,
                    path,
                    &state,
                    name,
                    &bytes,
                    runtime,
                    *managed_guide,
                );
            }
            if *managed_guide {
                return managed_guide::init(context, path, &state, name, &bytes);
            }
            workspace::init(path, &state, name, &bytes, Authority::default())
        }
        Command::Engagement {
            action: Some(EngagementCommand::Add { file, name }),
        } => {
            let (Some(file), Some(name)) = (file, name) else {
                return failure(
                    &context,
                    ErrorCode::UsageError,
                    "Provide a file and --name.",
                );
            };
            if let Err(error) = workspace::select(&cwd, invocation.workspace.as_deref(), &state) {
                return workspace_failure(&context, error);
            }
            let bytes = match declaration(file) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return failure(
                        &context,
                        ErrorCode::DependencyUnavailable,
                        "Cannot read engagement file.",
                    );
                }
            };
            workspace::add_engagement(&cwd, invocation.workspace.as_deref(), &state, name, &bytes)
                .map(|added| {
                    added_runtime = Some(added.runtime);
                    added.workspace
                })
        }
        _ => workspace::select(&cwd, invocation.workspace.as_deref(), &state),
    };
    let selected = match selected {
        Ok(value) => value,
        Err(WorkspaceError::Unbound)
            if matches!(invocation.command, Command::Status(_))
                && invocation.workspace.is_none()
                && invocation.engagement.is_none() =>
        {
            return entry::unbound(&context);
        }
        Err(error) => return workspace_failure(&context, error),
    };
    let mut context = context;
    context.workspace = selected.root.to_str().and_then(|s| s.parse().ok());
    if let Command::Status(args) = &invocation.command {
        return entry::bound(context, &selected, invocation.engagement.as_ref(), args);
    }
    if matches!(
        invocation.command,
        Command::Show { .. } | Command::List(_) | Command::Doctor
    ) {
        return read::dispatch_workspace(invocation, context, &selected);
    }
    if let Command::Engagement {
        action: Some(EngagementCommand::Draft(args)),
    } = &invocation.command
    {
        return engagement_draft::dispatch(
            context,
            &selected,
            invocation.engagement.as_ref(),
            args,
        );
    }
    if let Command::Repair {
        action: Some(action),
    } = &invocation.command
    {
        return repair::dispatch(context, &selected, invocation.engagement.as_ref(), action);
    }
    if let Command::Run {
        action: Some(action),
    } = &invocation.command
    {
        return run::dispatch(context, &selected, invocation.engagement.as_ref(), action);
    }
    let mut response = context.success("bound");
    response.extensions.insert(
        "engagements".into(),
        selected.engagements().collect::<Vec<_>>().into(),
    );
    if matches!(
        invocation.command,
        Command::Engagement {
            action: Some(EngagementCommand::Show)
        }
    ) {
        match selected.select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str)) {
            Ok((id, _)) => context.engagement = id.parse().ok(),
            Err(error) => return workspace_failure(&context, error),
        }
    }
    if let Command::Lead {
        action: Some(action),
    } = &invocation.command
    {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(value) => value,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return match action {
            LeadCommand::Add(args) => lead::add(context, &selected, engagement, declaration, args),
            LeadCommand::Set(args) => lead::set(context, &selected, engagement, declaration, args),
            LeadCommand::Withdraw(args) => lead::disposition(
                context,
                &selected,
                engagement,
                args,
                scourge_core::domain::LeadEventKind::Withdrawn,
                "lead-withdrawn",
            ),
            LeadCommand::Defer(args) => lead::disposition(
                context,
                &selected,
                engagement,
                args,
                scourge_core::domain::LeadEventKind::Deferred,
                "lead-deferred",
            ),
            LeadCommand::Block(args) => {
                let (args, kind) = args.clone().into_disposition();
                lead::disposition(context, &selected, engagement, &args, kind, "lead-blocked")
            }
            LeadCommand::Duplicate(args) => lead::duplicate(context, &selected, engagement, args),
        };
    }
    if let Command::Finding {
        action: Some(action),
    } = &invocation.command
    {
        return match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok((name, _)) => match name.parse() {
                Ok(engagement) => finding::dispatch(context, &selected, engagement, action),
                Err(_) => workspace_failure(&context, WorkspaceError::InvalidEngagement),
            },
            Err(error) => workspace_failure(&context, error),
        };
    }
    if let Command::Work {
        action: Some(action),
    } = &invocation.command
    {
        return match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok((name, declaration)) => match name.parse() {
                Ok(engagement) => {
                    work::dispatch(context, &selected, engagement, declaration, action)
                }
                Err(_) => workspace_failure(&context, WorkspaceError::InvalidEngagement),
            },
            Err(error) => workspace_failure(&context, error),
        };
    }
    if let Command::Engagement {
        action: Some(EngagementCommand::Check(args)),
    } = &invocation.command
    {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(value) => value,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return engagement_check::execute(
            context,
            &selected,
            engagement,
            declaration,
            args,
            invocation.format,
        );
    }
    if let Command::Next = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(selected) => selected,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return next::dispatch(context, &selected, engagement, declaration);
    }
    if let Command::Engagement {
        action: Some(EngagementCommand::Close(args)),
    } = &invocation.command
    {
        return match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok((name, _)) => match name.parse() {
                Ok(engagement) => engagement_close::execute(context, &selected, engagement, args),
                Err(_) => workspace_failure(&context, WorkspaceError::InvalidEngagement),
            },
            Err(error) => workspace_failure(&context, error),
        };
    }
    if let Command::Coverage = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(selected) => selected,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return coverage::dispatch(context, &selected, engagement, declaration);
    }
    if let Command::Map = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(selected) => selected,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return map::dispatch(context, &selected, engagement, declaration);
    }
    if let Command::Handoff(args) = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(selected) => selected,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return handoff::dispatch(context, &selected, engagement, declaration, args);
    }
    if let Command::Engagement {
        action: Some(EngagementCommand::Stop(args)),
    } = &invocation.command
    {
        return match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok((name, _)) => match name.parse() {
                Ok(engagement) => engagement_stop::execute(context, &selected, engagement, args),
                Err(_) => workspace_failure(&context, WorkspaceError::InvalidEngagement),
            },
            Err(error) => workspace_failure(&context, error),
        };
    }
    if let Command::Verify(args) = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(value) => value,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return verify::execute(context, &selected, engagement, declaration, args);
    }
    if let Command::Retest(args) = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(value) => value,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return retest::execute(context, &selected, engagement, declaration, args);
    }
    if let Command::Bundle {
        action: Some(bundle::BundleCommand::Export(args)),
    } = &invocation.command
    {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(value) => value,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return bundle::execute_export(context, &selected, engagement, declaration, args);
    }
    if let Command::Report(args) = &invocation.command {
        let (name, declaration) = match selected
            .select_engagement(invocation.engagement.as_ref().map(EngagementId::as_str))
        {
            Ok(value) => value,
            Err(error) => return workspace_failure(&context, error),
        };
        let engagement = match name.parse() {
            Ok(value) => value,
            Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
        };
        return report::execute(context, &selected, engagement, declaration, args);
    }
    if let Some(runtime) = added_runtime {
        verifier_runtime_outcome(&mut response, &runtime);
    }
    response.engagement = context.engagement;
    response
}

/// Report what `engagement add` did about the verifier runtime: shared, kept,
/// or left unbound with the differing item and the operator's repair.
fn verifier_runtime_outcome(response: &mut ResponseV1, runtime: &workspace::RuntimeBinding) {
    let value = match runtime {
        workspace::RuntimeBinding::Bound { source } => {
            serde_json::json!({ "status": "bound", "shared_with": source })
        }
        workspace::RuntimeBinding::AlreadyBound => serde_json::json!({ "status": "bound" }),
        workspace::RuntimeBinding::Unbound(mismatch) => {
            response.advice.push(entry::mismatch_advice(mismatch));
            entry::mismatch_json(mismatch)
        }
    };
    response.extensions.insert("verifier_runtime".into(), value);
}

pub fn unbound_status(invocation: Invocation) -> ResponseV1 {
    dispatch(invocation)
}

fn emit_response(
    mut response: ResponseV1,
    format: Format,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<u8> {
    response.redact_diagnostics();
    let events: Vec<_> = response
        .diagnostics
        .iter()
        .map(|diagnostic| {
            let mut event = response.diagnostic_event(diagnostic.clone());
            doctor::correlate_event(&response, &mut event);
            event
        })
        .collect();
    let output = if format == Format::Json {
        let encoded = match wire::to_vec(&response) {
            Ok(encoded) => Ok(encoded),
            Err(_) => {
                let context = Context {
                    command: response.command,
                    workspace: response.workspace,
                    engagement: response.engagement,
                    request_key: response.request_key,
                };
                let mut fallback = context.failure(
                    ErrorCode::IntegrityFailure,
                    "The response could not be encoded.",
                    response
                        .error
                        .map_or(CommitStatus::Unknown, |error| error.commit_status),
                    response.effects,
                );
                fallback.run = response.run;
                fallback.diagnostics = response.diagnostics;
                response = fallback;
                wire::to_vec(&response)
            }
        };
        encoded
            .map_err(io::Error::other)
            .and_then(|line| write_line(stdout, line))
    } else {
        write_human(&response, format, stdout, stderr)
    };
    for event in events {
        let encoded = wire::to_vec(&event).map_err(io::Error::other)?;
        // A closed stderr must not change the command outcome.
        let _ = write_line(stderr, encoded);
    }
    output.map(|()| response.exit_code())
}

fn write_line(stream: &mut impl Write, mut encoded: Vec<u8>) -> io::Result<()> {
    encoded.push(b'\n');
    stream.write_all(&encoded)
}

fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<()> {
    if bundle::write_human(response, format, stdout, stderr)? {
        return Ok(());
    }
    if bundle::write_export_human(response, stdout)? {
        return Ok(());
    }
    if report::write_human(response, format, stdout, stderr)? {
        return Ok(());
    }
    if let Some(help) = response
        .extensions
        .get("help")
        .and_then(serde_json::Value::as_str)
    {
        stdout.write_all(help.as_bytes())?;
    } else if let Some(version) = response
        .extensions
        .get("version")
        .and_then(serde_json::Value::as_str)
    {
        writeln!(stdout, "scourge {version}")?;
    } else if let Some(error) = &response.error {
        if let Some(orientation) = response
            .extensions
            .get("orientation")
            .and_then(serde_json::Value::as_str)
        {
            writeln!(stderr, "{orientation}")?;
        }
        if format == Format::Pretty {
            writeln!(stderr, "[ERROR] {}", error.code.as_str())?;
            writeln!(stderr, "        {}", error.message.as_str())?;
        } else {
            writeln!(
                stderr,
                "{}  {}",
                error.code.as_str(),
                error.message.as_str()
            )?;
        }
        if let Some(engagements) = response
            .extensions
            .get("engagements")
            .and_then(serde_json::Value::as_array)
        {
            for engagement in engagements.iter().filter_map(serde_json::Value::as_str) {
                writeln!(stderr, "engagement  {engagement:?}")?;
            }
        }
        if let Some(codes) = response
            .extensions
            .get("verification")
            .and_then(|verification| verification.get("reason_codes"))
            .and_then(serde_json::Value::as_array)
        {
            for code in codes.iter().filter_map(serde_json::Value::as_str) {
                if format == Format::Pretty {
                    writeln!(stderr, "        oracle reason  {code}")?;
                } else {
                    writeln!(stderr, "oracle reason  {code}")?;
                }
            }
        }
        write_recovery(response, format, stderr)?;
        write_next(response, stderr)?;
    } else if let Some(draft) = response
        .extensions
        .get("draft")
        .and_then(|draft| draft["toml"].as_str())
    {
        // The text form of a draft is the TOML itself, ready to redirect.
        stdout.write_all(draft.as_bytes())?;
    } else if entry::write_human(response, format, stdout)? {
    } else if let (Some(command), Some(result)) = (&response.command, &response.result) {
        if let Some(orientation) = response
            .extensions
            .get("orientation")
            .and_then(serde_json::Value::as_str)
        {
            writeln!(stdout, "{orientation}")?;
        }
        if !doctor::write_checks(response, format, stdout)?
            && !run::write_human(response, format, stdout)?
            && !read::write_objects(response, format, stdout)?
            && !next::write_human(response, format, stdout)?
            && !handoff::write_human(response, format, stdout)?
            && !coverage::write_human(response, format, stdout)?
            && !map::write_human(response, format, stdout)?
            && !work::write_human(response, format, stdout)?
        {
            if format == Format::Pretty {
                writeln!(stdout, "{}: {}", command.as_str(), result.as_str())?;
            } else {
                writeln!(stdout, "{}  {}", command.as_str(), result.as_str())?;
            }
        }
        verify::write_reproduction(response, format, stdout)?;
        for advice in &response.advice {
            if format == Format::Pretty {
                writeln!(stdout, "  [{:?}] {}", advice.level, advice.message.as_str())?;
            } else {
                writeln!(
                    stdout,
                    "{}  {}",
                    advice.r#type.as_str(),
                    advice.message.as_str()
                )?;
            }
        }
        for blocker in &response.blockers {
            if format == Format::Pretty {
                writeln!(stdout, "  [BLOCKED] {}", blocker.as_str())?;
            } else {
                writeln!(stdout, "{}  blocker", blocker.as_str())?;
            }
        }
        if let Some(target) = response
            .extensions
            .get("demo")
            .and_then(|demo| demo["target"].as_str())
        {
            writeln!(stdout, "fixture  {target}")?;
        }
        if let Some(engagements) = response
            .extensions
            .get("engagements")
            .and_then(serde_json::Value::as_array)
        {
            for engagement in engagements.iter().filter_map(serde_json::Value::as_str) {
                let mut escaped = String::new();
                for ch in engagement.chars() {
                    if ch.is_control() {
                        escaped.extend(ch.escape_default());
                    } else {
                        escaped.push(ch);
                    }
                }
                writeln!(stdout, "engagement  {escaped}")?;
            }
        }
        write_next(response, stdout)?;
    }
    Ok(())
}

fn write_next(response: &ResponseV1, stream: &mut impl Write) -> io::Result<()> {
    for action in &response.next {
        let argv: Vec<_> = action
            .argv
            .iter()
            .map(|arg| shell_quote(arg.as_str()))
            .collect();
        writeln!(stream, "next  {}", argv.join(" "))?;
    }
    Ok(())
}

fn write_recovery(
    response: &ResponseV1,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<()> {
    let Some(recovery) = response
        .extensions
        .get("recovery")
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(());
    };
    let prefix = if format == Format::Pretty {
        "        recovery"
    } else {
        "recovery"
    };
    for (label, field) in [
        ("run", "run_id"),
        ("request", "request_key"),
        ("capture", "capture_handle"),
    ] {
        if let Some(value) = recovery.get(field).and_then(serde_json::Value::as_str) {
            writeln!(stream, "{prefix} {label}  {value}")?;
        }
    }
    Ok(())
}

/// Control characters escaped, for a value printed on one text line.
pub(crate) fn escape_control(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn shell_quote(value: &str) -> String {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-./_".contains(&byte))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod workspace_failure_tests {
    use super::*;

    #[test]
    fn a_held_setup_claim_is_a_retryable_uncommitted_conflict() {
        let response = workspace_failure(&Context::for_command("init"), WorkspaceError::Busy);
        let error = response.error.unwrap();
        assert_eq!(error.code, ErrorCode::ConflictingRun);
        assert_eq!(error.commit_status, CommitStatus::NotCommitted);
        assert!(
            error.message.as_str().contains("Retry"),
            "{:?}",
            error.message
        );
    }
}
