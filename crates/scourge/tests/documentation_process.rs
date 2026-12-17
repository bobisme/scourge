use std::{
    collections::BTreeSet,
    fmt::Write as _,
    path::Path,
    process::{Command, Output},
};

use scourge_core::{
    response::exit_table,
    wire::{self, CommitStatus, Effect, ErrorCode, ResponseV1},
};

#[path = "support/doc_examples.rs"]
mod doc_examples;
use doc_examples::{Fence, fences, just_recipe_exists, markdown_files, prose, repo_root};

const README: &str = include_str!("../../../README.md");
const MANAGED_GUIDE: &str = include_str!("../../scourge-core/src/workspace/managed-guide.md");

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scourge"));
    command.env_clear().env("FORMAT", "json");
    command
}

fn response(output: Output, exit: u8) -> ResponseV1 {
    assert_eq!(output.status.code(), Some(i32::from(exit)), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1,
        "{output:?}"
    );
    wire::from_slice(&output.stdout).unwrap()
}

fn runnable_readme_script() -> &'static str {
    README
        .split_once("```sh\n")
        .expect("README M1 example fence")
        .1
        .split_once("\n```")
        .expect("README M1 example fence")
        .0
}

#[test]
fn readme_m1_block_is_a_syntax_checked_lead_to_verification_path() {
    assert_eq!(
        runnable_readme_script(),
        r#"workspace=./scourge-demo
scourge demo "$workspace"
scourge --workspace "$workspace" status
lead_id="$(
    scourge --format json --workspace "$workspace" lead add "bob reads alice's order" \
        --class web-authz/private-object-read --property orders \
        --slot other=bob |
        jq -er '.lead.id'
)"
scourge --workspace "$workspace" verify "$lead_id" --plan
scourge --workspace "$workspace" verify "$lead_id"
scourge demo --stop "$workspace""#
    );
    let syntax = Command::new("/bin/bash")
        .args(["-n", "-c", runnable_readme_script()])
        .output()
        .unwrap();
    assert!(syntax.status.success(), "{syntax:?}");
}

#[test]
fn every_printed_future_command_is_milestone_labelled_and_unadvertised() {
    assert!(MANAGED_GUIDE.contains(
        "supports `scourge verify LEAD --plan` and live `scourge verify LEAD` for the\nM1 private-object-read class."
    ));
    for (document, name) in [(README, "README"), (MANAGED_GUIDE, "managed guide")] {
        assert!(
            !document.contains("Live verification is planned for M1.")
                && !document.contains("Live verification is\nplanned for M1."),
            "{name} retains a stale M1 future label"
        );
        // bn-2y81: an implemented command or report kind is never advertised
        // as planned, in any paragraph that names it.
        for implemented in [
            "retest",
            "`review`",
            "`reproduction`",
            "`summary`",
            "--kind",
        ] {
            for paragraph in document
                .split("\n\n")
                .filter(|paragraph| paragraph.contains(implemented))
            {
                assert!(
                    !paragraph.contains("planned"),
                    "{name} advertises {implemented:?} as planned: {paragraph:?}"
                );
            }
        }
    }
    // The managed guide is current: it names retest and every report kind.
    for current in [
        "`scourge retest FINDING --plan` plans a fix\ncomparison and sends nothing",
        "report` writes the review, reproduction or summary report and sends nothing.",
    ] {
        assert!(MANAGED_GUIDE.contains(current), "{current:?}");
    }

    let help = response(command().args(["help", "verify"]).output().unwrap(), 0);
    let help = help.extensions["help"].as_str().unwrap();
    assert!(help.contains("retest FINDING runs it."));

    // Every report kind is implemented and advertised; none is refused as
    // usage. Without a workspace each is refused as unbound, like review.
    let help = response(command().args(["help", "report"]).output().unwrap(), 0);
    let help = help.extensions["help"].as_str().unwrap();
    assert!(!help.contains("Only --kind review") && !help.contains("planned"));
    for kind in ["review", "reproduction", "summary"] {
        assert!(help.contains(kind), "{kind} missing from report help");
        let refused = response(
            command().args(["report", "--kind", kind]).output().unwrap(),
            3,
        );
        let error = refused.error.unwrap();
        assert_eq!(error.code, ErrorCode::WorkspaceUnbound, "{kind}");
        assert_eq!(error.commit_status, CommitStatus::NotCommitted);
        assert_eq!(refused.effects, Effect::None);
    }

    // `retest` without a FINDING is still a usage error.
    {
        let refused = response(command().arg("retest").output().unwrap(), 2);
        let error = refused.error.unwrap();
        assert_eq!(error.code, ErrorCode::UsageError);
        assert_eq!(error.commit_status, CommitStatus::NotCommitted);
        assert_eq!(refused.effects, Effect::None);
        assert_eq!(refused.command, None);
        assert_eq!(refused.workspace, None);
        assert_eq!(refused.engagement, None);
        assert_eq!(refused.request_key, None);
        assert_eq!(refused.run, None);
    }
}

// ---------------------------------------------------------------------------
// M2.12 (bn-38z): the generated command reference and the documentation
// examples.

/// The README section that names unbuilt commands with their milestones.
const UNBUILT: &str = "## Not in this build";

/// Set to regenerate docs/cli-reference.md (`just docs-reference`).
const WRITE_REFERENCE: &str = "SCOURGE_WRITE_CLI_REFERENCE";

fn help_text(path: &[String]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .env_clear()
        .args(["--format", "text", "help"])
        .args(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{path:?} {output:?}");
    assert!(output.stderr.is_empty(), "{path:?} {output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let mut normalized: String = text
        .lines()
        .map(|line| format!("{}\n", line.trim_end()))
        .collect();
    while normalized.ends_with("\n\n") {
        normalized.pop();
    }
    normalized
}

/// What each exit code means (plan §8.5, docs/adr/cross-lane-contracts.md).
/// A new exit code has no row here and stops the generator.
fn exit_meaning(exit: u8) -> &'static str {
    match exit {
        0 => {
            "Completed, including reads with blockers and runs whose oracle result is `true`, `false` or `invalid`. Inspect `result`."
        }
        2 => "Usage or schema.",
        3 => "Missing or ambiguous workspace, engagement, object or input.",
        4 => "Revision, run or request-key conflict.",
        5 => "Unmet obligation.",
        6 => "Integrity failure.",
        7 => {
            "Dependency or I/O failure, including an instrument or oracle `error` and an unknown external effect."
        }
        8 => {
            "Refusal: authority, scope, budget, enforcement, custody, method, instrument edits or unestablished accounting."
        }
        other => panic!("exit code {other} has no documented meaning; add it to exit_meaning"),
    }
}

fn command_reference() -> String {
    let mut reference = String::from(
        "# Scourge command reference\n\n\
         <!-- Generated from the shipped CLI by `just docs-reference`. Do not edit by hand:\n\
         `cargo test -p scourge --test documentation_process` fails when this file\n\
         differs from the build. -->\n\n\
         This page is `scourge help` for every command of this build, and the exit\n\
         and error codes from the frozen registry. Commands the plan names that this\n\
         build lacks are listed in the README under \"Not in this build\".\n\n\
         ## Exit codes and error codes\n\n\
         Every response is one `scourge.response.v1` object. The exit code is fixed\n\
         by the error code in `error.code`.\n\n\
         | Exit | Meaning | Error codes |\n|---|---|---|\n",
    );
    let mut rows: Vec<(u8, Vec<&'static str>)> = Vec::new();
    for (exit, code) in exit_table() {
        match rows.last_mut() {
            Some((last, codes)) if *last == exit => codes.extend(code.map(|code| code.as_str())),
            _ => rows.push((exit, code.map(|code| code.as_str()).into_iter().collect())),
        }
    }
    let mut seen = BTreeSet::new();
    for (exit, codes) in rows {
        assert!(
            seen.insert(exit),
            "exit {exit} is not contiguous in the table"
        );
        let codes = if codes.is_empty() {
            "none".to_owned()
        } else {
            codes
                .iter()
                .map(|code| format!("`{code}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        writeln!(reference, "| {exit} | {} | {codes} |", exit_meaning(exit)).unwrap();
    }
    reference.push_str("\n## Commands\n");
    for path in scourge::cli_command_paths() {
        let name = std::iter::once("scourge")
            .chain(path.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        write!(
            reference,
            "\n### `{name}`\n\n```text\n{}```\n",
            help_text(&path)
        )
        .unwrap();
    }
    reference
}

#[test]
fn generated_command_reference_matches_the_shipped_cli() {
    let generated = command_reference();
    let path = repo_root().join("docs/cli-reference.md");
    if std::env::var_os(WRITE_REFERENCE).is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "docs/cli-reference.md differs from the shipped CLI; run `just docs-reference`"
    );
    // Complete: every command and every registered error code is on the page.
    for path in scourge::cli_command_paths().iter().skip(1) {
        assert!(
            committed.contains(&format!("### `scourge {}`", path.join(" "))),
            "{path:?}"
        );
    }
    for code in ErrorCode::ALL {
        assert!(
            committed.contains(&format!("`{}`", code.as_str())),
            "{code:?}"
        );
    }
}

/// Split shell words the way bash does, without running anything: the words
/// hold no command substitution once `scourge_invocations` has cut them.
fn shell_words(words: &str) -> Vec<String> {
    assert!(!words.contains("$("), "{words}");
    let output = Command::new("/bin/bash")
        .env_clear()
        .env("HOME", "/home/reader")
        .env("workspace", "./scourge-demo")
        .env("lead_id", "L-example")
        .env("record_id", "V-example")
        .env("run_id", "R-example")
        .args(["-c", &format!("printf '%s\\0' {words}")])
        .output()
        .unwrap();
    assert!(output.status.success(), "{words}: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .split_terminator('\0')
        .map(str::to_owned)
        .collect()
}

/// Every command path, aliases included, by its words.
fn command_paths() -> BTreeSet<Vec<String>> {
    scourge::cli_action_discovery_seeds()
        .into_iter()
        .filter(|seed| seed.last().is_some_and(|word| word == "--help") && seed.len() > 1)
        .map(|mut seed| {
            seed.pop();
            seed
        })
        .collect()
}

/// The command an inline `scourge ...` span names must exist: its first word
/// a command, and a word after a command with subcommands one of them.
fn inline_names_a_command(span: &str, paths: &BTreeSet<Vec<String>>) -> bool {
    let mut words = span.split_whitespace().skip(1).peekable();
    let mut path: Vec<String> = Vec::new();
    while let Some(word) = words.next() {
        if matches!(word, "--workspace" | "--format" | "--engagement") {
            words.next();
            continue;
        }
        let is_name = !word.is_empty()
            && word
                .chars()
                .all(|character| character.is_ascii_lowercase() || character == '-')
            && !word.starts_with('-');
        if !is_name {
            break;
        }
        let has_children = paths
            .iter()
            .any(|known| known.len() == path.len() + 1 && known.starts_with(&path));
        if !has_children {
            break;
        }
        path.push(word.to_owned());
        if !paths.contains(&path) {
            return false;
        }
    }
    true
}

fn checked_fences() -> Vec<(String, Fence)> {
    let root = repo_root();
    markdown_files()
        .into_iter()
        .flat_map(|path| {
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            let text = std::fs::read_to_string(&path).unwrap();
            fences(&text)
                .into_iter()
                .map(move |fence| (name.clone(), fence))
        })
        .collect()
}

#[test]
fn every_documented_shell_example_is_marked_parsed_and_checked() {
    let mut demo = 0;
    let unmarked: Vec<String> = checked_fences()
        .into_iter()
        .filter(|(_, fence)| fence.is_shell() && fence.marker.is_none())
        .map(|(file, fence)| format!("{file}:{}", fence.line))
        .collect();
    assert!(
        unmarked.is_empty(),
        "shell examples without a doc-check marker:\n{}",
        unmarked.join("\n")
    );
    for (file, fence) in checked_fences() {
        if !fence.is_shell() {
            continue;
        }
        let at = format!("{file}:{}", fence.line);
        let marker = fence
            .marker
            .as_deref()
            .unwrap_or_else(|| panic!("{at}: shell example without a doc-check marker"));
        let invocations = doc_examples::scourge_invocations(&fence.body);
        match marker.split_once(' ') {
            None if marker == "demo" => demo += 1,
            None if marker == "host" => assert!(
                invocations.is_empty(),
                "{at}: a host example may not invoke scourge; run it on the demo or name its recipe"
            ),
            Some(("just", recipe)) => assert!(
                just_recipe_exists(recipe),
                "{at}: no just recipe {recipe:?}"
            ),
            _ => panic!("{at}: unknown doc-check marker {marker:?}"),
        }
        let syntax = Command::new("/bin/bash")
            .args(["-n", "-c", &fence.body])
            .output()
            .unwrap();
        assert!(syntax.status.success(), "{at}: {syntax:?}");
        for invocation in invocations {
            let words = shell_words(&invocation);
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            assert!(
                scourge::cli_argv_parses(&words),
                "{at}: `scourge {invocation}` does not parse with this build (INV-34)"
            );
        }
    }
    // The README tutorial, the report and custody examples, and both oracle
    // guides' development-fixture examples run on a fresh demo.
    assert!(demo >= 5, "{demo}");
}

#[test]
fn inline_scourge_commands_in_readme_and_docs_name_shipped_commands() {
    let paths = command_paths();
    assert!(inline_names_a_command("scourge run dispose RUN", &paths));
    assert!(inline_names_a_command(
        "scourge --workspace W status --details setup",
        &paths
    ));
    assert!(!inline_names_a_command("scourge schema", &paths));
    assert!(!inline_names_a_command("scourge run explode RUN", &paths));
    // Inline spans that start with `scourge` but name a recorded identifier,
    // not a command.
    const IDENTIFIERS: [&str; 1] = [
        // The lineage transformation Investigation records for a redacted copy.
        "scourge bundle redaction",
    ];
    let root = repo_root();
    let mut checked = 0;
    let mut failures = Vec::new();
    for path in markdown_files() {
        let name = path.strip_prefix(&root).unwrap().display().to_string();
        let mut text = prose(&std::fs::read_to_string(&path).unwrap());
        if name == "README.md" {
            // The README's "Not in this build" table is the one place that
            // names unbuilt commands, each with its milestone. Each must still
            // be unbuilt, or it belongs in the reference instead.
            let start = text
                .find(UNBUILT)
                .expect("README lists what is not in this build");
            let end = text[start + UNBUILT.len()..]
                .find("\n## ")
                .map_or(text.len(), |end| start + UNBUILT.len() + end);
            let unbuilt: String = text.drain(start..end).collect();
            let mut named = 0;
            for span in unbuilt.split('`').skip(1).step_by(2) {
                if let Some(command) = span.strip_prefix("scourge ") {
                    named += 1;
                    let word = command.split_whitespace().next().unwrap();
                    assert!(
                        !paths.contains(&vec![word.to_owned()]),
                        "README lists `{span}` as not in this build, but it is built"
                    );
                }
            }
            assert!(named >= 2, "{unbuilt}");
        }
        for span in text.split('`').skip(1).step_by(2) {
            let span = span.trim();
            if span.starts_with("scourge ") && !IDENTIFIERS.contains(&span) {
                checked += 1;
                if !inline_names_a_command(span, &paths) {
                    failures.push(format!("{name}: `{span}`"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "these name no command of this build (INV-34):\n{}",
        failures.join("\n")
    );
    assert!(checked > 20, "{checked}");
}

#[test]
fn oracle_guides_cover_every_registered_oracle_in_the_published_form() {
    let root = repo_root();
    for compiled in scourge_core::verification::CompiledOracle::ALL {
        let oracle = compiled.contract_key();
        assert_eq!(compiled.guide(), format!("docs/oracles/{oracle}.md"));
        let guide = std::fs::read_to_string(root.join(compiled.guide()))
            .unwrap_or_else(|error| panic!("{oracle}: {error}"));
        // Plan §6.7: flows, what each rules out, the predicate, the invalid
        // reasons, the known misses; and a runnable example (INV-34).
        for section in [
            "## Flows",
            "## Result predicate",
            "## Invalid reason codes",
            "## Known misses",
            "## Development-fixture example",
        ] {
            assert!(guide.contains(section), "{oracle} lacks {section}");
        }
        // An oracle whose observer the demo does not run (the out-of-band
        // collector) gives its example as a native recipe that runs it.
        let examples: Vec<_> = fences(&guide)
            .into_iter()
            .filter(|fence| {
                fence.is_shell()
                    && fence
                        .marker
                        .as_deref()
                        .is_some_and(|marker| marker == "demo" || marker.starts_with("just "))
            })
            .collect();
        assert!(
            !examples.is_empty(),
            "{oracle} has no example run on the demo or by a native recipe"
        );
    }
    // No guide for an oracle this build does not compile.
    let guides = std::fs::read_dir(root.join("docs/oracles"))
        .unwrap()
        .count();
    assert_eq!(
        guides,
        scourge_core::verification::CompiledOracle::ALL.len()
    );
}

/// The README's isolated-tier setup commands are the ones this build prints
/// (INV-43): its example runs here, with no native binary, and every line of
/// the printed output shown after it appears in what `status --details setup`
/// prints, with this run's host paths in the README's placeholders.
#[test]
fn readme_isolated_setup_commands_are_the_ones_this_build_prints() {
    let readme = fences(README);
    let at = readme
        .iter()
        .position(|fence| {
            fence.is_shell()
                && fence.body.contains("required_custody = \"isolated\"")
                && fence.body.contains("status --details setup")
        })
        .expect("README isolated setup example");
    assert_eq!(readme[at].marker.as_deref(), Some("demo"));
    let shown = &readme[at + 1];
    assert_eq!(shown.lang, "text", "the printed output follows the example");

    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_scourge"), bin.join("scourge")).unwrap();
    std::os::unix::fs::symlink(repo_root().join("fixtures"), root.join("fixtures")).unwrap();
    let output = Command::new("/bin/bash")
        .env_clear()
        .env("HOME", &root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .current_dir(&root)
        .args(["-euo", "pipefail", "-c", &readme[at].body])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let executable = Path::new(env!("CARGO_BIN_EXE_scourge"))
        .canonicalize()
        .unwrap();
    let printed = String::from_utf8(output.stdout)
        .unwrap()
        .replace(executable.to_str().unwrap(), "/home/me/bin/scourge")
        .replace(
            root.join("isolated-orders").to_str().unwrap(),
            "/home/me/work/isolated-orders",
        );
    for line in shown.body.lines() {
        assert!(
            printed.lines().any(|printed| printed == line),
            "README shows a setup line this build does not print:\n{line}\n\nprinted:\n{printed}"
        );
    }
    assert!(shown.body.contains("Worker  podman run"));
    assert!(shown.body.contains("Host  scourge serve"));
}
