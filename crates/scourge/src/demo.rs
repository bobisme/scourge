//! Owned local setup for the M1 development-fixture tutorial.

pub(crate) mod instrument;
mod preparation;
pub(crate) mod process;
mod supervisor;

use std::{
    env, fs, io,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use clap::Args;
use scourge_core::{
    canonical::Sha256Digest,
    engagement::{EngagementDraft, ManifestRevision, PassPin, RequiredEnforcement},
    evidence::{Completion, Evidence, EvidenceError},
    hallpass,
    ids::RunId,
    response::Context,
    rounds::TargetOrigin,
    teapot::{BoundEngine, Teapot},
    wire::{
        ActionEffect, CommitStatus, Custody, Effect, EnvironmentKind, ErrorCode, ResponseV1,
        TargetIsolation,
    },
    workspace::{
        self, Authority, HallpassAuthority, InvestigationAuthority, ManifestArtifactKind,
        ManifestArtifactPin, ManifestAuthority, PassAuthority, TrustedPrincipalSlot,
        VerifierRuntimeAuthority,
    },
};
use serde_json::json;
use time::OffsetDateTime;

use instrument::{AUTHENTICATED_SESSIONS, Instrument, VERIFIER_SESSIONS};
use preparation::{PreparedMaterials, ProtectedRoot};
use supervisor::Supervisor;
pub use supervisor::run_fixture_child_if_requested;

const ENGAGEMENT: &str = "demo";
const PROJECT: &str = "project.teapot.development";
const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct DemoArgs {
    /// New or unbound directory to use for the tutorial workspace.
    #[arg(value_name = "PATH")]
    pub path: Option<PathBuf>,
    /// Exact Teapot executable to bind. Defaults to an absolute PATH lookup.
    #[arg(long, value_name = "PATH", conflicts_with = "stop")]
    pub teapot: Option<PathBuf>,
    /// Exact qualified Investigation executable. Defaults to an absolute PATH lookup.
    #[arg(long, value_name = "PATH", conflicts_with = "stop")]
    pub investigation: Option<PathBuf>,
    /// Pinned Hallpass executable. When given, every live run first asks it
    /// whether the pinned pass still authorizes new runs.
    #[arg(long, value_name = "PATH", conflicts_with = "stop")]
    pub hallpass: Option<PathBuf>,
    /// Install the Scourge-managed AGENTS.md block. Pass false for the
    /// executable cold-start cell.
    #[arg(
        long,
        value_name = "BOOL",
        default_value_t = true,
        action = clap::ArgAction::Set,
        conflicts_with = "stop"
    )]
    pub managed_guide: bool,
    /// Existing empty private directory for evaluator-only preparation
    /// receipts. Suppresses the tutorial lead suggestion.
    #[arg(long, value_name = "PATH", conflicts_with = "stop")]
    pub referee_root: Option<PathBuf>,
    /// Evaluator-owned lifecycle marker. This hidden contract is accepted
    /// only from the pinned container PID 1 supervisor.
    #[arg(long, hide = true, conflicts_with = "referee_root")]
    pub evaluator_owned: bool,
    /// Stop the development fixture and its Teapot engine.
    #[arg(long)]
    pub stop: bool,
}

pub(crate) fn start(context: Context, args: &DemoArgs, state: &Path) -> ResponseV1 {
    let Some(path) = &args.path else {
        return refuse(
            &context,
            ErrorCode::UsageError,
            "Provide a demo workspace path.",
        );
    };
    let Ok(root) = target_path(path) else {
        return refuse(
            &context,
            ErrorCode::UsageError,
            "Use a valid demo workspace directory.",
        );
    };
    if args.evaluator_owned && rustix::process::getppid() != Some(rustix::process::Pid::INIT) {
        return refuse(
            &context,
            ErrorCode::UsageError,
            "The evaluator lifecycle is available only to the pinned worker supervisor.",
        );
    }
    if args.stop {
        return stop(context, &root, state, args.evaluator_owned);
    }
    if env::var_os("TEAPOT_ENFORCED").is_some() {
        return refuse(
            &context,
            ErrorCode::EnforcementUnavailable,
            "The current Teapot sandbox cannot start a separate demo engine.",
        );
    }
    if root.starts_with(state) || state.starts_with(&root) {
        return refuse(
            &context,
            ErrorCode::WorkspaceUnbound,
            "Choose a demo directory outside Scourge's state directory.",
        );
    }
    let protected = match args.referee_root.as_deref() {
        None if args.evaluator_owned => {
            match ProtectedRoot::from_evaluator_fds(9, 10, &root, state, args.managed_guide) {
                Ok(value) => Some(value),
                Err(_) => {
                    return refuse(
                        &context,
                        ErrorCode::UsageError,
                        "Use the exact evaluator-provided private referee descriptor.",
                    );
                }
            }
        }
        Some(path) => match ProtectedRoot::open(path, &root, state, args.managed_guide) {
            Ok(value) => Some(value),
            Err(_) => {
                return refuse(
                    &context,
                    ErrorCode::UsageError,
                    "Use a private referee directory outside workspace and state roots, either empty or holding this preparation transaction.",
                );
            }
        },
        None => None,
    };
    let evaluation_workspace_not_empty = root.exists()
        && match fs::read_dir(&root) {
            Ok(mut entries) => entries.next().is_some(),
            Err(_) => true,
        };
    if protected.as_ref().is_some_and(ProtectedRoot::is_fresh) && evaluation_workspace_not_empty {
        return refuse(
            &context,
            ErrorCode::WorkspaceUnbound,
            "Use a new or empty workspace for cold-trial preparation.",
        );
    }
    if root.exists() && state.join("scourge").exists() {
        match workspace::check_demo_root(&root, state) {
            Ok(mut reservation) => {
                if let Some(response) = resume(
                    &context,
                    &mut reservation,
                    args.managed_guide,
                    protected.as_ref(),
                    None,
                    args.evaluator_owned,
                ) {
                    return response;
                }
            }
            Err(error) => return crate::workspace_failure(&context, error),
        }
    } else if ["scourge.toml", ".scourge"]
        .into_iter()
        .any(|name| root.join(name).symlink_metadata().is_ok())
    {
        return refuse(
            &context,
            ErrorCode::WorkspaceUnbound,
            "Choose an unbound demo directory.",
        );
    }
    if protected.as_ref().is_some_and(|root| !root.is_fresh()) {
        return refuse(
            &context,
            ErrorCode::IntegrityFailure,
            "The retained cold-trial preparation is unsettled and has no matching recoverable runtime.",
        );
    }
    let teapot = locate(args.teapot.as_deref(), "teapot", &root)
        .and_then(|path| instrument::qualified_bytes(&path).ok());
    let Some(teapot) = teapot else {
        return refuse(
            &context,
            ErrorCode::DependencyUnavailable,
            "Provide the exact qualified Teapot executable with --teapot PATH.",
        );
    };
    let Some(investigation) = locate(args.investigation.as_deref(), "investigation", &root)
        .and_then(|path| Evidence::qualified_executable_bytes(&path).ok())
    else {
        return refuse(
            &context,
            ErrorCode::DependencyUnavailable,
            "Provide the exact qualified Investigation executable with --investigation PATH.",
        );
    };
    let hallpass = match args.hallpass.as_deref() {
        None => None,
        Some(path) => {
            let Some(bytes) = locate(Some(path), "hallpass", &root)
                .and_then(|path| fs::read(path).ok())
                .filter(|bytes| Sha256Digest::of(bytes).as_str() == hallpass::PINNED_SHA256)
            else {
                return refuse(
                    &context,
                    ErrorCode::DependencyUnavailable,
                    "Provide the pinned Hallpass executable with --hallpass PATH, or leave it out.",
                );
            };
            Some(bytes)
        }
    };
    if workspace::create_demo_root(&root)
        .and_then(|()| fs::create_dir_all(state))
        .is_err()
    {
        return refuse(
            &context,
            ErrorCode::DependencyUnavailable,
            "Could not create the demo directories.",
        );
    }
    let mut reservation = match workspace::check_demo_root(&root, state) {
        Ok(value) => value,
        Err(error) => return crate::workspace_failure(&context, error),
    };
    if let Some(response) = resume(
        &context,
        &mut reservation,
        args.managed_guide,
        protected.as_ref(),
        None,
        args.evaluator_owned,
    ) {
        return response;
    }
    if let Err(error) = reservation.check_guide() {
        return SetupFailure::Guide(error).response(&context);
    }
    if let Err(error) = reservation.reset() {
        return startup_failure(
            &context,
            &reservation,
            error.code(),
            "The prior demo setup is still owned or changed. Retry the demo.",
        );
    }
    let home = match reservation.reserve() {
        Ok(value) => value,
        Err(error) => {
            return startup_failure(
                &context,
                &reservation,
                error.code(),
                "Could not reserve the local demo runtime.",
            );
        }
    };
    if let Some(protected) = &protected
        && protected.begin().is_err()
    {
        return startup_failure(
            &context,
            &reservation,
            ErrorCode::IntegrityFailure,
            "Could not begin the protected cold-trial preparation transaction.",
        );
    }
    let Prepared {
        supervisor,
        mut authority,
        control,
    } = match prepare(
        &home,
        reservation.root(),
        state,
        &teapot,
        &investigation,
        protected.as_ref(),
        args.evaluator_owned,
    ) {
        Ok(value) => value,
        Err(error) => return error.response(&context),
    };
    // The pinned Hallpass observes the pass before each run (INV-45).
    if let Some(bytes) = &hallpass {
        let Ok(admitted) = provision_hallpass(&home, bytes) else {
            return startup_failure(
                &context,
                &reservation,
                ErrorCode::DependencyUnavailable,
                "Could not stage the pinned Hallpass executable.",
            );
        };
        for runtime in authority.verifier_runtime.values_mut() {
            runtime.hallpass = Some(admitted.clone());
        }
    }
    if let Err(error) = reservation.prepare(ENGAGEMENT, DECLARATION, authority) {
        return startup_failure(
            &context,
            &reservation,
            error.code(),
            "Could not retain the demo setup receipt.",
        );
    }
    if supervisor.keep().is_err() {
        return startup_failure(
            &context,
            &reservation,
            ErrorCode::DependencyUnavailable,
            "Could not confirm the demo supervisor. Retry the demo.",
        );
    }
    if let Some(response) = resume(
        &context,
        &mut reservation,
        args.managed_guide,
        protected.as_ref(),
        Some(&control),
        args.evaluator_owned,
    ) {
        return response;
    }
    startup_failure(
        &context,
        &reservation,
        ErrorCode::DependencyUnavailable,
        "The demo supervisor stopped during startup. Retry the demo.",
    )
}

fn startup_failure(
    context: &Context,
    reservation: &workspace::DemoWorkspace,
    code: ErrorCode,
    message: &'static str,
) -> ResponseV1 {
    let mut context = context.clone();
    let commit = match reservation.confirm_active() {
        Ok(true) => {
            context.workspace = reservation
                .root()
                .to_str()
                .and_then(|path| path.parse().ok());
            context.engagement = ENGAGEMENT.parse().ok();
            CommitStatus::Committed
        }
        Ok(false) => CommitStatus::NotCommitted,
        Err(_) => CommitStatus::Unknown,
    };
    context.failure(code, message, commit, Effect::None)
}

fn resume(
    context: &Context,
    reservation: &mut workspace::DemoWorkspace,
    managed_guide: bool,
    protected: Option<&ProtectedRoot>,
    evaluator_control: Option<&workspace::DemoControl>,
    evaluator_owned: bool,
) -> Option<ResponseV1> {
    let authority = reservation.authority()?.clone();
    let persisted = authority.demo.as_ref().expect("demo receipt");
    if persisted.evaluator_owned() != evaluator_owned {
        return Some(startup_failure(
            context,
            reservation,
            ErrorCode::UsageError,
            "This demo fixture belongs to a different lifecycle owner.",
        ));
    }
    let control = match persisted
        .ordinary_control()
        .or_else(|| evaluator_control.filter(|control| persisted.matches_control(control)))
    {
        Some(value) => value,
        None => {
            return Some(startup_failure(
                context,
                reservation,
                ErrorCode::IntegrityFailure,
                "The evaluator runtime has no matching in-memory control capability.",
            ));
        }
    };
    if reservation.retired() {
        return Some(startup_failure(
            context,
            reservation,
            ErrorCode::DependencyUnavailable,
            "The demo runtime is retired. Its retained workspace remains readable.",
        ));
    }
    if supervisor::command(control, supervisor::Action::Ping).is_err() {
        return match reservation.active() {
            Ok(false) => None,
            Ok(true) if reservation.retire().is_ok() => Some(startup_failure(
                context,
                reservation,
                ErrorCode::DependencyUnavailable,
                "The demo runtime stopped and was retired. Its retained workspace remains readable.",
            )),
            _ => Some(startup_failure(
                context,
                reservation,
                ErrorCode::DependencyUnavailable,
                "The demo workspace remains committed, but its live fixture could not be confirmed.",
            )),
        };
    }
    if protected.is_some_and(|root| !root.can_settle()) {
        let _ = supervisor::command(control, supervisor::Action::Stop);
        return Some(startup_failure(
            context,
            reservation,
            ErrorCode::IntegrityFailure,
            "The protected cold-trial preparation remains pending and incomplete.",
        ));
    }
    let origin = &authority.verifier_runtime[ENGAGEMENT].origin;
    Some(complete_startup(
        Startup {
            context,
            reservation,
            managed_guide,
            protected,
            persisted,
            control,
            origin,
        },
        |reservation, name, guide| reservation.publish_mode(name, guide),
        supervisor::command,
    ))
}

struct Startup<'a> {
    context: &'a Context,
    reservation: &'a mut workspace::DemoWorkspace,
    managed_guide: bool,
    protected: Option<&'a ProtectedRoot>,
    persisted: &'a workspace::DemoAuthority,
    control: &'a workspace::DemoControl,
    origin: &'a TargetOrigin,
}

fn complete_startup(
    startup: Startup<'_>,
    mut publish: impl FnMut(
        &mut workspace::DemoWorkspace,
        &str,
        bool,
    ) -> Result<
        Option<workspace::managed_guide::Receipt>,
        workspace::DemoPublishError,
    >,
    mut command: impl FnMut(&workspace::DemoControl, supervisor::Action) -> io::Result<()>,
) -> ResponseV1 {
    let Startup {
        context,
        reservation,
        managed_guide,
        protected,
        persisted,
        control,
        origin,
    } = startup;
    let guide = match publish(reservation, ENGAGEMENT, managed_guide) {
        Ok(receipt) => receipt,
        Err(workspace::DemoPublishError::Workspace(error)) => {
            if persisted.evaluator_owned() {
                let _ = command(control, supervisor::Action::Stop);
            }
            return startup_failure(
                context,
                reservation,
                error.code(),
                "Could not publish the owned demo workspace. Retry the demo.",
            );
        }
        Err(workspace::DemoPublishError::Guide(error)) => {
            let failure = SetupFailure::Guide(error).response(context);
            let error = failure.error.expect("guide refusal");
            if persisted.evaluator_owned() {
                let _ = command(control, supervisor::Action::Stop);
            }
            return startup_failure(
                context,
                reservation,
                error.code,
                "Check AGENTS.md before retrying the demo.",
            );
        }
    };
    if let Some(protected) = protected
        && protected.settle(reservation.root(), managed_guide).is_err()
    {
        let _ = command(control, supervisor::Action::Stop);
        return startup_failure(
            context,
            reservation,
            ErrorCode::IntegrityFailure,
            "Could not settle the protected cold-trial preparation receipts.",
        );
    }
    if command(control, supervisor::Action::Activate).is_err() {
        if persisted.evaluator_owned() {
            let _ = command(control, supervisor::Action::Stop);
        }
        return startup_failure(
            context,
            reservation,
            ErrorCode::DependencyUnavailable,
            "The demo workspace is committed, but its supervisor did not confirm activation.",
        );
    }
    if persisted.evaluator_owned()
        && protected.is_none_or(|root| root.publish_evaluator_control(control).is_err())
    {
        let _ = command(control, supervisor::Action::Stop);
        return startup_failure(
            context,
            reservation,
            ErrorCode::IntegrityFailure,
            "Could not transfer the evaluator-owned stop capability.",
        );
    }
    let mut context = context.clone();
    context.workspace = reservation
        .root()
        .to_str()
        .and_then(|path| path.parse().ok());
    context.engagement = ENGAGEMENT.parse().ok();
    ready(
        context,
        guide,
        origin,
        control.expires,
        protected.is_some(),
        persisted.evaluator_owned(),
    )
}

fn ready(
    context: Context,
    guide: Option<workspace::managed_guide::Receipt>,
    origin: &TargetOrigin,
    expires: i64,
    evaluation: bool,
    evaluator_owned: bool,
) -> ResponseV1 {
    let mut response = context.success("demo-ready");
    let mut stop_argv = vec!["demo", "--stop"];
    if evaluator_owned {
        stop_argv.push("--evaluator-owned");
    }
    stop_argv.extend([
        "--",
        context.workspace.as_ref().expect("validated path").as_str(),
    ]);
    let stop = Context::default().action(
        ActionEffect::None,
        stop_argv
            .into_iter()
            .map(|value| value.parse().expect("valid argv")),
    );
    response.extensions.insert(
        "demo".into(),
        json!({
            "target": origin.as_str(),
            "expires_at": expires,
            "stop_argv": stop.argv,
        }),
    );
    let has_guide = guide.is_some();
    response.extensions.insert(
        "managed_guide".into(),
        guide.map_or_else(
            || json!({ "status": "absent" }),
            crate::managed_guide::receipt_json,
        ),
    );
    if evaluation {
        response.extensions.insert(
            "preparation".into(),
            json!({ "settled": true, "managed_guide": has_guide }),
        );
    } else {
        response.next.push(
            context.action(
                ActionEffect::None,
                [
                    "lead",
                    "add",
                    "bob reads alice's order",
                    "--class",
                    "web-authz/private-object-read",
                    "--property",
                    "orders",
                    "--slot",
                    "other=bob",
                ]
                .map(|value| value.parse().expect("valid argv")),
            ),
        );
    }
    response
}

fn stop(mut context: Context, path: &Path, state: &Path, evaluator_owned: bool) -> ResponseV1 {
    if evaluator_owned {
        let control = match ProtectedRoot::evaluator_stop_control(10) {
            Ok(value) => value,
            Err(_) => {
                return refuse(
                    &context,
                    ErrorCode::UsageError,
                    "Use the evaluator supervisor's one-shot stop channel.",
                );
            }
        };
        return stop_evaluator(context, path, state, &control);
    }
    let cwd = match env::current_dir() {
        Ok(path) => path,
        Err(_) => {
            return refuse(
                &context,
                ErrorCode::DependencyUnavailable,
                "Cannot resolve the demo workspace.",
            );
        }
    };
    let (root, control) = match workspace::select(&cwd, Some(path), state) {
        Ok(bound) => {
            let Some(authority) = bound.authority.demo else {
                return refuse(
                    &context,
                    ErrorCode::WorkspaceUnbound,
                    "This workspace has no demo fixture.",
                );
            };
            let Some(control) = authority.into_ordinary_control() else {
                return refuse(
                    &context,
                    ErrorCode::UsageError,
                    "This demo fixture belongs to the evaluator lifecycle.",
                );
            };
            (bound.root, control)
        }
        Err(error) => match workspace::demo_fallback_control(path, state) {
            Some(fallback) => fallback,
            None => return crate::workspace_failure(&context, error),
        },
    };
    context.workspace = root.to_str().and_then(|path| path.parse().ok());
    context.engagement = ENGAGEMENT.parse().ok();
    match supervisor::command(&control, supervisor::Action::Stop) {
        Ok(()) => context.success("demo-stopped"),
        Err(_) => context.failure(
            ErrorCode::DependencyUnavailable,
            "Could not confirm the demo fixture stopped. Retry the stop command.",
            CommitStatus::Unknown,
            Effect::None,
        ),
    }
}

fn stop_evaluator(
    mut context: Context,
    path: &Path,
    state: &Path,
    control: &workspace::DemoControl,
) -> ResponseV1 {
    if workspace::demo_pending(path, state, control).is_none() {
        return refuse(
            &context,
            ErrorCode::IntegrityFailure,
            "The evaluator stop capability does not match the committed runtime.",
        );
    }
    context.workspace = path.to_str().and_then(|value| value.parse().ok());
    context.engagement = ENGAGEMENT.parse().ok();
    match supervisor::command(control, supervisor::Action::Stop) {
        Ok(()) => context.success("demo-stopped"),
        Err(_) => context.failure(
            ErrorCode::DependencyUnavailable,
            "Could not confirm the demo fixture stopped.",
            CommitStatus::Unknown,
            Effect::None,
        ),
    }
}

fn target_path(path: &Path) -> io::Result<PathBuf> {
    let path = workspace::normalize_demo_path(path)?;
    if path
        .to_str()
        .and_then(|path| path.parse::<scourge_core::wire::AbsolutePath>().ok())
        .is_none()
        || path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(process::invalid());
    }
    if fs::symlink_metadata(&path).is_ok_and(|metadata| !metadata.is_dir()) {
        return Err(process::invalid());
    }
    Ok(path)
}

fn locate(explicit: Option<&Path>, name: &str, root: &Path) -> Option<PathBuf> {
    let check = |path: &Path| {
        let path = fs::canonicalize(path).ok()?;
        let metadata = fs::metadata(&path).ok()?;
        (metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0
            && !path.starts_with(root))
        .then_some(path)
    };
    if let Some(path) = explicit {
        return check(path);
    }
    env::split_paths(&env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| check(&dir.join(name)))
}

struct Prepared {
    supervisor: Supervisor,
    authority: Authority,
    control: workspace::DemoControl,
}

fn prepare(
    home: &Path,
    root: &Path,
    state: &Path,
    teapot: &[u8],
    investigation_bytes: &[u8],
    protected: Option<&ProtectedRoot>,
    evaluator_owned: bool,
) -> Result<Prepared, SetupFailure> {
    let evidence_dir = home.join("evidence-root");
    let investigation = provision_investigation(&evidence_dir, investigation_bytes)?;
    let evidence = Evidence::initialize_qualified(&investigation).map_err(|error| {
        SetupFailure::Evidence(error, "Could not initialize qualified demo evidence.")
    })?;

    let expires = OffsetDateTime::now_utc() + time::Duration::hours(8);
    let token = protected
        .map(ProtectedRoot::token)
        .transpose()?
        .unwrap_or_else(uuid::Uuid::new_v4);
    let (mut supervisor, fixture) =
        Supervisor::start(home, root, state, expires, token, evaluator_owned)
            .map_err(|_| SetupFailure::Stage("Could not start the owned loopback fixture."))?;
    let credential_sources = record_credential_sources(home, &fixture.cookies)
        .map_err(|_| SetupFailure::Stage("Could not record the demo credential sources."))?;
    let instrument = Instrument::new(home, &fixture.runtime);
    instrument
        .stage(teapot)
        .map_err(|_| SetupFailure::Stage("Could not stage the qualified Teapot executable."))?;
    #[cfg(feature = "fault-injection")]
    let pass_until = scourge_core::fault::pass_window().map_or(expires, |seconds| {
        expires.min(OffsetDateTime::now_utc() + time::Duration::seconds(seconds.into()))
    });
    #[cfg(not(feature = "fault-injection"))]
    let pass_until = expires;
    let pass_digest = instrument
        .configure(fixture.address, pass_until, &fixture.cookies)
        .map_err(|_| SetupFailure::Stage("Could not configure the local Teapot project."))?;
    let origin = TargetOrigin::parse(&format!("http://{}", fixture.address))
        .map_err(|_| process::invalid())?;
    let manifest = EngagementDraft::parse_toml(DECLARATION)
        .and_then(|draft| {
            draft.accept(PassPin {
                reference: &"pass.development-fixture"
                    .parse()
                    .expect("demo pass reference"),
                digest: &pass_digest,
            })
        })
        .map_err(|_| process::invalid())?;
    let retained = retain_manifest(&evidence, &manifest)?;
    let pid = supervisor
        .start_engine()
        .map_err(|_| SetupFailure::Stage("Could not start the owned Teapot engine."))?;
    let engine = instrument
        .ready(pid)
        .map_err(|_| SetupFailure::Stage("Could not confirm the owned Teapot engine was ready."))?;
    let counter_before = protected
        .map(|_| instrument.request_counter())
        .transpose()?;
    let mut runtime = runtime(
        retained.clone(),
        investigation.clone(),
        &instrument,
        engine,
        origin.clone(),
        pass_digest.clone(),
        &manifest,
    );
    // Paths only: `bundle export` reads the values back to redact them.
    runtime.credential_sources = credential_sources;
    let adapter = Teapot::from_runtime(&runtime).map_err(|_| process::invalid())?;
    let sessions = VERIFIER_SESSIONS.map(|session| session.parse().expect("demo session name"));
    adapter
        .verifier_preflight(&sessions, RequiredEnforcement::None)
        .map_err(|error| SetupFailure::Native(error.code()))?;
    if let Some(protected) = protected {
        let identities = instrument.capture_identities(fixture.address)?;
        let counter_after = instrument.request_counter()?;
        let pass = fs::read(&instrument.pass)?;
        protected.write_prepared(PreparedMaterials {
            token,
            origin: &origin,
            teapot,
            investigation: investigation_bytes,
            declaration: DECLARATION,
            pass: &pass,
            manifest: &manifest,
            artifact: &retained,
            cookies: &fixture.cookies,
            identities,
            counter_before: counter_before.expect("protected preparation counter"),
            counter_after,
        })?;
    }
    fs::File::open(home)?.sync_all()?;
    fs::File::open(state.join("scourge"))?.sync_all()?;
    let control = workspace::DemoControl {
        socket: fixture.stop_socket,
        expires: expires.unix_timestamp(),
        token,
        evaluator_owned,
    };
    let teapot_authority = instrument.paths;
    let authority = Authority {
        teapot_projects: [(PROJECT.to_owned(), teapot_authority)].into(),
        verifier_runtime: [(ENGAGEMENT.to_owned(), runtime)].into(),
        demo: Some(control.authority()),
        ..Authority::default()
    };
    Ok(Prepared {
        supervisor,
        authority,
        control,
    })
}

/// Where the demo keeps the credential of each session it creates (INV-23):
/// one owner-only file per cookie value in the private runtime home, as an
/// operator's runtime file names them for `init --runtime`. The binding
/// records these paths, never the values; `bundle export` reads them back to
/// redact every value in place.
fn record_credential_sources(home: &Path, cookies: &[String; 6]) -> io::Result<Vec<PathBuf>> {
    use std::os::unix::fs::DirBuilderExt;
    let directory = home.join("credentials");
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let sources = AUTHENTICATED_SESSIONS
        .iter()
        .zip(cookies)
        .map(|(session, cookie)| {
            let path = directory.join(session);
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(cookie.as_bytes())?;
            file.sync_all()?;
            Ok(path)
        })
        .collect::<io::Result<Vec<_>>>()?;
    fs::File::open(&directory)?.sync_all()?;
    Ok(sources)
}

pub(crate) fn provision_investigation(
    root: &Path,
    binary: &[u8],
) -> io::Result<InvestigationAuthority> {
    let executable = root.join("investigation");
    let authority = InvestigationAuthority {
        executable,
        case_root: root.to_owned(),
        workspace_root: root.join("workspace"),
        import_root: root.join("import"),
        scratch_root: root.join("scratch"),
    };
    for path in [
        root,
        &authority.workspace_root,
        &authority.import_root,
        &authority.scratch_root,
    ] {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let mut executable = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&authority.executable)?;
    executable.write_all(binary)?;
    executable.sync_all()?;
    Ok(authority)
}

pub(crate) fn provision_hallpass(home: &Path, binary: &[u8]) -> io::Result<HallpassAuthority> {
    let authority = HallpassAuthority {
        executable: home.join("hallpass"),
        sha256: Sha256Digest::of(binary),
    };
    let mut executable = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&authority.executable)?;
    executable.write_all(binary)?;
    executable.sync_all()?;
    Ok(authority)
}

pub(crate) fn retain_manifest(
    evidence: &Evidence,
    manifest: &ManifestRevision,
) -> Result<ManifestArtifactPin, SetupFailure> {
    let capture = evidence.capture(&RunId::generate()).map_err(|error| {
        SetupFailure::Evidence(error, "Could not open the demo manifest capture.")
    })?;
    evidence
        .attach(&capture, 1, "engagement", manifest.canonical_bytes())
        .map_err(|error| SetupFailure::Evidence(error, "Could not attach the demo manifest."))?;
    let completed = evidence
        .finalize(&capture, Some(1), Completion::Complete, &["engagement"])
        .map_err(|error| SetupFailure::Evidence(error, "Could not seal the demo manifest."))?;
    let [original] = completed.original_artifacts.as_slice() else {
        return Err(process::invalid().into());
    };
    let retained = evidence
        .read_json(&original.artifact.artifact_id)
        .map_err(|error| {
            SetupFailure::Evidence(error, "Could not read back the sealed demo manifest.")
        })?
        .artifact;
    if retained.reference.digest != *manifest.digest() {
        return Err(process::invalid().into());
    }
    Ok(ManifestArtifactPin {
        kind: ManifestArtifactKind::EngagementManifest,
        reference: retained.reference,
        revision: retained.revision,
        size_bytes: retained.size_bytes,
        source_id: retained.source_id.parse().map_err(|_| process::invalid())?,
    })
}

fn runtime(
    artifact: ManifestArtifactPin,
    investigation: InvestigationAuthority,
    instrument: &Instrument,
    engine: BoundEngine,
    origin: TargetOrigin,
    pass_digest: scourge_core::canonical::Sha256Digest,
    manifest: &ManifestRevision,
) -> VerifierRuntimeAuthority {
    bound_runtime(
        artifact,
        investigation,
        instrument,
        engine,
        origin,
        pass_digest,
        manifest,
        EnvironmentKind::Simulated,
        Some(TrustedPrincipalSlot {
            principal: "alice".parse().expect("demo owner"),
            provenance: "scourge-demo".parse().expect("demo owner provenance"),
        }),
    )
}

/// The verifier runtime the demo and an operator runtime both bind: the
/// engagement's required custody, with separate verifier principals
/// (unconfined in shared custody), and the owner slot bound by the operator
/// when `owner` is given. An isolated binding records isolated custody only
/// for a run that finds the host's qualified worker boundary (INV-38).
#[allow(clippy::too_many_arguments)]
pub(crate) fn bound_runtime(
    artifact: ManifestArtifactPin,
    investigation: InvestigationAuthority,
    instrument: &Instrument,
    engine: BoundEngine,
    origin: TargetOrigin,
    pass_digest: scourge_core::canonical::Sha256Digest,
    manifest: &ManifestRevision,
    environment_kind: EnvironmentKind,
    owner: Option<TrustedPrincipalSlot>,
) -> VerifierRuntimeAuthority {
    VerifierRuntimeAuthority {
        oob: None,
        manifest: ManifestAuthority {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
            canonical_bytes: manifest.canonical_bytes().to_vec(),
            artifact,
        },
        pass: PassAuthority {
            path: instrument.pass.clone(),
            digest: pass_digest,
        },
        teapot: instrument.paths.clone(),
        engine,
        investigation,
        target: manifest.target_version().clone(),
        origin,
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind,
        custody: manifest.settings().required_custody,
        target_isolation: match manifest.settings().required_custody {
            Custody::Shared => TargetIsolation::SeparatePrincipalsUnconfined,
            Custody::Isolated => TargetIsolation::SeparatePrincipals,
        },
        registry: None,
        principal_slots: owner
            .map(|slot| ("owner".parse().expect("owner slot"), slot))
            .into_iter()
            .collect(),
        hallpass: None,
        exploration: None,
    }
}

pub(crate) enum SetupFailure {
    Io,
    Stage(&'static str),
    Evidence(EvidenceError, &'static str),
    Native(ErrorCode),
    Guide(workspace::managed_guide::Error),
}

impl From<io::Error> for SetupFailure {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

impl SetupFailure {
    /// What went wrong underneath the fixed message, for callers that name it.
    pub(crate) fn cause(&self) -> String {
        match self {
            Self::Io => "local I/O failed".to_owned(),
            Self::Stage(message) => (*message).to_owned(),
            Self::Evidence(error, _) => error.to_string(),
            Self::Native(code) => format!("{code:?}"),
            Self::Guide(_) => "the managed guide failed".to_owned(),
        }
    }

    /// The error code this failure reports, for callers outside the demo.
    pub(crate) fn code(&self) -> ErrorCode {
        match self {
            Self::Io | Self::Stage(_) => ErrorCode::DependencyUnavailable,
            Self::Evidence(error, _) => error.code(),
            Self::Native(code) => *code,
            Self::Guide(_) => ErrorCode::IntegrityFailure,
        }
    }

    fn response(self, context: &Context) -> ResponseV1 {
        match self {
            Self::Io => refuse(
                context,
                ErrorCode::DependencyUnavailable,
                "Could not prepare the local demo runtime.",
            ),
            Self::Stage(message) => refuse(context, ErrorCode::DependencyUnavailable, message),
            Self::Evidence(error, message) => refuse(context, error.code(), message),
            Self::Native(code) => refuse(
                context,
                code,
                "The owned Teapot engine did not pass the verifier readiness checks.",
            ),
            Self::Guide(error) => {
                use workspace::managed_guide::Error;
                let code = match error {
                    Error::Ambiguous | Error::Edited | Error::UnsafePath => {
                        ErrorCode::IntegrityFailure
                    }
                    Error::Busy => ErrorCode::ConflictingRun,
                    Error::Io(_) => ErrorCode::DependencyUnavailable,
                };
                refuse(context, code, "Check AGENTS.md before starting the demo.")
            }
        }
    }
}

fn refuse(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    let mut response = context.failure(code, message, CommitStatus::NotCommitted, Effect::None);
    response.next.push(context.action(
        ActionEffect::None,
        ["demo", "--help"].map(|value| value.parse().expect("valid argv")),
    ));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared_owner(
        evaluator_owned: bool,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        workspace::DemoControl,
        workspace::DemoWorkspace,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        workspace::create_demo_root(&root).unwrap();
        let mut reservation = workspace::check_demo_root(&root, &state).unwrap();
        reservation.reserve().unwrap();
        let control = workspace::DemoControl {
            socket: temp.path().join("stop.sock"),
            expires: 4_102_444_800,
            token: uuid::Uuid::new_v4(),
            evaluator_owned,
        };
        let draft = EngagementDraft::parse_toml(DECLARATION).unwrap();
        let reference = draft.settings().pass_ref.clone();
        let digest = scourge_core::canonical::Sha256Digest::of(b"pass");
        let manifest = draft
            .accept(PassPin {
                reference: &reference,
                digest: &digest,
            })
            .unwrap();
        let teapot = workspace::TeapotProjectAuthority {
            executable: "/never-open/teapot".into(),
            project: "/never-open/project".into(),
            home: "/never-open/home".into(),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
            wrapper: false,
        };
        let runtime = VerifierRuntimeAuthority {
            oob: None,
            manifest: ManifestAuthority {
                revision: manifest.revision(),
                digest: manifest.digest().clone(),
                canonical_bytes: manifest.canonical_bytes().to_vec(),
                artifact: ManifestArtifactPin {
                    kind: ManifestArtifactKind::EngagementManifest,
                    reference: scourge_core::wire::Artifact {
                        artifact_id: "art_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                        digest: manifest.digest().clone(),
                    },
                    revision: 1,
                    size_bytes: manifest.canonical_bytes().len(),
                    source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                },
            },
            pass: PassAuthority {
                path: "/never-open/pass".into(),
                digest,
            },
            teapot,
            engine: BoundEngine {
                instance: "engine".parse().unwrap(),
                project_id: "project".parse().unwrap(),
                enforced: true,
                policy_locked: true,
            },
            investigation: InvestigationAuthority {
                executable: "/never-open/investigation".into(),
                case_root: "/never-open/evidence".into(),
                workspace_root: "/never-open/evidence/workspace".into(),
                import_root: "/never-open/import".into(),
                scratch_root: "/never-open/scratch".into(),
            },
            target: manifest.target_version().clone(),
            origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
            paired_origin: None,
            credential_sources: Vec::new(),
            environment_kind: EnvironmentKind::Simulated,
            custody: Custody::Shared,
            target_isolation: TargetIsolation::SeparatePrincipalsUnconfined,
            registry: None,
            principal_slots: Default::default(),
            hallpass: None,
            exploration: None,
        };
        let authority = Authority {
            verifier_runtime: [(ENGAGEMENT.to_owned(), runtime)].into(),
            demo: Some(control.authority()),
            ..Authority::default()
        };
        reservation
            .prepare(ENGAGEMENT, DECLARATION, authority)
            .unwrap();
        (temp, root, state, control, reservation)
    }

    /// bn-160r: each demo session's cookie is in its own owner-only file in
    /// the private runtime home, and the paths say nothing of the values.
    #[test]
    fn the_demo_records_an_owner_only_source_for_each_session_credential() {
        let temp = tempfile::tempdir().unwrap();
        let cookies = std::array::from_fn(|at| format!("cookie-value-{at}"));
        let sources = record_credential_sources(temp.path(), &cookies).unwrap();
        assert_eq!(sources.len(), AUTHENTICATED_SESSIONS.len());
        let directory = temp.path().join("credentials");
        assert_eq!(
            fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for ((source, session), cookie) in sources.iter().zip(AUTHENTICATED_SESSIONS).zip(&cookies)
        {
            assert_eq!(source, &directory.join(session));
            assert_eq!(fs::read_to_string(source).unwrap(), *cookie);
            assert_eq!(
                fs::metadata(source).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!source.to_str().unwrap().contains("cookie-value"));
        }
        // A second preparation in the same home never overwrites a source.
        assert!(record_credential_sources(temp.path(), &cookies).is_err());
    }

    #[test]
    fn resume_refuses_a_persisted_lifecycle_owner_mismatch() {
        for persisted_evaluator_owned in [false, true] {
            let (_temp, _root, _state, control, mut reservation) =
                prepared_owner(persisted_evaluator_owned);
            let response = resume(
                &Context::default(),
                &mut reservation,
                false,
                None,
                Some(&control),
                !persisted_evaluator_owned,
            )
            .unwrap();
            assert_eq!(response.error.unwrap().code, ErrorCode::UsageError);
        }
    }

    #[test]
    fn evaluator_stop_refuses_each_mismatched_control_commitment() {
        let (_temp, root, state, control, _reservation) = prepared_owner(true);
        // The matching commitment reaches the socket command, which fails
        // because this test intentionally did not start a supervisor.
        assert_eq!(
            stop_evaluator(Context::default(), &root, &state, &control)
                .error
                .unwrap()
                .code,
            ErrorCode::DependencyUnavailable,
        );
        for changed in [
            workspace::DemoControl {
                token: uuid::Uuid::new_v4(),
                ..control.clone()
            },
            workspace::DemoControl {
                socket: root.join("wrong.sock"),
                ..control.clone()
            },
            workspace::DemoControl {
                expires: control.expires + 1,
                ..control.clone()
            },
        ] {
            assert_eq!(
                stop_evaluator(Context::default(), &root, &state, &changed)
                    .error
                    .unwrap()
                    .code,
                ErrorCode::IntegrityFailure,
            );
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum StartFault {
        WorkspacePublish,
        GuidePublish,
        Activate,
    }

    #[test]
    fn failed_evaluator_start_sends_stop_but_ordinary_start_remains_retryable() {
        for evaluator_owned in [false, true] {
            for fault in [
                StartFault::WorkspacePublish,
                StartFault::GuidePublish,
                StartFault::Activate,
            ] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().join("workspace");
                let state = temp.path().join("state");
                fs::create_dir(&state).unwrap();
                workspace::create_demo_root(&root).unwrap();
                let mut reservation = workspace::check_demo_root(&root, &state).unwrap();
                let control = workspace::DemoControl {
                    socket: temp.path().join("stop.sock"),
                    expires: 4_102_444_800,
                    token: uuid::Uuid::new_v4(),
                    evaluator_owned,
                };
                let persisted = control.authority();
                let origin = TargetOrigin::parse("http://127.0.0.1:1").unwrap();
                let mut actions = Vec::new();

                let response = complete_startup(
                    Startup {
                        context: &Context::default(),
                        reservation: &mut reservation,
                        managed_guide: false,
                        protected: None,
                        persisted: &persisted,
                        control: &control,
                        origin: &origin,
                    },
                    |_, _, _| match fault {
                        StartFault::WorkspacePublish => Err(
                            workspace::DemoPublishError::Workspace(workspace::WorkspaceError::Io(
                                io::Error::other("injected publish failure"),
                            )),
                        ),
                        StartFault::GuidePublish => Err(workspace::DemoPublishError::Guide(
                            workspace::managed_guide::Error::Edited,
                        )),
                        StartFault::Activate => Ok(None),
                    },
                    |_, action| {
                        actions.push(action);
                        if matches!(
                            (fault, action),
                            (StartFault::Activate, supervisor::Action::Activate)
                        ) {
                            Err(io::Error::other("injected activation failure"))
                        } else {
                            Ok(())
                        }
                    },
                );

                assert!(response.error.is_some(), "{evaluator_owned} {fault:?}");
                let mut expected = if matches!(fault, StartFault::Activate) {
                    vec![supervisor::Action::Activate]
                } else {
                    Vec::new()
                };
                if evaluator_owned {
                    expected.push(supervisor::Action::Stop);
                }
                assert_eq!(actions, expected, "{evaluator_owned} {fault:?}");
            }
        }
    }
}
