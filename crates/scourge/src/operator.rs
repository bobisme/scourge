//! `scourge init PATH --engagement FILE --runtime FILE`: bind an external
//! target with the same verifier runtime the demo builds for its fixture
//! (plan §3.3, §8.3, INV-21, INV-23, INV-43).
//!
//! The operator runs the target, approves a Hallpass pass, and writes one
//! credential source per Teapot session outside the inspected tree. Scourge
//! checks the runtime file, stages the pinned executables in the operator's
//! private home, provisions the verifier's Teapot project and Investigation
//! evidence root there, starts the engine, retains the accepted manifest,
//! runs the verifier preflight, and only then publishes the binding.

use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

use scourge_core::{
    canonical::Sha256Digest,
    engagement::{EngagementDraft, PassPin},
    evidence::Evidence,
    response::Context,
    teapot::Teapot,
    wire::{ActionEffect, Advice, AdviceLevel, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{
        self, Authority, FieldRefusal, TrustedPrincipalSlot,
        operator::{CredentialKind, OperatorRuntime, RuntimeRefusal, SessionCredential},
    },
};
use serde_json::json;

use crate::demo::{
    self,
    instrument::{Instrument, OperatorMacro, SessionAuth},
};

const PROVENANCE: &str = "operator-runtime";

pub(crate) fn init(
    context: Context,
    path: &Path,
    state: &Path,
    name: &str,
    declaration: &[u8],
    runtime_file: &Path,
    managed_guide: bool,
) -> ResponseV1 {
    if let Err(error) = workspace::check_declaration(name, declaration) {
        return crate::workspace_failure(&context, error);
    }
    let draft = match EngagementDraft::parse_toml(declaration)
        .or_else(|_| EngagementDraft::parse_json(declaration))
    {
        Ok(draft) => draft,
        Err(error) => {
            return refused(
                &context,
                ErrorCode::SchemaInvalid,
                FieldRefusal::engagement(&error),
            );
        }
    };
    let root = match workspace::operator::inspected_root(path) {
        Ok(root) => root,
        Err(refusal) => return refusal_response(&context, refusal),
    };
    if root.join("scourge.toml").symlink_metadata().is_ok() {
        return failure(
            &context,
            ErrorCode::WorkspaceUnbound,
            "Choose a new or unbound workspace directory for init.",
        );
    }
    let runtime = match workspace::operator::load_runtime(runtime_file, &root, &draft) {
        Ok(runtime) => runtime,
        Err(refusal) => return refusal_response(&context, refusal),
    };
    let Ok(teapot) = demo::instrument::qualified_bytes(&runtime.teapot) else {
        return refusal_response(
            &context,
            runtime_refusal(
                ErrorCode::DependencyUnavailable,
                "executables.teapot",
                "is not the qualified Teapot executable (its digest differs from the pinned build)",
            ),
        );
    };
    let Ok(investigation) = Evidence::qualified_executable_bytes(&runtime.investigation) else {
        return refusal_response(
            &context,
            runtime_refusal(
                ErrorCode::DependencyUnavailable,
                "executables.investigation",
                "is not the qualified Investigation executable (its digest differs from the pinned build)",
            ),
        );
    };
    let hallpass = match runtime.hallpass.as_deref().map(std::fs::read) {
        None => None,
        Some(Ok(bytes))
            if Sha256Digest::of(&bytes).as_str() == scourge_core::hallpass::PINNED_SHA256 =>
        {
            Some(bytes)
        }
        Some(_) => {
            return refusal_response(
                &context,
                runtime_refusal(
                    ErrorCode::DependencyUnavailable,
                    "executables.hallpass",
                    "is not the pinned Hallpass executable (its digest differs from the pinned build)",
                ),
            );
        }
    };
    let pass_digest = Sha256Digest::of(&runtime.pass_bytes);
    let pass_ref = draft.settings().pass_ref.clone();
    let project = draft.settings().instrument.project.as_str().to_owned();
    let required_enforcement = draft.settings().required_enforcement;
    let manifest = match draft.accept(PassPin {
        reference: &pass_ref,
        digest: &pass_digest,
    }) {
        Ok(manifest) => manifest,
        Err(error) => {
            return refused(
                &context,
                ErrorCode::SchemaInvalid,
                FieldRefusal::engagement(&error),
            );
        }
    };

    if let Err(error) = fs::DirBuilder::new().mode(0o700).create(&runtime.home)
        && error.kind() != std::io::ErrorKind::AlreadyExists
    {
        return crate::name_cause(
            setup_failure(
                &context,
                ErrorCode::DependencyUnavailable,
                "Could not create the operator runtime home.",
            ),
            io_cause(&error),
        );
    }
    let instrument = Instrument::operator(&runtime.home, &runtime.pass);
    let run_dir = runtime.home.join("run");
    if let Err(error) = fs::DirBuilder::new()
        .mode(0o700)
        .create(&run_dir)
        .and_then(|()| instrument.stage(&teapot))
    {
        return crate::name_cause(
            setup_failure(
                &context,
                ErrorCode::DependencyUnavailable,
                "Could not stage the qualified Teapot executable in the runtime home.",
            ),
            io_cause(&error),
        );
    }
    let investigation = match demo::provision_investigation(
        &runtime.home.join("evidence-root"),
        &investigation,
    ) {
        Ok(investigation) => investigation,
        Err(error) => {
            return crate::name_cause(
                setup_failure(
                    &context,
                    ErrorCode::DependencyUnavailable,
                    "Could not stage the qualified Investigation executable in the runtime home.",
                ),
                io_cause(&error),
            );
        }
    };
    let evidence = match Evidence::initialize_qualified(&investigation) {
        Ok(evidence) => evidence,
        Err(error) => {
            return crate::name_cause(
                setup_failure(
                    &context,
                    error.code(),
                    "Could not initialize the qualified evidence root.",
                ),
                &error,
            );
        }
    };
    let retained = match demo::retain_manifest(&evidence, &manifest) {
        Ok(retained) => retained,
        Err(error) => {
            let cause = error.cause();
            return crate::name_cause(
                setup_failure(
                    &context,
                    error.code(),
                    "Could not retain the accepted engagement manifest.",
                ),
                cause,
            );
        }
    };
    let operator_macros: Vec<OperatorMacro> = runtime
        .registry
        .iter()
        .flat_map(|registry| &registry.resources)
        .map(|(name, resource)| OperatorMacro {
            name: scourge_core::operator_registry::operator_macro(name),
            method: resource.create.method.clone(),
            // The dry-run macro is never sent: a `{nonce}` stands as text.
            // A setup value stands as text too (M3.7).
            collection: scourge_core::operator_registry::put_nonce(
                &scourge_core::operator_registry::blank_setup(&resource.create.path),
                "nonce",
            ),
        })
        // Each fetch route's dry-run macro sizes an outbound-fetch run
        // against the pass (bn-ueo7). It is never sent.
        .chain(
            runtime
                .registry
                .iter()
                .flat_map(|registry| &registry.fetches)
                .map(|(name, fetch)| OperatorMacro {
                    name: scourge_core::operator_registry::fetch_macro(name),
                    method: fetch.method.clone(),
                    collection: fetch.path.clone(),
                }),
        )
        .collect();
    let session_values: Vec<String> = runtime
        .credentials
        .iter()
        .map(SessionCredential::value)
        .collect();
    if instrument
        .provision(
            &runtime.host,
            runtime.origin.as_str(),
            runtime
                .credentials
                .iter()
                .zip(&session_values)
                .map(|(credential, value)| {
                    (
                        credential.session.as_str(),
                        match &credential.kind {
                            CredentialKind::Cookie(cookie) => SessionAuth::Cookie(cookie),
                            CredentialKind::Header { name, .. } => SessionAuth::Header(name),
                        },
                        value.as_str(),
                    )
                }),
            &operator_macros,
        )
        .is_err()
    {
        return setup_failure(
            &context,
            ErrorCode::DependencyUnavailable,
            "Could not provision the verifier's Teapot project and sessions.",
        );
    }
    if let Some(oob) = &runtime.oob
        && instrument
            .bind_oob(&oob.server, &oob.pin, oob.secret.expose())
            .is_err()
    {
        return setup_failure(
            &context,
            ErrorCode::DependencyUnavailable,
            "Could not make the verifier's Teapot project a client of the oob server.",
        );
    }
    let engine = match instrument
        .start_detached()
        .and_then(|pid| instrument.ready(pid))
    {
        Ok(engine) => engine,
        Err(_) => {
            let _ = instrument.stop();
            return setup_failure(
                &context,
                ErrorCode::DependencyUnavailable,
                "Could not start and confirm the verifier's Teapot engine with the pass.",
            );
        }
    };
    let owner = runtime.owner.clone().map(|principal| TrustedPrincipalSlot {
        principal,
        provenance: PROVENANCE.parse().expect("provenance text"),
    });
    let mut bound = demo::bound_runtime(
        retained,
        investigation,
        &instrument,
        engine,
        runtime.origin.clone(),
        pass_digest,
        &manifest,
        runtime.environment,
        owner,
    );
    bound.registry = runtime.registry.clone();
    // The agent's exploration project, read only for lead hints. It runs
    // the same qualified Teapot build as the verifier's project, staged in
    // the operator's home; Scourge never starts or stops its engine.
    bound.exploration =
        runtime
            .exploration
            .as_ref()
            .map(|exploration| workspace::TeapotProjectAuthority {
                executable: instrument.paths.executable.clone(),
                project: exploration.project.clone(),
                home: exploration.home.clone(),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: exploration.runtime_dir.clone(),
                wrapper: instrument.paths.wrapper,
            });
    // The pinned Hallpass observes the pass before each run and reads the
    // ledger Teapot's own counters cannot (INV-45, plan 7.4).
    if let Some(bytes) = &hallpass {
        let Ok(admitted) = demo::provision_hallpass(&runtime.home, bytes) else {
            let _ = instrument.stop();
            return setup_failure(
                &context,
                ErrorCode::DependencyUnavailable,
                "Could not stage the pinned Hallpass executable in the runtime home.",
            );
        };
        bound.hallpass = Some(admitted);
    }
    bound.paired_origin = runtime.paired_origin.clone();
    // Where each bound credential value lives, by path only: an export reads
    // them to redact every one of them from a bundle (INV-23).
    bound.credential_sources = runtime
        .credentials
        .iter()
        .map(|credential| credential.source.clone())
        .chain(runtime.oob.iter().map(|oob| oob.source.clone()))
        .collect();
    bound.oob = runtime.oob.as_ref().map(|oob| workspace::OobAuthority {
        server: oob.server.clone(),
        pin: oob.pin.clone(),
        excluded_sources: oob.excluded_sources.clone(),
    });
    let preflight = Teapot::from_runtime(&bound)
        .map_err(|error| (error.code(), None))
        .and_then(|adapter| {
            adapter
                .verifier_preflight(&runtime.verifier_sessions, required_enforcement)
                .map(|_| ())
                .map_err(|refusal| (refusal.code(), Some(refusal.reason)))
        });
    if let Err((code, reason)) = preflight {
        let _ = instrument.stop();
        // Required enforcement the instrument cannot give names itself, not
        // a generic readiness failure (INV-17).
        return setup_failure(
            &context,
            code,
            reason
                .and_then(|reason| reason.enforcement_message())
                .unwrap_or(
                    "The verifier's Teapot engine did not pass the verifier readiness checks.",
                ),
        );
    }
    // The oob client dials its server through the pass: a pass that does
    // not list the server's API, or a server that answers with another pin,
    // is found here rather than in a run (bn-3pt6).
    if runtime.oob.is_some()
        && scourge_core::collector::bound(&bound, "bind")
            .and_then(|collector| scourge_core::collector::ready(collector.as_ref()))
            .is_err()
    {
        let _ = instrument.stop();
        return setup_failure(
            &context,
            ErrorCode::DependencyUnavailable,
            "The verifier's Teapot project could not reach the oob server: the pass must list the server's API, and the server must answer with the bound pin.",
        );
    }
    let authority = Authority {
        teapot_projects: [(project, instrument.paths.clone())].into(),
        verifier_runtime: [(name.to_owned(), bound)].into(),
        ..Authority::default()
    };
    let (bound_workspace, guide) =
        match workspace::init_bound(&root, state, name, declaration, authority, managed_guide) {
            Ok(value) => value,
            Err(error) => {
                let _ = instrument.stop();
                return crate::workspace_failure(&context, error);
            }
        };
    success(
        context,
        &bound_workspace,
        name,
        &runtime,
        &instrument,
        guide,
    )
}

fn success(
    mut context: Context,
    workspace: &workspace::BoundWorkspace,
    name: &str,
    runtime: &OperatorRuntime,
    instrument: &Instrument,
    guide: Option<Result<workspace::managed_guide::Receipt, workspace::managed_guide::Error>>,
) -> ResponseV1 {
    context.workspace = workspace.root.to_str().and_then(|path| path.parse().ok());
    context.engagement = name.parse().ok();
    let mut response = match guide {
        Some(Err(error)) => crate::managed_guide::write_failure(&context, error),
        Some(Ok(receipt)) => {
            let mut response = context.success("bound");
            response.extensions.insert(
                "managed_guide".into(),
                crate::managed_guide::receipt_json(receipt),
            );
            response
        }
        None => context.success("bound"),
    };
    response.engagement = context.engagement.clone();
    response.extensions.insert(
        "engagements".into(),
        workspace.engagements().collect::<Vec<_>>().into(),
    );
    response.extensions.insert(
        "verifier_runtime".into(),
        json!({
            "status": "bound",
            "origin": runtime.origin.as_str(),
            "pass_sha256": Sha256Digest::of(&runtime.pass_bytes).as_str(),
            "sessions": runtime
                .verifier_sessions
                .iter()
                .map(|session| session.as_str())
                .collect::<Vec<_>>(),
            "owner": runtime.owner.as_ref().map(|owner| owner.as_str()),
            "custody": workspace.authority.verifier_runtime.get(name).map(|bound| bound.custody),
            "target_isolation": workspace
                .authority
                .verifier_runtime
                .get(name)
                .map(|bound| bound.target_isolation),
            "oob_server": runtime.oob.as_ref().map(|oob| oob.server.as_str()),
            "exploration_project": runtime
                .exploration
                .as_ref()
                .map(|exploration| exploration.project.display().to_string()),
            "registry": runtime.registry.as_ref().map(|registry| json!({
                "digest": registry.digest.as_str(),
                "resources": registry.resources.keys().collect::<Vec<_>>(),
                "identity_path": registry.identity_path,
            })),
        }),
    );
    // Scourge started the engine and never stops it on its own: the
    // operator does, outside the agent's path (INV-43).
    let stop = instrument.stop_argv();
    response.extensions.insert(
        "host_steps".into(),
        json!([{
            "purpose": "Stop the verifier's Teapot engine when the engagement ends.",
            "argv": stop,
        }]),
    );
    if let Ok(message) = "Scourge started the verifier's Teapot engine in the background. It runs until the operator stops it; host_steps holds the stop command. A restarted engine needs a new binding.".parse() {
        response.advice.push(Advice {
            level: AdviceLevel::Info,
            r#type: "operator-host-step".parse().expect("advice type"),
            message,
        });
    }
    // An isolated binding is the operator's side of the printed worker
    // boundary. Each run still needs the host's qualification record for
    // this scourge and that boundary (INV-38).
    let isolated = workspace
        .authority
        .verifier_runtime
        .get(name)
        .is_some_and(|bound| bound.custody == scourge_core::wire::Custody::Isolated);
    let message = format!(
        "Isolated custody: run the agent only in the worker boundary that status --details setup prints. Each verify and retest needs this host's qualification record for this scourge and that boundary: {}",
        crate::qualification::RECIPE
    );
    if let (true, Ok(message)) = (isolated, message.parse()) {
        response.advice.push(Advice {
            level: AdviceLevel::Info,
            r#type: "isolated-qualification".parse().expect("advice type"),
            message,
        });
    }
    response.next = vec![context.action(
        ActionEffect::None,
        ["status", "--details", "setup"].map(|word| word.parse().expect("argv")),
    )];
    response
}

fn runtime_refusal(code: ErrorCode, field: &str, problem: &str) -> RuntimeRefusal {
    RuntimeRefusal {
        code,
        refusal: FieldRefusal {
            source: "runtime",
            field: field.to_owned(),
            problem: problem.to_owned(),
        },
    }
}

fn refusal_response(context: &Context, refusal: RuntimeRefusal) -> ResponseV1 {
    refused(context, refusal.code, refusal.refusal)
}

fn refused(context: &Context, code: ErrorCode, refusal: FieldRefusal) -> ResponseV1 {
    let mut response = failure(context, code, "The operator runtime binding was refused.");
    crate::name_field(&mut response, &refusal);
    response
}

fn failure(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    let mut response = context.failure(code, message, CommitStatus::NotCommitted, Effect::None);
    response.next.push(context.action(
        ActionEffect::None,
        ["init", "--help"].map(|word| word.parse().expect("argv")),
    ));
    response
}

/// A failure after provisioning began: nothing is bound, and the home may
/// hold a partial project. The operator retries with a new or empty home.
fn setup_failure(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    let mut response = failure(context, code, message);
    if let Ok(text) =
        "Nothing was bound. Inspect or remove the runtime home, then retry with a new or empty home."
            .parse()
    {
        response.advice.push(Advice {
            level: AdviceLevel::Warn,
            r#type: "operator-runtime-home".parse().expect("advice type"),
            message: text,
        });
    }
    response
}

/// An I/O failure as an operator-readable cause: the error kind and the OS
/// text, never a path.
fn io_cause(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{} (os error {code})", error.kind()),
        None => error.kind().to_string(),
    }
}

#[cfg(test)]
mod cause_tests {
    use super::io_cause;

    /// bn-7bam: a full disk or an exceeded quota is named, with no path.
    #[test]
    fn a_setup_io_failure_names_the_os_condition() {
        let quota = io_cause(&std::io::Error::from_raw_os_error(122));
        assert_eq!(quota, "quota exceeded (os error 122)");
        let full = io_cause(&std::io::Error::from_raw_os_error(28));
        assert!(full.contains("os error 28"), "{full}");
        let plain = io_cause(&std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "/secret/p",
        ));
        assert_eq!(plain, "timed out");
    }
}
