//! Scourge domain values and frozen JSON contracts.

pub mod bundle;
pub mod canonical;
pub mod collector;
pub mod coverage;
mod declaration;
pub mod domain;
pub mod engagement;
pub mod engagement_check;
pub mod engagement_draft;
pub mod evidence;
#[cfg(feature = "fault-injection")]
pub mod fault;
pub mod flock;
pub mod hallpass;
pub mod ids;
mod json_input;
mod operations;
pub mod operator_registry;
pub mod planning;
pub mod policy;
pub mod preflight;
pub mod ranking;
pub mod release;
pub mod report;
pub mod request;
pub mod response;
pub mod rounds;
pub mod store;
pub mod surface;
pub mod teapot;
pub mod template;
mod toml_input;
pub mod verification;
pub mod wire;
pub mod workspace;

pub use declaration::{DeclarationError, DeclarationIssue, is_schema_stanza};
pub use operations::{
    RegistryRoute, RouteRole, documented_reads, read_route_path, registered_resources,
    resource_routes, untested_read_routes,
};

#[cfg(test)]
mod fault_injection_tests {
    /// The crash-matrix hooks exist only in the runner's instrumented build.
    /// This build is the one `cargo test --workspace` makes, so no workspace
    /// member may turn the feature on through feature unification.
    #[test]
    fn ordinary_builds_carry_no_fault_hooks() {
        assert!(!std::hint::black_box(cfg!(feature = "fault-injection")));
    }
}

#[cfg(test)]
pub(crate) mod execution_effects {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Clone, Debug, Default)]
    pub(crate) struct ExecutionEffects(Arc<Counters>);

    #[derive(Debug, Default)]
    struct Counters {
        store_writer: AtomicUsize,
        evidence_access: AtomicUsize,
        evidence_capture: AtomicUsize,
        evidence_attachment: AtomicUsize,
        evidence_finalize: AtomicUsize,
        teapot_process: AtomicUsize,
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    pub(crate) struct Snapshot {
        pub store_writer: usize,
        pub evidence_access: usize,
        pub evidence_capture: usize,
        pub evidence_attachment: usize,
        pub evidence_finalize: usize,
        pub teapot_process: usize,
    }

    impl ExecutionEffects {
        pub(crate) fn store_writer(&self) {
            self.0.store_writer.fetch_add(1, Ordering::Relaxed);
        }

        pub(crate) fn evidence_access(&self) {
            self.0.evidence_access.fetch_add(1, Ordering::Relaxed);
        }

        pub(crate) fn evidence_capture(&self) {
            self.0.evidence_capture.fetch_add(1, Ordering::Relaxed);
        }

        pub(crate) fn evidence_attachment(&self) {
            self.0.evidence_attachment.fetch_add(1, Ordering::Relaxed);
        }

        pub(crate) fn evidence_finalize(&self) {
            self.0.evidence_finalize.fetch_add(1, Ordering::Relaxed);
        }

        pub(crate) fn teapot_process(&self) {
            self.0.teapot_process.fetch_add(1, Ordering::Relaxed);
        }

        pub(crate) fn snapshot(&self) -> Snapshot {
            Snapshot {
                store_writer: self.0.store_writer.load(Ordering::Relaxed),
                evidence_access: self.0.evidence_access.load(Ordering::Relaxed),
                evidence_capture: self.0.evidence_capture.load(Ordering::Relaxed),
                evidence_attachment: self.0.evidence_attachment.load(Ordering::Relaxed),
                evidence_finalize: self.0.evidence_finalize.load(Ordering::Relaxed),
                teapot_process: self.0.teapot_process.load(Ordering::Relaxed),
            }
        }
    }
}

#[cfg(test)]
#[path = "../build_support/registry.rs"]
mod registry;
