//! Test-only writer for `scripts/storage-fault.py` (plan §9.1, INV-26).
//!
//! The `scourge` CLI closes its store before it prints, and closing checkpoints
//! the log into the main file. That would hide a missing log flush. This driver
//! keeps one connection open across several commits and prints an
//! acknowledgement line after each one, so the harness sees acknowledgements
//! that precede any checkpoint. It uses the same store call as `lead add`.
//!
//! Usage: `storage_fault_driver WORKSPACE STATE ENGAGEMENT COUNT`

use std::{collections::BTreeMap, io::Write, path::PathBuf};

use scourge_core::{
    domain::{LeadOrigin, LeadRevision},
    ids::{EngagementId, LeadId},
    workspace,
};

fn main() {
    let mut args = std::env::args().skip(1);
    let root: PathBuf = args.next().expect("workspace").into();
    let state: PathBuf = args.next().expect("state").into();
    let engagement: EngagementId = args
        .next()
        .expect("engagement")
        .parse()
        .expect("engagement id");
    let count: usize = args.next().expect("count").parse().expect("count");
    let bound = workspace::select(&root, Some(&root), &state).expect("bound workspace");
    let mut store = bound.open_coordination_writer().expect("writer");
    let mut out = std::io::stdout().lock();
    for number in 1..=count {
        let lead_id = LeadId::generate();
        let lead = LeadRevision {
            fetch: None,
            lead_id: lead_id.clone(),
            revision: 1,
            text: format!("driver observation {number}")
                .parse()
                .expect("text"),
            class: None,
            property: None,
            slots: BTreeMap::new(),
            proposed_policy: None,
            origin: LeadOrigin::Local,
            source_ref: None,
            endpoint: None,
            flow_ids: Vec::new(),
            producer_confidence: None,
        };
        let revision = store
            .append_lead_revision(&engagement, &lead)
            .expect("commit");
        // The commit returned: this line is the acknowledgement.
        writeln!(
            out,
            "{{\"ok\":true,\"result\":\"lead-added\",\"lead\":{{\"id\":\"{}\"}},\"revision\":{revision}}}",
            lead_id.as_str()
        )
        .expect("acknowledge");
        out.flush().expect("flush");
    }
}
