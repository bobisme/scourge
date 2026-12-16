//! Test-only driver for `scripts/cli-bench.py` (M2.9.2, plan §9.1, evaluation §12).
//!
//! `seed` builds the benchmark's data set through the same store calls the CLI
//! uses: every lead is one `lead add` transaction (revision 1 and its
//! attributed "lead created" event, `compare_and_set_lead_revision_with_event`),
//! some leads get a `lead set` revision and some are deferred
//! (`append_lead_event`). Each lead carries its evidence links as Teapot flow
//! references, the links `lead add --flow` records. The CLI would need a live
//! Teapot to resolve those flows, so the driver writes them through the store
//! call directly; class, property and slot values are ones the CLI accepts for
//! the development fixture's engagement.
//!
//! `hold` is the slow snapshot export that pins its snapshot: it opens the
//! product's read store, takes one read snapshot, prints a line once it is
//! reading, then copies every lead's detail in pages, pausing between pages,
//! so the read transaction stays open for the requested time. Plan §9.1 says
//! an export must not do this; the benchmark does it on purpose to measure the
//! write-ahead log while a reader pins it, and what happens after the reader
//! lets go. `export` is the same export done as §9.1 requires: the rows are
//! copied in one short snapshot and the slow part runs after it is released.
//!
//! Usage:
//!   cli_bench_driver seed WORKSPACE STATE ENGAGEMENT LEADS LINKS_PER_LEAD
//!   cli_bench_driver hold WORKSPACE STATE ENGAGEMENT SECONDS
//!   cli_bench_driver export WORKSPACE STATE ENGAGEMENT SECONDS

use std::{
    collections::BTreeMap,
    io::Write,
    path::PathBuf,
    time::{Duration, Instant},
};

use scourge_core::{
    domain::{LeadEvent, LeadEventKind, LeadOrigin, LeadRevision},
    ids::{EngagementId, LeadId, WireText},
    wire::Timestamp,
    workspace,
};
use serde_json::{Value, json};

fn wire(value: &str) -> WireText {
    value.parse().expect("wire text")
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().expect("mode: seed or hold");
    let root: PathBuf = args.next().expect("workspace").into();
    let state: PathBuf = args.next().expect("state").into();
    let engagement: EngagementId = args
        .next()
        .expect("engagement")
        .parse()
        .expect("engagement id");
    let bound = workspace::select(&root, Some(&root), &state).expect("bound workspace");
    match mode.as_str() {
        "seed" => {
            let leads: u64 = args.next().expect("leads").parse().expect("leads");
            let links: u64 = args.next().expect("links").parse().expect("links");
            seed(&bound, &engagement, leads, links);
        }
        "hold" | "export" => {
            let seconds: f64 = args.next().expect("seconds").parse().expect("seconds");
            hold(
                &bound,
                &engagement,
                Duration::from_secs_f64(seconds),
                mode == "hold",
            );
        }
        other => panic!("unknown mode {other}"),
    }
}

/// The lead shapes cycle so `next` and `show` see every branch they take on
/// open leads: no class, a ready lead, a lead missing one slot, and a class
/// with no property.
fn shape(
    number: u64,
) -> (
    Option<&'static str>,
    Option<&'static str>,
    Vec<(&'static str, &'static str)>,
) {
    const CLASS: &str = "web-authz/private-object-read";
    match number % 4 {
        0 => (None, None, Vec::new()),
        1 => (
            Some(CLASS),
            Some("orders"),
            vec![("owner", "alice"), ("other", "bob")],
        ),
        2 => (Some(CLASS), Some("invoices"), vec![("other", "bob")]),
        _ => (Some(CLASS), None, Vec::new()),
    }
}

fn seed(bound: &workspace::BoundWorkspace, engagement: &EngagementId, leads: u64, links: u64) {
    let mut store = bound.open_coordination_writer().expect("writer");
    let actor = wire("bench-seed");
    let started = Instant::now();
    let (mut revisions, mut events, mut flow_refs, mut set, mut deferred) = (0, 0, 0, 0, 0);
    for number in 0..leads {
        let lead_id = LeadId::generate();
        let (class, property, slots) = shape(number);
        let slots: BTreeMap<WireText, Value> = slots
            .into_iter()
            .map(|(name, value)| (wire(name), json!(value)))
            .collect();
        let first = LeadRevision {
            fetch: None,
            lead_id: lead_id.clone(),
            revision: 1,
            text: wire(&format!(
                "Benchmark observation {number}: object read across tenants on endpoint {}",
                number % 97
            )),
            class: class.map(wire),
            property: property.map(wire),
            slots,
            proposed_policy: None,
            origin: LeadOrigin::Local,
            source_ref: None,
            endpoint: None,
            flow_ids: (0..links).map(|link| number * links + link + 1).collect(),
            producer_confidence: None,
        };
        let created = LeadEvent {
            lead_id: lead_id.clone(),
            lead_revision: 1,
            kind: LeadEventKind::Set {
                class_changed: first.class.is_some(),
                slots_changed: first.property.is_some() || !first.slots.is_empty(),
            },
            actor: actor.clone(),
            reason: wire("lead created"),
            evidence: Vec::new(),
            recorded_at: Timestamp::now_utc(),
        };
        store
            .compare_and_set_lead_revision_with_event(engagement, &first, None, &created)
            .expect("lead add");
        revisions += 1;
        events += 1;
        flow_refs += links;
        // One lead in five is revised once with `lead set`: the missing owner
        // is supplied, or a class is given.
        if number % 5 == 0 {
            let mut next = first.clone();
            next.revision = 2;
            if next.class.is_none() {
                next.class = Some(wire("web-authz/private-object-read"));
            } else {
                next.slots.insert(wire("owner"), json!("alice"));
            }
            let event = LeadEvent {
                lead_id: lead_id.clone(),
                lead_revision: 2,
                kind: LeadEventKind::Set {
                    class_changed: next.class != first.class,
                    slots_changed: next.slots != first.slots,
                },
                actor: actor.clone(),
                reason: wire("refined after exploration"),
                evidence: Vec::new(),
                recorded_at: Timestamp::now_utc(),
            };
            store
                .compare_and_set_lead_revision_with_event(engagement, &next, Some(1), &event)
                .expect("lead set");
            revisions += 1;
            events += 1;
            set += 1;
        }
        // One lead in fifty is deferred.
        if number % 50 == 7 {
            store
                .append_lead_event(&LeadEvent {
                    lead_id: lead_id.clone(),
                    lead_revision: 1,
                    kind: LeadEventKind::Deferred,
                    actor: actor.clone(),
                    reason: wire("out of scope this pass"),
                    evidence: Vec::new(),
                    recorded_at: Timestamp::now_utc(),
                })
                .expect("lead defer");
            events += 1;
            deferred += 1;
        }
    }
    println!(
        "{}",
        json!({
            "leads": leads,
            "evidence_links": flow_refs,
            "lead_revisions": revisions,
            "lead_events": events,
            "lead_set": set,
            "deferred": deferred,
            "store_revision": store.revision().expect("revision"),
            "seconds": started.elapsed().as_secs_f64(),
        })
    );
}

/// Copy every lead's detail, `pause` after each page of 100 leads. With
/// `pinned` the pauses fall inside the read snapshot, so the transaction stays
/// open for the whole export. Without it the rows are copied in one short
/// snapshot, as plan §9.1 requires, and the pauses (the slow writing of the
/// export's files) come after the snapshot is released.
fn hold(
    bound: &workspace::BoundWorkspace,
    engagement: &EngagementId,
    duration: Duration,
    pinned: bool,
) {
    let reader = bound.open_coordination().expect("read store");
    let started = Instant::now();
    let mut out = std::io::stdout().lock();
    let mut snapshot_seconds = 0.0;
    let (revision, pages) = reader
        .snapshot(|snapshot| {
            let (revision, _) = snapshot.checkpoint(engagement)?;
            let scope = snapshot.scope(engagement.clone())?;
            let ids: Vec<LeadId> = scope
                .leads(u32::MAX, 0)?
                .into_iter()
                .map(|view| view.id)
                .collect();
            writeln!(
                out,
                "{}",
                json!({"reading": true, "revision": revision, "leads": ids.len()})
            )
            .expect("announce");
            out.flush().expect("flush");
            let pause = duration / u32::try_from(ids.chunks(100).count().max(1)).expect("pages");
            let mut pages = Vec::new();
            for (page, chunk) in ids.chunks(100).enumerate() {
                let mut rows = 0_usize;
                for id in chunk {
                    rows += scope.lead_detail(id)?.events.len() + 1;
                }
                pages.push(rows);
                if pinned {
                    pace(started, pause, page);
                }
            }
            snapshot_seconds = started.elapsed().as_secs_f64();
            Ok((revision, pages))
        })
        .expect("snapshot");
    if !pinned {
        writeln!(
            out,
            "{}",
            json!({"snapshot_released": true, "snapshot_seconds": snapshot_seconds})
        )
        .expect("announce");
        out.flush().expect("flush");
        let written = Instant::now();
        for page in 0..pages.len() {
            pace(
                written,
                duration / u32::try_from(pages.len().max(1)).expect("pages"),
                page,
            );
        }
    }
    writeln!(
        out,
        "{}",
        json!({
            "released": true,
            "pinned": pinned,
            "revision": revision,
            "rows": pages.iter().sum::<usize>(),
            "snapshot_seconds": snapshot_seconds,
            "seconds": started.elapsed().as_secs_f64(),
        })
    )
    .expect("report");
}

/// The slow downstream writer of the export: wait until page `page`'s share
/// of the duration has passed since `since`.
fn pace(since: Instant, pause: Duration, page: usize) {
    let due = pause * u32::try_from(page + 1).expect("page");
    if let Some(rest) = due.checked_sub(since.elapsed()) {
        std::thread::sleep(rest);
    }
}
