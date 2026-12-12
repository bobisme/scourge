//! The review report's Markdown and strict JSON views over real linked
//! histories (plan §10.3, bn-1vw). Each history is published through the
//! same evaluator path the status property tests use, read at one named
//! snapshot by `coherent_read::collect`, and rendered by `report`.

use std::cell::{Cell, RefCell};

use super::status_properties::{History, Rule, RunKind, record_id};
use super::*;
use crate::{
    domain::{LeadEvent, LeadEventKind},
    report::{
        self, BRIEF_FINDINGS, BRIEF_RECORDS, Integrity, Kind, Reevaluation, ReportFinding,
        ReportSnapshot, ReportV1, SectionName, View,
    },
    verification::{
        coherent_read::{CoherentSelection, Freshness, Leads, collect},
        status::Audience,
    },
    wire::{Applicability, PropertyResult},
};

const SECRET: &str = "seeded-report-secret-Qm7v20Xc";

fn select(history: &History, audience: Audience) -> CoherentSelection {
    collect(
        &history.read,
        &history.engagement,
        Leads::All,
        audience,
        3,
        |_| Ok(Some(serde_json::json!({"sequence": 1}))),
        |chain, lead| capture_linked_with(&history.evidence, chain, lead),
    )
    .unwrap()
}

/// The selection's coverage under a declaration of no property and no
/// principal: zero cells, every lead listed as naming none.
fn undeclared_coverage(selection: &CoherentSelection) -> crate::coverage::Coverage {
    let properties = std::collections::BTreeMap::new();
    let principals = std::collections::BTreeMap::new();
    let declared = crate::coverage::Declared {
        properties: &properties,
        principals: &principals,
        operator_slots: std::collections::BTreeMap::new(),
        registry: None,
        audience: Audience::Internal,
    };
    report::derive_coverage(&declared, selection)
}

/// Build the report and render both views; check that they agree.
fn render(selection: &CoherentSelection, audience: Audience) -> (ReportV1, String, Vec<u8>) {
    let report = report::build(
        Kind::Review,
        audience,
        selection,
        &undeclared_coverage(selection),
    )
    .unwrap();
    let markdown = report::render_markdown(&report);
    let json = report::render_json(&report).unwrap();
    // The JSON view is strict and closed: it decodes back to the same value.
    let decoded: ReportV1 = crate::canonical::from_canonical_slice(&json).unwrap();
    assert_eq!(decoded, report);
    // Both views name the same snapshot, statuses and records.
    assert!(markdown.contains(&format!("Snapshot `{}`", report.snapshot.id.as_str())));
    for section in &report.sections {
        for finding in &section.findings {
            let heading = format!("### `{}` (", finding.lead_id.as_str());
            let at = markdown.find(&heading).expect("finding in Markdown");
            let status = serde_json::to_value(finding.status).unwrap();
            assert!(markdown[at..].starts_with(&format!("{heading}{}", status.as_str().unwrap())));
            for (label, record) in [
                ("Status record", &finding.status_record),
                ("Deciding record", &finding.deciding_record),
            ] {
                let shown = record
                    .as_ref()
                    .map_or("none".to_owned(), |id| format!("`{}`", id.as_str()));
                assert!(
                    markdown[at..].contains(&format!("- {label}: {shown}")),
                    "{label} for {}",
                    finding.lead_id.as_str()
                );
            }
        }
    }
    (report, markdown, json)
}

fn section(report: &ReportV1, name: SectionName) -> &[ReportFinding] {
    &report
        .sections
        .iter()
        .find(|section| section.name == name)
        .unwrap()
        .findings
}

fn only(report: &ReportV1, name: SectionName) -> &ReportFinding {
    let findings = section(report, name);
    assert_eq!(findings.len(), 1, "{name:?}: {report:#?}");
    &findings[0]
}

fn object(history: &mut History, actor: &str, reason: &str) {
    let (_, head) = history.store.checkpoint(&history.engagement).unwrap();
    history
        .store
        .append_lead_event(&LeadEvent {
            lead_id: history.lead.lead_id.clone(),
            lead_revision: history.lead.revision,
            kind: LeadEventKind::Objection {
                chain_sequence: head.sequence,
                chain_digest: head.record_digest,
            },
            actor: actor.parse().unwrap(),
            reason: reason.parse().unwrap(),
            evidence: Vec::new(),
            recorded_at: "2026-11-24T00:01:00Z".parse().unwrap(),
        })
        .unwrap();
}

/// F-43: the verified record and the later passing retest are both shown,
/// with the applicability the deciding record gives. An open objection then
/// shows `disputed`, and both records stay (INV-42).
#[test]
fn f43_verified_and_fixed_retest_both_shown_then_disputed() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    history.publish(
        "fix",
        RunKind::Retest {
            baseline: "positive",
            property: PropertyResult::NoViolationWithinTestedScope,
        },
        Custody::Isolated,
        0,
        3,
    );
    let (report, markdown, _) = render(&select(&history, Audience::Internal), Audience::Internal);
    assert_eq!(report.integrity, Integrity::Passed);
    assert!(section(&report, SectionName::VerifiedOpen).is_empty());
    let fixed = only(&report, SectionName::VerifiedFixedWithinTestedScope);
    assert_eq!(fixed.applicability, Applicability::FixedWithinTestedScope);
    assert_eq!(fixed.status_record, Some(record_id("positive")));
    assert_eq!(fixed.deciding_record, Some(record_id("fix")));
    let records: Vec<_> = fixed
        .records
        .iter()
        .map(|record| {
            (
                record.record_id.clone(),
                record.role.clone(),
                record.reevaluation,
                record.observed.as_ref().map(|observed| observed.result),
            )
        })
        .collect();
    assert_eq!(
        records,
        [
            (
                record_id("positive"),
                Some(report::RecordRole::Status),
                Reevaluation::Agrees,
                Some(OracleResult::True),
            ),
            (
                record_id("fix"),
                Some(report::RecordRole::Deciding),
                Reevaluation::Agrees,
                Some(OracleResult::False),
            ),
        ]
    );
    // Each record names its originals by ID and digest and its target
    // isolation; the fix names its baseline.
    for record in &fixed.records {
        assert!(!record.evidence.originals.is_empty());
        assert!(markdown.contains(&format!(
            "- Original: `{} {}`",
            record.evidence.originals[0].artifact_id.as_str(),
            record.evidence.originals[0].digest.as_str()
        )));
    }
    assert!(markdown.contains("| `V-status-fix` | deciding | retest | agrees | false 0/"));
    assert!(markdown.contains("retest of `V-status-positive`: no_violation_within_tested_scope"));
    assert!(markdown.contains("separate_principals"));
    assert_eq!(fixed.caveat.code, "fixed_within_tested_scope");
    // The bounded claim is named, and the way from an original to a bundle
    // file is stated once per record (bn-1td).
    let claim = fixed
        .claim
        .as_ref()
        .expect("a finding with records has a claim");
    assert!(markdown.contains(&format!(
        "- Claim: property `{}` under template `{}` version `{}`",
        claim.property.id.as_ref().map_or("unnamed", |id| id.as_str()),
        claim.template.id.as_str(),
        claim.template.version.as_str()
    )));
    assert_eq!(markdown.matches("- Evidence files: in a bundle").count(), 2);

    object(&mut history, "reviewer", "the retest used a stale session");
    let (disputed_report, markdown, _) =
        render(&select(&history, Audience::Internal), Audience::Internal);
    assert_ne!(disputed_report.snapshot.id, report.snapshot.id);
    assert!(
        section(
            &disputed_report,
            SectionName::VerifiedFixedWithinTestedScope
        )
        .is_empty()
    );
    let disputed = only(&disputed_report, SectionName::DisputedOrRefuted);
    assert_eq!(disputed.status, crate::bundle::manifest::Status::Disputed);
    assert_eq!(disputed.caveat.code, "disputed");
    assert_eq!(disputed.objections.len(), 1);
    assert_eq!(disputed.objections[0].state, "unresolved");
    assert_eq!(disputed.records.len(), 2);
    assert!(markdown.contains("- Objection 1: unresolved"));
}

/// F-43, second half: an objection committed while the report collects
/// yields either the newer complete view or the older named one, labeled
/// historical. Never a mixed read.
#[test]
fn f43_objection_during_collection_yields_newer_or_older_named_view() {
    for attempts in [1, 2] {
        let mut history = History::new(Rule::OwnerOnly);
        history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
        let (_, head) = history.store.checkpoint(&history.engagement).unwrap();
        let event = LeadEvent {
            lead_id: history.lead.lead_id.clone(),
            lead_revision: history.lead.revision,
            kind: LeadEventKind::Objection {
                chain_sequence: head.sequence,
                chain_digest: head.record_digest,
            },
            actor: "reviewer".parse().unwrap(),
            reason: "slow objection".parse().unwrap(),
            evidence: Vec::new(),
            recorded_at: "2026-11-24T00:01:00Z".parse().unwrap(),
        };
        let History {
            read,
            store,
            evidence,
            engagement,
            ..
        } = &mut history;
        let writer = RefCell::new(store);
        let committed = Cell::new(false);
        let selection = collect(
            read,
            engagement,
            Leads::All,
            Audience::Internal,
            attempts,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |chain, lead| {
                let captured = capture_linked_with(&*evidence, chain, lead);
                if !committed.replace(true) {
                    writer.borrow_mut().append_lead_event(&event).unwrap();
                }
                captured
            },
        )
        .unwrap();
        let latest = read
            .snapshot(|snapshot| snapshot.checkpoint(engagement))
            .unwrap();
        let (report, markdown, _) = render(&selection, Audience::Internal);
        if attempts == 1 {
            assert_eq!(selection.freshness, Freshness::Historical);
            assert!(report.snapshot.coordination_revision < latest.0);
            assert!(markdown.contains(" (historical)"));
            assert!(
                report
                    .limits
                    .iter()
                    .any(|limit| limit.starts_with("Historical"))
            );
            let finding = only(&report, SectionName::VerifiedOpen);
            assert!(finding.objections.is_empty());
            assert_eq!(finding.caveat.code, "historical");
        } else {
            assert_eq!(selection.freshness, Freshness::Current);
            assert_eq!(report.snapshot.coordination_revision, latest.0);
            assert!(markdown.contains(" (current)"));
            let finding = only(&report, SectionName::DisputedOrRefuted);
            assert_eq!(finding.objections.len(), 1);
        }
    }
}

/// F-50 and the audience limits: isolated true, then shared true, then a
/// shared retest that passes. Internally the finding is verified on the
/// later record and fixed; for a third party it is verified on the isolated
/// record with applicability unestablished, and the two later records are
/// shown beside it with their tiers, not dropped.
#[test]
fn f50_audience_limits_and_tiers_are_shown() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("isolated", RunKind::Positive, Custody::Isolated, 0, 1);
    history.publish("shared", RunKind::Positive, Custody::Shared, 0, 3);
    history.publish(
        "fix",
        RunKind::Retest {
            baseline: "shared",
            property: PropertyResult::NoViolationWithinTestedScope,
        },
        Custody::Shared,
        0,
        5,
    );
    let (internal, _, _) = render(&select(&history, Audience::Internal), Audience::Internal);
    let fixed = only(&internal, SectionName::VerifiedFixedWithinTestedScope);
    assert_eq!(fixed.status_record, Some(record_id("shared")));
    assert_eq!(fixed.deciding_record, Some(record_id("fix")));
    assert_eq!(fixed.records.len(), 3);
    assert!(
        fixed
            .records
            .iter()
            .all(|record| record.qualifies_for_audience)
    );
    assert!(
        internal
            .limits
            .iter()
            .any(|limit| limit.starts_with("Written for the internal"))
    );
    assert!(
        internal
            .limits
            .iter()
            .any(|limit| limit.contains("shared custody"))
    );

    let (third, markdown, _) = render(
        &select(&history, Audience::ThirdParty),
        Audience::ThirdParty,
    );
    assert_ne!(third.snapshot.id, internal.snapshot.id);
    assert!(section(&third, SectionName::VerifiedFixedWithinTestedScope).is_empty());
    let open = only(&third, SectionName::VerifiedOpen);
    assert_eq!(open.status_record, Some(record_id("isolated")));
    assert_eq!(open.applicability, Applicability::Unestablished);
    assert_eq!(open.caveat.code, "applicability_unestablished");
    let tiers: Vec<_> = open
        .records
        .iter()
        .map(|record| {
            (
                record.record_id.clone(),
                record.custody,
                record.qualifies_for_audience,
            )
        })
        .collect();
    assert_eq!(
        tiers,
        [
            (record_id("isolated"), Custody::Isolated, true),
            (record_id("shared"), Custody::Shared, false),
            (record_id("fix"), Custody::Shared, false),
        ]
    );
    assert!(
        third
            .limits
            .iter()
            .any(|limit| limit.starts_with("Written for a third party"))
    );
    assert!(markdown.contains("- Audience: third_party"));
    assert!(markdown.contains("| `V-status-fix` | - | retest | agrees |"));
    assert!(markdown.contains("| shared | no |"));

    // With only shared-custody true records, a third party sees a finding
    // that is not qualified for it: never verified, never a lead.
    let mut shared = History::new(Rule::OwnerOnly);
    shared.publish("shared", RunKind::Positive, Custody::Shared, 0, 1);
    let (third, markdown, _) = render(&select(&shared, Audience::ThirdParty), Audience::ThirdParty);
    let finding = only(&third, SectionName::NotQualifiedForAudience);
    assert!(!finding.qualified_for_audience);
    assert_eq!(finding.caveat.code, "not_qualified_for_audience");
    assert!(section(&third, SectionName::VerifiedOpen).is_empty());
    assert!(section(&third, SectionName::Leads).is_empty());
    assert!(
        third
            .limits
            .iter()
            .any(|limit| limit.starts_with("No finding is verified"))
    );
    assert!(markdown.contains("## Findings not qualified for this audience (1)"));
}

/// F-52: a missing original for the deciding record fails integrity, and
/// the finding does not read as fixed.
#[test]
fn f52_missing_original_of_a_deciding_record_fails_integrity() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    history.publish(
        "fix",
        RunKind::Retest {
            baseline: "positive",
            property: PropertyResult::NoViolationWithinTestedScope,
        },
        Custody::Isolated,
        0,
        3,
    );
    history.lose_original("fix");
    let (report, markdown, _) = render(&select(&history, Audience::Internal), Audience::Internal);
    assert_eq!(report.integrity, Integrity::Failed);
    assert!(section(&report, SectionName::VerifiedFixedWithinTestedScope).is_empty());
    let failed = only(&report, SectionName::IntegrityFailure);
    assert_eq!(failed.applicability, Applicability::Unestablished);
    let fix = failed
        .records
        .iter()
        .find(|record| record.record_id == record_id("fix"))
        .unwrap();
    assert_eq!(fix.reevaluation, Reevaluation::IntegrityFailure);
    assert!(fix.observed.is_none());
    assert!(markdown.contains("- Integrity: failed"));

    // The same for the status record.
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    history.lose_original("positive");
    let (report, _, _) = render(&select(&history, Audience::Internal), Audience::Internal);
    assert_eq!(report.integrity, Integrity::Failed);
    only(&report, SectionName::IntegrityFailure);
}

/// F-23: a record whose stored verdict disagrees with a re-evaluation of its
/// originals is an integrity failure, and the stored verdict is not shown.
#[test]
fn f23_a_stored_verdict_that_disagrees_with_reevaluation_is_an_integrity_failure() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish(
        "conflict",
        RunKind::ConflictingVerdict,
        Custody::Isolated,
        0,
        1,
    );
    let (report, markdown, json) =
        render(&select(&history, Audience::Internal), Audience::Internal);
    assert_eq!(report.integrity, Integrity::Failed);
    let failed = only(&report, SectionName::IntegrityFailure);
    assert_eq!(failed.caveat.code, "integrity_failure");
    let record = &failed.records[0];
    assert_eq!(record.record_id, record_id("conflict"));
    assert_eq!(record.reevaluation, Reevaluation::IntegrityFailure);
    // The stored record says true; neither view repeats it.
    assert_eq!(history.record("conflict").1.result, OracleResult::True);
    assert!(record.observed.is_none());
    assert!(
        markdown.contains(
            "| `V-status-conflict` | status_and_deciding | verify | integrity_failure | withheld |"
        ),
        "{markdown}"
    );
    let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert!(!value.to_string().contains("\"result\":\"true\""));
    for name in [SectionName::VerifiedOpen, SectionName::DisputedOrRefuted] {
        assert!(section(&report, name).is_empty());
    }
}

/// F-48, INV-48: a Teapot finding imported at `certain`, and one Teapot
/// marked fixed, are leads. Neither is verified or fixed in the report.
/// F-35: with no verified finding the report says so within its tested
/// scope and never calls the target secure.
#[test]
fn f48_f35_instrument_findings_are_leads_and_no_finding_is_not_secure() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("negative", RunKind::Negative, Custody::Isolated, 0, 1);
    for (id, confidence) in [("L-teapot-a", "certain"), ("L-teapot-b", "fixed")] {
        let mut lead = history.lead.clone();
        lead.lead_id = id.parse().unwrap();
        lead.revision = 1;
        lead.origin = LeadOrigin::Teapot;
        lead.source_ref = Some("teapot:finding:7".parse().unwrap());
        lead.producer_confidence = Some(confidence.parse().unwrap());
        history
            .store
            .append_lead_revision(&history.engagement, &lead)
            .unwrap();
    }
    let (report, markdown, json) =
        render(&select(&history, Audience::Internal), Audience::Internal);
    assert_eq!(report.integrity, Integrity::Passed);
    let leads = section(&report, SectionName::Leads);
    assert_eq!(leads.len(), 3);
    for lead in leads {
        assert_eq!(lead.status, crate::bundle::manifest::Status::Lead);
        assert_ne!(lead.applicability, Applicability::FixedWithinTestedScope);
        if lead.origin == LeadOrigin::Teapot {
            assert_eq!(lead.caveat.code, "instrument_conclusion");
            assert!(lead.records.is_empty());
        } else {
            assert_eq!(
                lead.last_outcome,
                Some(crate::bundle::manifest::LastOutcome::False)
            );
        }
    }
    for name in [
        SectionName::VerifiedOpen,
        SectionName::VerifiedFixedWithinTestedScope,
        SectionName::Conditional,
        SectionName::NotQualifiedForAudience,
    ] {
        assert!(section(&report, name).is_empty());
    }
    // Instrument confidence is not evidence and is not repeated.
    for word in ["\"certain\"", "\"fixed\""] {
        assert!(
            !String::from_utf8_lossy(&json).contains(word),
            "{word}: {}",
            String::from_utf8_lossy(&json)
        );
    }
    assert!(markdown.contains("## Verified findings (0)"));
    assert!(markdown.contains("No verified finding is not a statement that the target is secure"));
    assert!(markdown.contains("No finding is verified for this audience within the tested scope."));
    assert!(markdown.contains("What an instrument concludes is a lead here."));
}

/// INV-23: a secret seeded into every free-text channel a report could read
/// (lead text, objection actor and reason, an imported lead's title,
/// endpoint, confidence and slot) appears nowhere in either view.
#[test]
fn inv23_a_seeded_secret_appears_in_neither_view() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    history.lead.revision += 1;
    history.lead.text = format!("session cookie {SECRET} was reused")
        .parse()
        .unwrap();
    history
        .store
        .append_lead_revision(&history.engagement, &history.lead)
        .unwrap();
    object(
        &mut history,
        &format!("actor-{SECRET}"),
        &format!("token {SECRET}"),
    );
    let mut imported = history.lead.clone();
    imported.lead_id = "L-teapot".parse().unwrap();
    imported.revision = 1;
    imported.origin = LeadOrigin::Teapot;
    imported.text = format!("title {SECRET}").parse().unwrap();
    imported.endpoint = Some(format!("/orders?token={SECRET}").parse().unwrap());
    imported.producer_confidence = Some(SECRET.parse().unwrap());
    imported.slots = [(
        "other".parse().unwrap(),
        serde_json::json!(format!("bob-{SECRET}")),
    )]
    .into();
    history
        .store
        .append_lead_revision(&history.engagement, &imported)
        .unwrap();
    for audience in [Audience::Internal, Audience::ThirdParty] {
        let selection = select(&history, audience);
        // The secret is in what was read; it is the report that drops it.
        assert!(
            selection
                .leads
                .iter()
                .flat_map(|selected| &selected.read.events)
                .any(|event| event.reason.as_str().contains(SECRET))
        );
        let (review, markdown, json) = render(&selection, audience);
        assert!(!markdown.contains(SECRET));
        assert!(
            !json
                .windows(SECRET.len())
                .any(|window| window == SECRET.as_bytes())
        );
        assert!(!markdown.contains("Qm7v20Xc"));
        // bn-2y81: every other kind withholds the same text.
        for (kind, view) in kinds(&review, &selection) {
            let markdown = view.render_markdown();
            let json = view.render_json().unwrap();
            assert!(!markdown.contains("Qm7v20Xc"), "{kind:?}: {markdown}");
            assert!(
                !json.windows(8).any(|window| window == b"Qm7v20Xc"),
                "{kind:?}"
            );
        }
    }
}

/// Every non-review kind built from one review of a selection.
fn kinds(review: &ReportV1, selection: &CoherentSelection) -> Vec<(Kind, View)> {
    [Kind::Reproduction, Kind::Summary]
        .into_iter()
        .map(|kind| (kind, View::of(kind, review.clone(), selection)))
        .collect()
}

/// bn-2y81: the reproduction and summary kinds render Markdown and strict
/// JSON from the same selection as the review and name the same snapshot.
/// The reproduction view names the claim, the slots by name and digest, the
/// flows by reference and the read-only plans for a new run; the summary is
/// one row per lead with the section counts.
#[test]
fn reproduction_and_summary_name_the_review_snapshot_in_both_views() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    let mut plain = history.lead.clone();
    plain.lead_id = "L-plain".parse().unwrap();
    plain.revision = 1;
    history
        .store
        .append_lead_revision(&history.engagement, &plain)
        .unwrap();
    for audience in [Audience::Internal, Audience::ThirdParty] {
        let selection = select(&history, audience);
        let (review, _, _) = render(&selection, audience);
        let id = review.snapshot.id.clone();
        for (kind, view) in kinds(&review, &selection) {
            let snapshot = view.snapshot();
            assert_eq!(snapshot.id, id, "{kind:?} names another snapshot");
            // A reader recomputes the same ID from this kind's own fields.
            assert_eq!(snapshot.named_id().unwrap(), id, "{kind:?}");
            assert_eq!(snapshot.kind, kind);
            assert_eq!(
                ReportSnapshot {
                    kind: Kind::Review,
                    ..snapshot.clone()
                },
                review.snapshot
            );
            assert_eq!(view.integrity(), Integrity::Passed);
            let markdown = view.render_markdown();
            let json = view.render_json().unwrap();
            assert!(markdown.contains(&format!("Snapshot `{}`", id.as_str())));
            // The JSON view is strict and closed: it decodes back by schema.
            let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
            assert_eq!(value["snapshot"]["id"], id.as_str());
            assert_eq!(View::from_value(value).as_ref(), Some(&view));
            match &view {
                View::Reproduction(report) => {
                    assert_eq!(report.leads_without_records, 1);
                    assert_eq!(report.findings.len(), 1);
                    let finding = &report.findings[0];
                    let record = &finding.reproduced_from;
                    assert_eq!(finding.lead_id, history.lead.lead_id);
                    assert_eq!(record.record_id, record_id("positive"));
                    assert_eq!(record.reevaluation, Reevaluation::Agrees);
                    assert!(record.observed.is_some());
                    let linked = &history.record("positive").1;
                    assert_eq!(record.slots.len(), linked.slots.len());
                    assert!(!record.slots.is_empty());
                    for (shown, slot) in record.slots.iter().zip(&linked.slots) {
                        assert_eq!(shown.name, slot.name);
                        assert_eq!(shown.digest, slot.digest);
                        assert!(markdown.contains(&format!(
                            "| `{}` | {} | `{}` |",
                            slot.name.as_str(),
                            serde_json::to_value(slot.source).unwrap().as_str().unwrap(),
                            slot.digest.as_str()
                        )));
                    }
                    let flows = linked.rounds.iter().flat_map(|round| &round.flows).count();
                    assert_eq!(
                        record.rounds.iter().flat_map(|round| &round.flows).count(),
                        flows
                    );
                    assert!(flows > 0);
                    let lead = finding.lead_id.as_str();
                    let finding_ref = format!("finding:{lead}");
                    // Verified for both audiences: the record is isolated.
                    assert_eq!(
                        finding.prepare,
                        [
                            vec!["scourge", "verify", lead, "--plan"],
                            vec!["scourge", "retest", finding_ref.as_str(), "--plan"],
                        ]
                    );
                    assert!(markdown.contains(&format!("- `scourge verify {lead} --plan`")));
                    assert!(markdown.contains("Flows by reference:"));
                    assert!(markdown.contains(&format!(
                        "- Reproduced from record `{}` (agrees)",
                        record_id("positive").as_str()
                    )));
                }
                View::Summary(report) => {
                    assert_eq!(report.findings.len(), 2);
                    assert_eq!(
                        report.counts.iter().map(|count| count.count).sum::<usize>(),
                        2
                    );
                    for row in &report.findings {
                        assert!(markdown.contains(&format!("| `{}` | ", row.lead_id.as_str())));
                    }
                    assert!(markdown.contains("| Leads | 1 |"));
                }
                View::Review(_) => unreachable!(),
            }
        }
    }
}

/// bn-2y81: a failed report's response is a brief bounded by the finding and
/// record limits whatever the engagement's size, and carries no stored
/// oracle result.
#[test]
fn a_failed_reports_brief_is_bounded_and_withholds_stored_verdicts() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish(
        "conflict",
        RunKind::ConflictingVerdict,
        Custody::Isolated,
        0,
        1,
    );
    let selection = select(&history, Audience::Internal);
    let (mut review, _, _) = render(&selection, Audience::Internal);
    assert_eq!(review.integrity, Integrity::Failed);
    let brief = |review: &ReportV1| {
        let brief = report::failure_brief(Kind::Summary, review);
        let bytes = serde_json::to_vec(&brief).unwrap();
        (brief, bytes)
    };
    let (small, small_bytes) = brief(&review);
    assert_eq!(small.snapshot.id, review.snapshot.id);
    assert_eq!(small.snapshot.kind, Kind::Summary);
    assert_eq!(small.integrity_failures.len(), 1);
    assert_eq!(small.integrity_failures[0].records, [record_id("conflict")]);
    assert_eq!(small.integrity_failures_omitted, 0);
    assert!(!String::from_utf8_lossy(&small_bytes).contains("\"result\""));

    // Many failed findings, each with many failed records.
    let section = review
        .sections
        .iter_mut()
        .find(|section| section.name == SectionName::IntegrityFailure)
        .unwrap();
    let mut finding = section.findings[0].clone();
    let record = finding.records[0].clone();
    finding.records = (0..50)
        .map(|index| report::ReportRecord {
            record_id: format!("V-many-{index}").parse().unwrap(),
            ..record.clone()
        })
        .collect();
    section.findings = (0..500)
        .map(|index| ReportFinding {
            lead_id: format!("L-many-{index}").parse().unwrap(),
            ..finding.clone()
        })
        .collect();
    section.count = section.findings.len();
    let full = serde_json::to_vec(&review).unwrap();
    let (large, large_bytes) = brief(&review);
    assert_eq!(large.integrity_failures.len(), BRIEF_FINDINGS);
    assert_eq!(large.integrity_failures_omitted, 500 - BRIEF_FINDINGS);
    for failure in &large.integrity_failures {
        assert_eq!(failure.records.len(), BRIEF_RECORDS);
        assert_eq!(failure.records_omitted, 50 - BRIEF_RECORDS);
    }
    assert!(large_bytes.len() < 16 * 1024, "{}", large_bytes.len());
    assert!(full.len() > 40 * large_bytes.len());
}

/// bn-2a1o: a run published as linked records is one run in the report. S
/// and D name its last part, its observed k of n counts every part's rounds,
/// and its evidence names every part. A part missing from the chain puts the
/// finding in the integrity failure section; no shorter run is shown.
#[test]
fn a_linked_run_is_one_run_and_a_missing_part_is_an_integrity_failure() {
    use super::linked_runs::{SEVEN, intermittent, run_of};

    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();
    let parts = &published.parts;
    assert_eq!(parts.len(), 3);
    let last = &parts[2];
    let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let select_with = |tamper: &dyn Fn(&mut LinkedEvidenceSnapshot)| {
        collect(
            &read,
            &run.engagement,
            Leads::All,
            Audience::Internal,
            3,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |chain, lead| {
                let mut captured = capture_linked_with(&run.evidence, chain, lead)?;
                tamper(&mut captured);
                Ok(captured)
            },
        )
        .unwrap()
    };

    let (report, markdown, _) = render(&select_with(&|_| {}), Audience::Internal);
    assert_eq!(report.integrity, Integrity::Passed, "{report:#?}");
    let finding = only(&report, SectionName::VerifiedOpen);
    assert_eq!(finding.status_record.as_ref(), Some(&last.record.record_id));
    assert_eq!(
        finding.deciding_record.as_ref(),
        Some(&last.record.record_id)
    );
    let [record] = finding.records.as_slice() else {
        panic!("one run, one entry: {:#?}", finding.records);
    };
    assert_eq!(record.record_id, last.record.record_id);
    assert_eq!(record.run_id, run.run);
    assert_eq!(record.reevaluation, Reevaluation::Agrees);
    let observed = record.observed.as_ref().unwrap();
    assert_eq!((observed.true_rounds, observed.rounds), (4, 7));
    assert_eq!(record.evidence.record, last.artifact);
    assert_eq!(
        record.evidence.parts,
        parts
            .iter()
            .map(|part| part.artifact.clone())
            .collect::<Vec<_>>()
    );
    // Every part's originals, not only the last part's.
    for part in parts {
        for original in part
            .record
            .rounds
            .iter()
            .flat_map(|round| round.flows.iter().filter_map(|flow| flow.original.as_ref()))
        {
            assert!(record.evidence.originals.contains(original));
        }
    }
    assert!(markdown.contains("4/7 rounds"), "{markdown}");
    assert!(markdown.contains("- Record part 1 of 3:"), "{markdown}");

    // The middle part is missing from the chain the report reads.
    let (report, markdown, _) = render(
        &select_with(&|captured| {
            captured.records.remove(1);
        }),
        Audience::Internal,
    );
    assert_eq!(report.integrity, Integrity::Failed);
    assert!(section(&report, SectionName::VerifiedOpen).is_empty());
    let failed = only(&report, SectionName::IntegrityFailure);
    assert_eq!(failed.applicability, Applicability::Unestablished);
    assert!(failed.records.iter().all(|record| record.reevaluation
        == Reevaluation::IntegrityFailure
        && record.observed.is_none()));
    assert!(!markdown.contains("/7 rounds"), "{markdown}");
    // Out of order: the last two parts swapped.
    let (report, _, _) = render(
        &select_with(&|captured| captured.records.swap(1, 2)),
        Audience::Internal,
    );
    assert_eq!(report.integrity, Integrity::Failed);
    only(&report, SectionName::IntegrityFailure);
}

/// Plan §7.5 (bn-1duk): a run the operator disposed of stays among the runs
/// with unknown effects in every view. The review marks it disposed of and
/// the summary counts it in both its unknown-effects row and its own row.
#[test]
fn a_disposed_run_stays_among_unknown_effects_in_every_report_view() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    let mut selection = select(&history, Audience::Internal);
    let disposed: crate::ids::RunId = "R-disposed".parse().unwrap();
    let open: crate::ids::RunId = "R-open".parse().unwrap();
    selection.attention.unknown_effects = vec![disposed.clone(), open.clone()];
    selection.attention.disposed = vec![disposed.clone()];
    let (review, markdown, _) = render(&selection, Audience::Internal);
    assert_eq!(review.runs.unknown_effects, [disposed.clone(), open]);
    assert_eq!(review.runs.disposed, [disposed]);
    assert!(
        markdown.contains("## Runs with unknown effects (2)"),
        "{markdown}"
    );
    assert!(
        markdown.contains("- `R-disposed` (disposed of by the operator; effects stay unknown)\n"),
        "{markdown}"
    );
    assert!(markdown.contains("- `R-open`\n"), "{markdown}");
    let mut summaries = 0;
    for (_, view) in kinds(&review, &selection) {
        if let View::Summary(summary) = &view {
            summaries += 1;
            assert_eq!(summary.runs.unknown_effects, 2);
            assert_eq!(summary.runs.disposed, 1);
            let markdown = view.render_markdown();
            assert!(
                markdown.contains("| Runs with unknown effects | 2 |"),
                "{markdown}"
            );
            assert!(
                markdown.contains(
                    "| Of which disposed of by the operator (effects stay unknown) | 1 |"
                ),
                "{markdown}"
            );
        }
    }
    assert_eq!(summaries, 1);
}

/// bn-23m6: report v2 cites a verified finding's held object, only while the
/// object is still in place and only while the finding is verified; a v1
/// view (without `held_object`) still decodes.
#[test]
fn a_reproduction_cites_only_a_verified_findings_object_that_is_still_held() {
    use crate::{
        domain::CleanupObjectOutcome,
        report::{REPRODUCTION_SCHEMA, REPRODUCTION_SCHEMA_V1, attach_held_objects},
        store::HeldReproduction,
    };
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    let run = history.record("positive").1.run_id.clone();
    let selection = select(&history, Audience::Internal);
    let (review, _, _) = render(&selection, Audience::Internal);
    let base = || match View::of(Kind::Reproduction, review.clone(), &selection) {
        View::Reproduction(view) => view,
        _ => unreachable!(),
    };
    let exposure = serde_json::json!({
        "schema": "scourge.reproduction.v1",
        "name": format!("{}/round.1.primary", run.as_str()),
        "run_id": run.as_str(),
        "round": 1,
        "oracle": "web.private-object-read.v1",
        "object_key": "held-object-1",
        "read_url": "http://127.0.0.1:9/app/api/order-lookup/held-object-1",
        "read_route": {"operation": "operation.orders.read.lookup", "source": "lead"},
        "reader": "cross_principal",
        "fields": [{"field": "note", "canary": "held-canary-1"}],
    });
    let held = |outcome, exposure: Option<serde_json::Value>| HeldReproduction {
        run_id: run.clone(),
        round: 1,
        object_id: "held-object-1".to_owned(),
        session: "alice_verify".to_owned(),
        removal_url: "http://127.0.0.1:9/app/api/orders/held-object-1".to_owned(),
        read_url: "http://127.0.0.1:9/app/api/orders/held-object-1".to_owned(),
        confirm_url: Some("http://127.0.0.1:9/app/api/orders/held-object-1".to_owned()),
        exposure,
        releasable: false,
        release_run: None,
        outcome,
        response_status: None,
        confirm_status: None,
    };

    // Held and exposed: cited, rendered, and the run is returned for marking.
    let mut view = base();
    assert_eq!(
        view.findings[0].status,
        crate::bundle::manifest::Status::Verified
    );
    let cited = attach_held_objects(
        &mut view,
        &selection,
        &[held(CleanupObjectOutcome::Owed, Some(exposure.clone()))],
    );
    assert_eq!(cited, std::slice::from_ref(&run));
    assert_eq!(view.findings[0].held_object.as_ref(), Some(&exposure));
    let shown = View::Reproduction(view.clone());
    let markdown = shown.render_markdown();
    assert!(
        markdown.contains("- Held object: key `held-object-1`"),
        "{markdown}"
    );
    assert!(markdown.contains("Field `note` holds canary `held-canary-1`"));
    // bn-b9xy: the route the lead named is shown with the URL it expands.
    assert!(
        markdown.contains("Read route `operation.orders.read.lookup`, named by the lead"),
        "{markdown}"
    );
    let json: serde_json::Value = serde_json::from_slice(&shown.render_json().unwrap()).unwrap();
    assert_eq!(json["schema"], REPRODUCTION_SCHEMA);
    assert_eq!(json["findings"][0]["held_object"], exposure);
    assert_eq!(View::from_value(json.clone()).as_ref(), Some(&shown));

    // A release the target refused leaves the object in place: still cited.
    let mut view = base();
    assert_eq!(
        attach_held_objects(
            &mut view,
            &selection,
            &[held(CleanupObjectOutcome::Failed, Some(exposure.clone()))],
        ),
        std::slice::from_ref(&run)
    );

    // Released, in flight, unknown, or never exposed: nothing is cited.
    for (outcome, exposed) in [
        (CleanupObjectOutcome::Complete, Some(exposure.clone())),
        (CleanupObjectOutcome::InFlight, Some(exposure.clone())),
        (CleanupObjectOutcome::Unknown, Some(exposure.clone())),
        (CleanupObjectOutcome::Owed, None),
    ] {
        let mut view = base();
        assert!(
            attach_held_objects(&mut view, &selection, &[held(outcome, exposed)]).is_empty(),
            "{outcome:?}"
        );
        assert_eq!(view.findings[0].held_object, None);
        let markdown = View::Reproduction(view).render_markdown();
        assert!(!markdown.contains("Held object"));
    }

    // A finding no longer verified (retested fixed, refuted, disputed)
    // cites nothing, even with an object still held.
    for status in [
        crate::bundle::manifest::Status::Refuted,
        crate::bundle::manifest::Status::Disputed,
        crate::bundle::manifest::Status::NeedsReview,
    ] {
        let mut view = base();
        view.findings[0].status = status;
        assert!(
            attach_held_objects(
                &mut view,
                &selection,
                &[held(CleanupObjectOutcome::Owed, Some(exposure.clone()))],
            )
            .is_empty(),
            "{status:?}"
        );
        assert_eq!(view.findings[0].held_object, None);
    }

    // A v1 view, written before held_object, still decodes.
    let mut v1 = serde_json::to_value(base()).unwrap();
    v1["schema"] = serde_json::json!(REPRODUCTION_SCHEMA_V1);
    assert!(v1["findings"][0].get("held_object").is_none());
    assert!(matches!(View::from_value(v1), Some(View::Reproduction(_))));
}

/// bn-242l: every review carries the coverage section, even with zero
/// cells: the disclosure, the counts of every state, the unknown
/// denominators and what was never inventoried, with the surface not read.
/// The same stores give the same bytes, and a v1 review still decodes.
#[test]
fn the_coverage_section_is_always_present_and_its_bytes_are_deterministic() {
    let mut history = History::new(Rule::OwnerOnly);
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    let selection = select(&history, Audience::Internal);
    let (report, markdown, json) = render(&selection, Audience::Internal);
    assert_eq!(report.schema, report::SCHEMA);
    let coverage = report.coverage.as_ref().expect("a v2 review has coverage");
    assert!(coverage.cells.is_empty());
    assert_eq!(coverage.surface, report::SURFACE_NOT_READ);
    assert_eq!(coverage.disclosure, crate::coverage::DISCLOSURE);
    assert_eq!(coverage.counts.len(), crate::coverage::CellState::ALL.len());
    assert!(coverage.counts.values().all(|count| *count == 0));
    // The lead names a property no one declared: it is listed, not dropped.
    assert_eq!(coverage.unmapped_leads.len(), 1);
    assert_eq!(coverage.unmapped_leads[0].lead, history.lead.lead_id);
    let kinds: Vec<&str> = coverage
        .not_inventoried
        .iter()
        .map(|gap| gap.kind.as_str())
        .collect();
    assert_eq!(
        kinds,
        [
            "undeclared_resource_classes",
            "undeclared_principals",
            "other_operations",
            "routes_and_parameters",
            "exploration",
        ]
    );
    assert!(markdown.contains("## Coverage (0 cells)\n"), "{markdown}");
    assert!(markdown.contains(crate::coverage::DISCLOSURE));
    assert!(markdown.contains("No cells.\n"));
    assert!(markdown.contains("scourge map shows exploration"));
    for gap in &coverage.not_inventoried {
        assert!(markdown.contains(&format!("- `{}`: {}", gap.kind, gap.detail)));
    }

    // The section changes no finding: the lead's verified finding reads as
    // it does without coverage, and coverage maps it as `scourge coverage`.
    let verified = only(&report, SectionName::VerifiedOpen);
    assert_eq!(verified.status, crate::bundle::manifest::Status::Verified);
    let findings = report::coverage_findings(&selection);
    assert!(matches!(
        &findings[&history.lead.lead_id],
        crate::coverage::FindingRead::Finding {
            status: crate::wire::FindingStatus::Verified,
            status_record: Some(record),
            ..
        } if *record == record_id("positive")
    ));

    // The same stores render the same bytes.
    let (again, again_markdown, again_json) =
        render(&select(&history, Audience::Internal), Audience::Internal);
    assert_eq!(again, report);
    assert_eq!(again_markdown, markdown);
    assert_eq!(again_json, json);

    // A v1 review, written before coverage, still decodes and renders.
    let mut v1: serde_json::Value = serde_json::from_slice(&json).unwrap();
    v1.as_object_mut().unwrap().remove("coverage");
    v1["schema"] = serde_json::json!(report::SCHEMA_V1);
    let Some(View::Review(old)) = View::from_value(v1) else {
        panic!("a v1 review decodes");
    };
    assert!(old.coverage.is_none());
    assert!(!View::Review(old).render_markdown().contains("## Coverage"));
}

/// The history's admitted declaration, read for `audience`.
fn declared_coverage(
    history: &History,
    selection: &CoherentSelection,
    audience: Audience,
) -> crate::coverage::Coverage {
    let declared = crate::coverage::Declared {
        properties: history.manifest().properties(),
        principals: history.manifest().principals(),
        operator_slots: std::collections::BTreeMap::new(),
        registry: None,
        audience,
    };
    report::derive_coverage(&declared, selection)
}

/// A history whose records name the declared pair alice>bob.
fn paired() -> History {
    let mut history = History::new(Rule::OwnerOnly);
    history.bind_other = true;
    history
}

/// The review for `audience` with coverage under the history's declaration.
fn review(history: &History, audience: Audience) -> (ReportV1, crate::coverage::Coverage) {
    let selection = select(history, audience);
    let coverage = declared_coverage(history, &selection, audience);
    let report = report::build(Kind::Review, audience, &selection, &coverage).unwrap();
    // The section is the compact view of this very derivation.
    assert_eq!(report.coverage, Some(report::ReportCoverage::of(&coverage)));
    (report, coverage)
}

/// The orders read cell alice>`actor` in the report's coverage section.
fn orders(report: &ReportV1, actor: Option<&str>) -> report::CoverageCell {
    report
        .coverage
        .as_ref()
        .unwrap()
        .cells
        .iter()
        .find(|cell| {
            cell.resource == "resource.orders"
                && cell.operation == crate::coverage::Operation::Read
                && cell.owner == "alice"
                && cell.actor.as_deref() == actor
        })
        .cloned()
        .unwrap()
}

/// The basis notes of every run on the orders read cell alice>bob.
fn notes(coverage: &crate::coverage::Coverage) -> Vec<Option<&'static str>> {
    coverage
        .cells
        .iter()
        .find(|cell| {
            cell.resource == "resource.orders"
                && cell.operation == crate::coverage::Operation::Read
                && cell.owner == "alice"
                && cell.actor.as_deref() == Some("bob")
        })
        .unwrap()
        .basis
        .iter()
        .flat_map(|basis| basis.runs.iter().map(|run| run.note))
        .collect()
}

/// bn-242l review 1: under third_party only a record acquired in isolated
/// custody counts, as the status function rules. A shared-custody `false`
/// leaves the cell untested in a third-party report, with the reason in its
/// basis; internally, and in isolated custody, the same `false` tests it.
#[test]
fn a_third_party_report_counts_no_shared_custody_false() {
    use crate::coverage::CellState;

    let mut shared = paired();
    shared.publish("negative", RunKind::Negative, Custody::Shared, 0, 1);
    let (internal, _) = review(&shared, Audience::Internal);
    assert_eq!(
        orders(&internal, Some("bob")).state,
        CellState::TestedNoViolation
    );
    assert_eq!(orders(&internal, None).state, CellState::TestedNoViolation);
    let (third, coverage) = review(&shared, Audience::ThirdParty);
    assert!(!third.coverage.as_ref().unwrap().cells.is_empty());
    for actor in [Some("bob"), None] {
        let cell = orders(&third, actor);
        assert_eq!(cell.state, CellState::Untested, "{cell:?}");
        assert!(cell.runs.is_empty());
    }
    assert_eq!(
        notes(&coverage),
        [Some("shared custody: does not qualify for this audience")]
    );
    // Every counted run here re-evaluated: no gap is stated.
    assert!(
        coverage
            .not_inventoried
            .iter()
            .all(|gap| gap.kind != "record_reevaluation")
    );

    let mut isolated = paired();
    isolated.publish("negative", RunKind::Negative, Custody::Isolated, 0, 1);
    let (third, _) = review(&isolated, Audience::ThirdParty);
    let cell = orders(&third, Some("bob"));
    assert_eq!(cell.state, CellState::TestedNoViolation);
    assert_eq!(cell.records, [record_id("negative")]);
}

/// bn-242l review 5: a finding that does not qualify for a third party is
/// never `violated` in its report; one that does qualify is, on the pair
/// its exposure names.
#[test]
fn a_third_party_report_shows_violated_only_for_a_qualifying_finding() {
    use crate::coverage::CellState;

    let mut isolated = paired();
    isolated.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    let (third, _) = review(&isolated, Audience::ThirdParty);
    let hit = orders(&third, Some("bob"));
    assert_eq!(hit.state, CellState::Violated, "{hit:?}");
    assert_eq!(hit.records, [record_id("positive")]);
    assert_eq!(
        third.coverage.as_ref().unwrap().counts[&CellState::Violated],
        1
    );

    let mut shared = paired();
    shared.publish("positive", RunKind::Positive, Custody::Shared, 0, 1);
    let (internal, _) = review(&shared, Audience::Internal);
    assert_eq!(orders(&internal, Some("bob")).state, CellState::Violated);
    let (third, _) = review(&shared, Audience::ThirdParty);
    only(&third, SectionName::NotQualifiedForAudience);
    let coverage = third.coverage.as_ref().unwrap();
    assert_eq!(coverage.counts[&CellState::Violated], 0);
    assert!(
        coverage
            .cells
            .iter()
            .all(|cell| cell.state != CellState::Violated)
    );
}

/// bn-242l review 2: a run counts only while its record re-evaluates at the
/// snapshot. A retracted record is stale: its `false` is listed with its
/// note and never counted.
#[test]
fn a_stale_record_never_marks_a_cell() {
    use crate::coverage::CellState;

    let mut history = paired();
    history.publish("stale", RunKind::Negative, Custody::Isolated, 0, 1);
    let (artifact, _) = history.record("stale").clone();
    history.evidence.withdraw(&artifact);
    let selection = select(&history, Audience::Internal);
    let inputs = report::coverage_inputs(&selection);
    let run = &inputs.leads[0].runs[0];
    assert_eq!(run.standing, crate::coverage::Standing::Stale);
    let (report, coverage) = review(&history, Audience::Internal);
    assert_eq!(notes(&coverage), [Some("record stale at this snapshot")]);
    let cell = orders(&report, Some("bob"));
    assert_eq!(cell.state, CellState::Untested, "{cell:?}");
    assert!(cell.runs.is_empty());
}

/// bn-242l review 5: the finding's integrity enters coverage. A status
/// record whose original is missing fails integrity: coverage reads the
/// finding as an integrity failure and counts no run of that record.
#[test]
fn a_findings_integrity_failure_reaches_coverage() {
    use crate::coverage::{FindingRead, Standing};

    let mut history = paired();
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    history.lose_original("positive");
    let selection = select(&history, Audience::Internal);
    assert_eq!(
        report::coverage_findings(&selection)[&history.lead.lead_id],
        FindingRead::IntegrityFailure
    );
    let inputs = report::coverage_inputs(&selection);
    assert_eq!(inputs.leads[0].runs[0].standing, Standing::IntegrityFailure);
    let coverage = declared_coverage(&history, &selection, Audience::Internal);
    assert_eq!(
        notes(&coverage),
        [Some("record failed re-evaluation at this snapshot")]
    );
}

/// bn-242l review 3: a historical snapshot claims no current finding. Its
/// counted `true` run blocks the pair with `historical_snapshot`, not
/// `integrity_failure`.
#[test]
fn a_historical_report_blocks_a_true_run_as_historical() {
    use crate::coverage::{CellState, FindingRead};

    let mut history = paired();
    history.publish("positive", RunKind::Positive, Custody::Isolated, 0, 1);
    let (_, head) = history.store.checkpoint(&history.engagement).unwrap();
    let event = LeadEvent {
        lead_id: history.lead.lead_id.clone(),
        lead_revision: history.lead.revision,
        kind: LeadEventKind::Objection {
            chain_sequence: head.sequence,
            chain_digest: head.record_digest,
        },
        actor: "reviewer".parse().unwrap(),
        reason: "slow objection".parse().unwrap(),
        evidence: Vec::new(),
        recorded_at: "2026-11-24T00:01:00Z".parse().unwrap(),
    };
    let selection = {
        let History {
            read,
            store,
            evidence,
            engagement,
            ..
        } = &mut history;
        let writer = RefCell::new(store);
        let committed = Cell::new(false);
        collect(
            read,
            engagement,
            Leads::All,
            Audience::Internal,
            1,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |chain, lead| {
                let captured = capture_linked_with(&*evidence, chain, lead);
                if !committed.replace(true) {
                    writer.borrow_mut().append_lead_event(&event).unwrap();
                }
                captured
            },
        )
        .unwrap()
    };
    assert_eq!(selection.freshness, Freshness::Historical);
    assert_eq!(
        report::coverage_findings(&selection)[&history.lead.lead_id],
        FindingRead::Historical
    );
    let coverage = declared_coverage(&history, &selection, Audience::Internal);
    let report = report::build(Kind::Review, Audience::Internal, &selection, &coverage).unwrap();
    let cell = orders(&report, Some("bob"));
    assert_eq!(cell.state, CellState::Blocked);
    assert_eq!(cell.reasons, ["historical_snapshot"]);
}
