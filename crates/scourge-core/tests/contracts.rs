use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use scourge_core::{
    canonical::{self, CanonicalJson, JsonError, Sha256Digest},
    domain::{Experiment, Run},
    ids::{
        ArtifactId, EngagementId, LeadId, RequestKey, RunId, SessionName, VerificationId, WireText,
    },
    response::exit_table,
    wire::{
        self, AbsolutePath, AccountingV1, Action, Advice, Checkpoint, Cleanup, Diagnostic,
        DiagnosticV1, Effect, Error, ErrorCode, FindingSummary, OracleResult, PublicationIntentV1,
        RequestInputV1, ResponseV1, ResponseV1Tag, RetestMode, RunState, RunSummary, Timestamp,
        Transport, VerificationV1,
    },
};

const RECORD: &[u8] =
    include_bytes!("../../../fixtures/contracts/scourge-v1/verification-record.json");
const OPERATOR_RECORD: &[u8] =
    include_bytes!("../../../fixtures/contracts/scourge-v1/verification-record-operator.json");
const PART_RECORD: &[u8] =
    include_bytes!("../../../fixtures/contracts/scourge-v1/verification-record-part.json");
const INTENT: &[u8] =
    include_bytes!("../../../fixtures/contracts/scourge-v1/publication-intent.json");
const REQUEST: &[u8] = include_bytes!("../../../fixtures/contracts/scourge-v1/request-input.json");
const RESPONSES: &[u8] = include_bytes!("../../../fixtures/contracts/scourge-v1/responses.json");
const DIAGNOSTIC: &[u8] =
    include_bytes!("../../../fixtures/contracts/scourge-v1/stderr-event.json");
const REGISTRY: &[u8] = include_bytes!("../../../docs/contracts/scourge-v1.json");
const PRE_CAVEAT_RESPONSE: &[u8] = br#"{"advice":[],"blockers":[],"command":"verify","diagnostics":[],"effects":"observed","engagement":"orders-api","error":null,"finding":{"applicability":"as_observed","custody":"shared","deciding_record":"V-4","enforcement":"unenforced","exposure":"cross_principal","id":"L-1","oracle":"web.private-object-read.v1","policy_source":"engagement","profile":"runtime-controlled.v1","status":"verified","status_record":"V-4","target_isolation":"shared_principals","validation":"deterministic"},"next":[{"argv":["scourge","--format","json","--workspace","/work/example orders","--engagement","orders-api","report"],"effects":"none"}],"ok":true,"request_key":"rk_example_01","result":"verified","run":{"cleanup":"complete","flags":[],"id":"R-4","oracle_result":"true","reproduction":"reproduced","state":"finalized"},"schema":"scourge.response.v1","transport":null,"workspace":"/work/example orders"}"#;

/// The generated response reader immediately before `finding_caveats` was
/// registered. Its top-level flatten is the compatibility seam under test;
/// the nested finding remains the same closed shape as the current reader.
#[derive(Deserialize)]
#[allow(dead_code)]
struct PreCaveatResponseV1 {
    schema: ResponseV1Tag,
    ok: bool,
    command: Option<WireText>,
    workspace: Option<AbsolutePath>,
    engagement: Option<EngagementId>,
    request_key: Option<RequestKey>,
    result: Option<WireText>,
    effects: Effect,
    finding: Option<FindingSummary>,
    run: Option<RunSummary>,
    error: Option<Error>,
    blockers: Vec<ErrorCode>,
    diagnostics: Vec<Diagnostic>,
    advice: Vec<Advice>,
    next: Vec<Action>,
    transport: Option<Transport>,
    #[serde(flatten)]
    extensions: serde_json::Map<String, Value>,
}

fn round_trip<T: CanonicalJson + DeserializeOwned>(bytes: &[u8]) -> T {
    let typed: T = canonical::from_slice(bytes).unwrap();
    let encoded = canonical::to_vec(&typed).unwrap();
    assert_eq!(canonical::parse(bytes), canonical::parse(&encoded));
    canonical::from_canonical_slice(&encoded).unwrap()
}

#[test]
fn frozen_contract_examples_round_trip() {
    let intent: PublicationIntentV1 = round_trip(INTENT);
    let record: VerificationV1 = round_trip(RECORD);
    let event: DiagnosticV1 = round_trip(DIAGNOSTIC);
    let request: RequestInputV1 = round_trip(REQUEST);
    let data: Value = canonical::parse(RECORD).unwrap();
    let _: AccountingV1 = round_trip(&canonical::to_vec(&data["accounting"]).unwrap());
    assert_eq!(record.result, OracleResult::Invalid);
    assert_eq!(record.effects, Effect::Observed);
    assert_eq!(record.cleanup, Cleanup::Unknown);
    assert_eq!(intent.run_id, record.run_id);
    assert_eq!(event.run_id.unwrap().as_str(), "R-4");
    assert_eq!(request.verify_arguments().unwrap().rounds, 2);

    let examples: Vec<Value> = canonical::from_slice(RESPONSES).unwrap();
    for example in examples {
        let response = canonical::to_vec(&example["response"]).unwrap();
        let typed: ResponseV1 = round_trip(&response);
        let exit = typed.error.map_or(0, |error| error.code.exit_code());
        assert_eq!(Value::from(exit), example["exit"]);
    }
}

#[test]
fn optional_finding_caveats_are_compatible_across_the_extensible_v1_envelope() {
    let prior: ResponseV1 = wire::from_slice(PRE_CAVEAT_RESPONSE).unwrap();
    assert!(prior.finding.is_some());
    assert!(prior.finding_caveats.is_none());
    let prior_reencoded = wire::to_vec(&prior).unwrap();
    assert!(
        !canonical::parse(&prior_reencoded)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("finding_caveats")
    );
    let mut explicit_null = canonical::parse(PRE_CAVEAT_RESPONSE).unwrap();
    explicit_null["finding_caveats"] = Value::Null;
    let explicit_null: ResponseV1 =
        wire::from_slice(&canonical::to_vec(&explicit_null).unwrap()).unwrap();
    assert!(explicit_null.finding_caveats.is_none());

    let examples: Vec<Value> = canonical::from_slice(RESPONSES).unwrap();
    let current_bytes = canonical::to_vec(&examples[0]["response"]).unwrap();
    let current: ResponseV1 = wire::from_slice(&current_bytes).unwrap();
    assert_eq!(
        current
            .finding_caveats
            .as_ref()
            .and_then(|caveats| caveats.after_owner_read),
        Some(false)
    );

    let legacy: PreCaveatResponseV1 = wire::from_slice(&current_bytes).unwrap();
    assert!(legacy.finding.is_some());
    assert_eq!(
        legacy.extensions.get("finding_caveats"),
        Some(&json!({"after_owner_read": false}))
    );

    let mut nested_addition = canonical::parse(PRE_CAVEAT_RESPONSE).unwrap();
    nested_addition["finding"]["after_owner_read"] = json!(false);
    assert_eq!(
        wire::from_slice::<ResponseV1>(&canonical::to_vec(&nested_addition).unwrap()),
        Err(JsonError::InvalidShape)
    );
}

#[test]
fn operator_registry_digest_is_optional_and_absent_for_built_in_records() {
    let built_in: VerificationV1 = wire::from_slice(RECORD).unwrap();
    assert!(built_in.operator_registry_digest.is_none());
    let reencoded = wire::to_vec(&built_in).unwrap();
    assert!(
        !canonical::parse(&reencoded)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("operator_registry_digest")
    );
    let mut explicit_null = canonical::parse(RECORD).unwrap();
    explicit_null["operator_registry_digest"] = Value::Null;
    let explicit_null: VerificationV1 =
        wire::from_slice(&canonical::to_vec(&explicit_null).unwrap()).unwrap();
    assert!(explicit_null.operator_registry_digest.is_none());

    let operator: VerificationV1 = round_trip(OPERATOR_RECORD);
    assert_eq!(
        operator
            .operator_registry_digest
            .as_ref()
            .map(|digest| digest.as_str()),
        Some("e".repeat(64).as_str())
    );
    let mut malformed = canonical::parse(OPERATOR_RECORD).unwrap();
    malformed["operator_registry_digest"] = json!("not-a-digest");
    assert!(wire::from_slice::<VerificationV1>(&canonical::to_vec(&malformed).unwrap()).is_err());
}

/// A run longer than one record can cite is published as linked records; a
/// part names its place and its rounds keep their run-wide numbers. A run of
/// one record has no `part`, so its bytes are as before.
#[test]
fn a_record_part_is_optional_and_closed() {
    let single: VerificationV1 = wire::from_slice(RECORD).unwrap();
    assert!(single.part.is_none());
    assert!(
        !canonical::parse(&wire::to_vec(&single).unwrap())
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("part")
    );
    let part: VerificationV1 = round_trip(PART_RECORD);
    let declared = part.part.as_ref().unwrap();
    assert_eq!(
        (
            declared.index,
            declared.of,
            declared.first_round,
            declared.last_round
        ),
        (2, 4, 4, 4)
    );
    assert_eq!(part.rounds[0].number, 4);
    for (field, value) in [
        ("extra", json!(1)),
        ("index", json!("2")),
        ("of", json!(-1)),
    ] {
        let mut malformed = canonical::parse(PART_RECORD).unwrap();
        malformed["part"][field] = value;
        assert!(
            wire::from_slice::<VerificationV1>(&canonical::to_vec(&malformed).unwrap()).is_err(),
            "{field}"
        );
    }
    let mut missing = canonical::parse(PART_RECORD).unwrap();
    missing["part"]
        .as_object_mut()
        .unwrap()
        .remove("last_round");
    assert!(wire::from_slice::<VerificationV1>(&canonical::to_vec(&missing).unwrap()).is_err());
}

#[test]
fn retest_fields_and_full_u64_counts_round_trip() {
    let mut data = canonical::parse(RECORD).unwrap();
    data["kind"] = json!("retest");
    data["rounds"][0]["phase"] = json!("retest_candidate");
    data["retest"] = json!({
        "mode": "paired",
        "baseline_record": "V-baseline",
        "baseline_digest": "1".repeat(64),
        "property_result": "no_violation_within_tested_scope",
        "functional_result": "preserved_within_tested_scope",
        "paired_baseline_target": data["target"],
        "intermittent_sampling": {
            "baseline_true": 2,
            "baseline_rounds": 10,
            "planned_rounds": 80,
            "completed_rounds": 80,
            "rate_lower_bound": "0.0370",
            "miss_threshold": "0.05",
            "miss_probability": "0.048"
        },
    });
    data["sequence"] = json!(u64::MAX);
    data["prev_record_digest"] = json!("0".repeat(64));
    let bytes = wire::to_vec(&data).unwrap();
    let typed: VerificationV1 = wire::from_slice(&bytes).unwrap();
    assert_eq!(wire::to_vec(&typed).unwrap(), bytes);
    assert_eq!(typed.sequence, u64::MAX);
    assert_eq!(canonical::to_vec(&typed), Err(JsonError::UnsafeNumber));
    assert_eq!(
        canonical::from_digest::<VerificationV1>(&bytes, &Sha256Digest::of(&bytes)),
        Err(JsonError::UnsafeNumber)
    );
    let sampling = typed.retest.unwrap().intermittent_sampling.unwrap();
    assert_eq!(sampling.rate_lower_bound.as_str(), "0.0370");

    let bytes = br#"{"schema":"scourge.request-input.v1","command":"retest","arguments":{"finding_id":"L-1","engagement_revision":null,"mode":"sequential","rounds":null}}"#;
    let request: RequestInputV1 = round_trip(bytes);
    assert_eq!(
        request.retest_arguments().unwrap().mode,
        RetestMode::Sequential
    );
    assert!(request.verify_arguments().is_err());
}

#[test]
fn generated_exit_table_matches_every_registry_code() {
    let registry = canonical::parse(REGISTRY).unwrap();
    let mut rows = exit_table();
    assert_eq!(rows.next(), Some((0, None)));
    let rows: Vec<_> = rows.collect();
    let mut generated = serde_json::Map::new();
    for (exit, code) in &rows {
        let code = code.unwrap();
        assert_eq!(code.exit_code(), *exit);
        assert!(
            generated
                .insert(code.as_str().into(), json!(exit))
                .is_none()
        );
    }
    assert_eq!(Value::Object(generated), registry["error_exits"]);
    assert!(canonical::from_slice::<ErrorCode>(br#""UNREGISTERED_ERROR""#).is_err());
}

#[test]
fn versions_and_nullable_fields_are_exact() {
    let mut intent = canonical::parse(INTENT).unwrap();
    for field in intent.as_object().unwrap().keys() {
        let mut missing = intent.clone();
        missing.as_object_mut().unwrap().remove(field);
        let bytes = canonical::to_vec(&missing).unwrap();
        assert_eq!(
            canonical::from_slice::<PublicationIntentV1>(&bytes),
            Err(JsonError::InvalidShape)
        );
    }
    intent["schema"] = json!("scourge.publication-intent.v2");
    let bytes = canonical::to_vec(&intent).unwrap();
    assert_eq!(
        canonical::from_slice::<PublicationIntentV1>(&bytes),
        Err(JsonError::InvalidShape)
    );

    let mut record = canonical::parse(RECORD).unwrap();
    record["rounds"][0]["flows"][0]
        .as_object_mut()
        .unwrap()
        .remove("decoder");
    let bytes = canonical::to_vec(&record).unwrap();
    assert_eq!(
        canonical::from_slice::<VerificationV1>(&bytes),
        Err(JsonError::InvalidShape)
    );

    let bytes = br#"{"engagement":"orders-api","sequence":0,"record_digest":null,"unknown":true}"#;
    assert_eq!(
        canonical::from_slice::<Checkpoint>(bytes),
        Err(JsonError::InvalidShape)
    );
}

#[test]
fn enums_and_literal_tags_require_exact_json_strings() {
    assert_eq!(
        wire::from_slice::<RunState>(br#""finalized""#),
        Ok(RunState::Finalized)
    );
    assert_eq!(
        wire::to_vec(&RunState::Finalized).unwrap(),
        br#""finalized""#
    );
    assert_eq!(
        wire::from_slice::<RunState>(br#"{"finalized":null}"#),
        Err(JsonError::InvalidShape)
    );
    assert!(serde_json::from_slice::<RunState>(br#"{"finalized":null}"#).is_err());
    assert_eq!(
        wire::from_slice::<ErrorCode>(br#"{"USAGE_ERROR":null}"#),
        Err(JsonError::InvalidShape)
    );

    let mut request = canonical::parse(REQUEST).unwrap();
    request["schema"] = json!({"scourge.request-input.v1": null});
    assert_eq!(
        RequestInputV1::read(&wire::to_vec(&request).unwrap()),
        Err(JsonError::InvalidShape)
    );

    let mut retest = json!({
        "schema": "scourge.request-input.v1",
        "command": "retest",
        "arguments": {"finding_id":"L-1","engagement_revision":null,"mode":"sequential","rounds":null}
    });
    assert!(RequestInputV1::read(&wire::to_vec(&retest).unwrap()).is_ok());
    retest["arguments"]["mode"] = json!({"sequential": null});
    assert_eq!(
        RequestInputV1::read(&wire::to_vec(&retest).unwrap()),
        Err(JsonError::InvalidShape)
    );

    for (pointer, tagged) in [
        ("/schema", json!({"scourge.verification.v1": null})),
        ("/result", json!({"true": null})),
        ("/rounds/0/result", json!({"true": null})),
        ("/accounting/schema", json!({"scourge.accounting.v1": null})),
    ] {
        let mut record = canonical::parse(RECORD).unwrap();
        *record.pointer_mut(pointer).unwrap() = tagged;
        let bytes = canonical::to_vec(&record).unwrap();
        assert_eq!(
            canonical::from_canonical_slice::<VerificationV1>(&bytes),
            Err(JsonError::InvalidShape),
            "{pointer}"
        );
    }
}

#[test]
fn named_wire_shapes_require_json_objects_at_every_depth() {
    let checkpoint = br#"{"engagement":"orders-api","record_digest":null,"sequence":0}"#;
    let checkpoint: Checkpoint = round_trip(checkpoint);
    assert_eq!(checkpoint.sequence, 0);
    assert_eq!(
        wire::from_slice::<Checkpoint>(br#"["orders-api",null,0]"#),
        Err(JsonError::InvalidShape)
    );
    assert!(serde_json::from_slice::<Checkpoint>(br#"["orders-api",null,0]"#).is_err());

    let request = canonical::parse(REQUEST).unwrap();
    let positional = json!([request["arguments"], request["command"], request["schema"]]);
    let bytes = wire::to_vec(&positional).unwrap();
    assert_eq!(RequestInputV1::read(&bytes), Err(JsonError::InvalidShape));
    let mut args_array = request;
    args_array["arguments"] = json!([null, "L-1", null, 2]);
    assert_eq!(
        RequestInputV1::read(&wire::to_vec(&args_array).unwrap()),
        Err(JsonError::InvalidShape)
    );

    let mut record = canonical::parse(RECORD).unwrap();
    let template = &record["template"];
    record["template"] = json!([template["id"], template["version"]]);
    let bytes = canonical::to_vec(&record).unwrap();
    assert_eq!(
        canonical::from_canonical_slice::<VerificationV1>(&bytes),
        Err(JsonError::InvalidShape)
    );

    let mut intent = canonical::parse(INTENT).unwrap();
    intent["expected_head"] = json!(["orders-api", null, 0]);
    let bytes = canonical::to_vec(&intent).unwrap();
    assert_eq!(
        canonical::from_canonical_slice::<PublicationIntentV1>(&bytes),
        Err(JsonError::InvalidShape)
    );
}

#[test]
fn response_extensions_preserve_data_and_cannot_shadow_a_wire_field() {
    let examples: Vec<Value> = canonical::from_slice(RESPONSES).unwrap();
    let mut example = examples[0]["response"].clone();
    example["projection"] = json!({"internal": "extension-content"});
    let mut typed: ResponseV1 = round_trip(&canonical::to_vec(&example).unwrap());
    assert_eq!(typed.extensions["projection"], example["projection"]);
    assert!(!format!("{typed:?}").contains("extension-content"));
    typed.extensions.insert("ok".into(), json!(false));
    assert_eq!(canonical::to_vec(&typed), Err(JsonError::DuplicateKey));

    example.as_object_mut().unwrap().remove("error");
    let encoded = canonical::to_vec(&example).unwrap();
    assert_eq!(
        canonical::from_slice::<ResponseV1>(&encoded),
        Err(JsonError::InvalidShape)
    );
}

#[test]
fn normalized_request_reader_uses_the_exact_command_argument_shape() {
    let mut input = canonical::parse(REQUEST).unwrap();
    input["arguments"]["rounds"] = json!(0);
    assert_eq!(
        RequestInputV1::read(&canonical::to_vec(&input).unwrap()),
        Err(JsonError::InvalidShape)
    );
    input["arguments"]["rounds"] = json!(2);
    input["arguments"]["lead_id"] = json!("R-1");
    assert_eq!(
        RequestInputV1::read(&canonical::to_vec(&input).unwrap()),
        Err(JsonError::InvalidShape)
    );

    input["command"] = json!("verify v2");
    let envelope = RequestInputV1::read(&canonical::to_vec(&input).unwrap()).unwrap();
    assert!(envelope.verify_arguments().is_err());
    assert!(envelope.retest_arguments().is_err());
}

#[test]
fn canonical_bytes_match_sorted_compact_utf8_with_array_order_intact() {
    let input = br#"{ "z": 0, "a": [{"z":true, "a":"\u00e9"}, 9007199254740991, 0.125] }"#;
    let value = canonical::parse(input).unwrap();
    let canonical = r#"{"a":[{"a":"é","z":true},9007199254740991,0.125],"z":0}"#;
    assert_eq!(canonical::to_vec(&value).unwrap(), canonical.as_bytes());
    assert_eq!(
        canonical::from_canonical_slice(input),
        Err::<Value, _>(JsonError::NonCanonical)
    );
    assert_eq!(
        canonical::from_canonical_slice(canonical.as_bytes()),
        Ok(value)
    );
    assert_eq!(
        canonical::parse(b"18446744073709551616"),
        Err(JsonError::UnsafeNumber)
    );
    assert_eq!(canonical::parse(b"null true"), Err(JsonError::Malformed));
    assert_eq!(canonical::parse(b"\"\xff\""), Err(JsonError::Malformed));
}

#[test]
fn evidence_accepts_exact_boundary_integers_and_rejects_outside_in_both_directions() {
    let safe = br#"{"counts":[-9007199254740991,9007199254740991]}"#;
    let parsed: Value = canonical::from_canonical_slice(safe).unwrap();
    assert_eq!(canonical::to_vec(&parsed).unwrap(), safe);

    // The first document is the unsafe-integer fixture in evidence/run.py.
    for unsafe_input in [
        br#"{"value":9007199254740992}"#.as_slice(),
        br#"{"counts":[{"value":-9007199254740992}]}"#,
        br#"{"counts":[{"value":9007199254740992}]}"#,
    ] {
        assert_eq!(canonical::parse(unsafe_input), Err(JsonError::UnsafeNumber));
        assert_eq!(
            canonical::from_canonical_slice::<Value>(unsafe_input),
            Err(JsonError::UnsafeNumber)
        );
        assert_eq!(
            canonical::from_digest::<Value>(unsafe_input, &Sha256Digest::of(unsafe_input)),
            Err(JsonError::UnsafeNumber)
        );
        let wire_value: Value = wire::from_slice(unsafe_input).unwrap();
        assert_eq!(canonical::to_vec(&wire_value), Err(JsonError::UnsafeNumber));
    }
    for number in [
        "9007199254740992.0",
        "-9007199254740992.0",
        "9.007199254740992e15",
    ] {
        assert_eq!(
            canonical::parse(number.as_bytes()),
            Err(JsonError::UnsafeNumber)
        );
    }

    let decimal = br#"{"counter":"9007199254740992"}"#;
    let parsed = canonical::parse(decimal).unwrap();
    assert_eq!(canonical::to_vec(&parsed).unwrap(), decimal);
}

#[test]
fn evidence_accepts_real_nested_null_and_rejects_nonfinite_tokens() {
    let intent: PublicationIntentV1 = canonical::from_slice(INTENT).unwrap();
    assert!(intent.artifact_id.is_none());
    let encoded = canonical::to_vec(&intent).unwrap();
    assert_eq!(
        canonical::parse(&encoded).unwrap().get("artifact_id"),
        Some(&Value::Null)
    );

    for nonfinite in ["NaN", "Infinity", "-Infinity", "1e999"] {
        let bytes = format!(r#"{{"nested":[null,{nonfinite}]}}"#);
        assert_eq!(
            canonical::parse(bytes.as_bytes()),
            Err(JsonError::Malformed)
        );
    }
}

#[test]
fn raw_and_canonical_digests_each_bind_their_exact_bytes() {
    let intent: PublicationIntentV1 = canonical::from_slice(INTENT).unwrap();
    let record: VerificationV1 = canonical::from_digest(RECORD, &intent.record_digest).unwrap();
    let encoded = canonical::to_vec(&record).unwrap();
    let expected_canonical = "2bf8f5b90bc55ce509023b4d12b1313735017a64ead3290f901896811d87e86c";
    assert_eq!(Sha256Digest::of(&encoded).as_str(), expected_canonical);
    assert_eq!(
        canonical::from_digest::<VerificationV1>(&encoded, &intent.record_digest),
        Err(JsonError::DigestMismatch)
    );
    assert_eq!(
        canonical::from_digest::<VerificationV1>(b"{", &intent.record_digest),
        Err(JsonError::DigestMismatch)
    );
}

#[test]
fn duplicate_members_are_rejected_before_typed_decoding() {
    for bytes in [
        br#"{"schema":"first","schema":"second"}"#.as_slice(),
        br#"{"principals":[{"session":"first","\u0073ession":"second"}]}"#,
        br#"{"limits":{"budget":{"ceiling":1,"ceiling":2}}}"#,
    ] {
        assert_eq!(canonical::parse(bytes), Err(JsonError::DuplicateKey));
    }
    let suspicious = br#"{"schema":"scourge.request-input.v1","command":"future","arguments":{"nested":{"x":1,"x":2}}}"#;
    assert_eq!(
        RequestInputV1::read(suspicious),
        Err(JsonError::DuplicateKey)
    );
}

#[test]
fn execution_identity_is_independent_of_frozen_input_bytes() {
    let sample = br#"{
        "template":{"id":"a/template","version":"1"},
        "slots":{},"principals":{},
        "oracle":{"id":"an.oracle","version":"1","digest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},
        "limits":{"rounds":2}
    }"#;
    let experiment: Experiment = round_trip(sample);
    let (bytes, digest) = experiment.freeze().unwrap();
    assert_eq!(experiment.freeze(), Ok((bytes, digest.clone())));
    let first = Run::declare("orders-api".parse().unwrap(), digest.clone());
    let second = Run::declare("orders-api".parse().unwrap(), digest.clone());
    assert_eq!(first.experiment_digest, digest);
    assert_eq!(first.experiment_digest, second.experiment_digest);
    assert_ne!(first.id, second.id);
    assert_ne!(first.request_key, second.request_key);
    assert_eq!(first.state, RunState::Declared);
    let decoded: Run = round_trip(&canonical::to_vec(&first).unwrap());
    assert_eq!(decoded, first);

    let mut experiment = experiment;
    experiment.limits.insert(
        "nested".parse().unwrap(),
        json!([{"max": 9_007_199_254_740_992_u64}]),
    );
    assert_eq!(experiment.freeze(), Err(JsonError::UnsafeNumber));
}

#[test]
fn owned_and_foreign_identities_remain_distinct_and_errors_hide_input() {
    assert!(LeadId::generate().as_str().starts_with("L-"));
    assert!(RunId::generate().as_str().starts_with("R-"));
    assert!(VerificationId::generate().as_str().starts_with("V-"));
    assert!(RequestKey::generate().as_str().starts_with("rk_"));
    assert!("R-1".parse::<LeadId>().is_err());
    assert!("rk_".parse::<RequestKey>().is_err());
    assert_eq!(
        "opaque:artifact/17".parse::<ArtifactId>().unwrap().as_str(),
        "opaque:artifact/17"
    );
    let session: SessionName = "a-session".parse().unwrap();
    assert_eq!(session.as_str(), "a-session");
    assert!(!format!("{session:?}").contains("a-session"));
    let error = "input-that-must-not-appear".parse::<RunId>().unwrap_err();
    assert_eq!(error.to_string(), "invalid run ID");
    assert!(
        "2024-02-29T12:00:00.000000001Z"
            .parse::<Timestamp>()
            .is_ok()
    );
    assert!("2025-02-29T12:00:00Z".parse::<Timestamp>().is_err());
    assert!(
        "2024-02-29T12:00:00.0000000001Z"
            .parse::<Timestamp>()
            .is_err()
    );
}
