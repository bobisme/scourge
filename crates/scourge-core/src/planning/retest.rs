//! Passive retest planning: the baseline, whether a sequential comparison is
//! valid, and how many rounds a retest needs (plan §6.8, INV-51, F-46).
//!
//! Nothing here opens an adapter or sends target traffic. The CLI renders the
//! result in the `verify --plan` envelope with the round count chosen here.

use crate::{
    canonical::Sha256Digest,
    domain::LeadRevision,
    ids::{EngagementId, VerificationId},
    template::Templates,
    wire::{
        Artifact, ErrorCode, OracleResult, Profile, RecordKind, VerificationV1, VersionedDigest,
    },
    workspace::BoundWorkspace,
};

use super::verification_claim;

/// The miss threshold when the engagement sets none (plan §6.8).
pub const DEFAULT_MISS_THRESHOLD: f64 = 0.05;

/// The one-sided confidence of the rate's lower bound (plan §6.8).
pub const LOWER_BOUND_CONFIDENCE: f64 = 0.95;

/// The named bound method, so a record or plan can say which one it used.
pub const LOWER_BOUND_METHOD: &str = "clopper-pearson-one-sided-0.95";

/// What a retest compares against: the finding's status record S (§5.1), read
/// from its own fields. An intermittent baseline is recognised by its profile,
/// `runtime-intermittent.v1`; k and n are its true rounds and all its retained
/// rounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Baseline {
    pub record_id: VerificationId,
    pub record_digest: Sha256Digest,
    pub profile: Profile,
    pub oracle: VersionedDigest,
    pub experiment_digest: Sha256Digest,
    pub true_rounds: u64,
    pub rounds: u64,
}

impl Baseline {
    /// Read a baseline from the status record. Only a `verify` record whose
    /// result is `true` and that has at least one true round can be one.
    pub fn from_status_record(artifact: &Artifact, record: &VerificationV1) -> Option<Self> {
        if record.kind != RecordKind::Verify || record.result != OracleResult::True {
            return None;
        }
        let true_rounds = record
            .rounds
            .iter()
            .filter(|round| round.result == OracleResult::True)
            .count() as u64;
        (true_rounds > 0).then(|| Self {
            record_id: record.record_id.clone(),
            record_digest: artifact.digest.clone(),
            profile: record.profile,
            oracle: record.oracle.clone(),
            experiment_digest: record.experiment_digest.clone(),
            true_rounds,
            rounds: record.rounds.len() as u64,
        })
    }

    pub fn intermittent(&self) -> bool {
        self.profile == Profile::RuntimeIntermittentV1
    }
}

/// The oracle and frozen experiment a retest would run with now.
#[derive(Clone, Debug, PartialEq)]
pub struct CurrentExperiment {
    pub oracle: VersionedDigest,
    pub experiment_digest: Sha256Digest,
    /// The engagement's `retest_miss_threshold`, if it sets one.
    pub miss_threshold: Option<f64>,
}

/// Why the experiment a retest would run cannot be resolved. A lead's read
/// route the registry does not document carries the same
/// `refused_read_route` extension `verify` shows (bn-b9xy).
#[derive(Clone, Debug, PartialEq)]
pub struct ExperimentRefusal {
    pub code: ErrorCode,
    pub refused_read_route: Option<serde_json::Value>,
}

impl From<ErrorCode> for ExperimentRefusal {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            refused_read_route: None,
        }
    }
}

/// Freeze the experiment the lead resolves to under the operator's bound
/// manifest, exactly as live verification would, and keep only its digests.
pub fn current_experiment(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    lead: &LeadRevision,
) -> Result<CurrentExperiment, ExperimentRefusal> {
    let (manifest, claim) = verification_claim(workspace, engagement, lead, &[])?;
    let experiment = Templates::resolve(&claim, &manifest)
        .map_err(|error| ExperimentRefusal {
            code: error.code(),
            refused_read_route: error.refused_read_route(),
        })?
        .ready()
        .map_err(|_| ErrorCode::SlotsIncomplete)?;
    let (_, experiment_digest) = experiment
        .freeze()
        .map_err(|_| ErrorCode::IntegrityFailure)?;
    Ok(CurrentExperiment {
        oracle: experiment.oracle.clone(),
        experiment_digest,
        miss_threshold: manifest.settings().retest_miss_threshold,
    })
}

/// Why a sequential retest cannot stand in for "before the fix" (F-19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequentialRefusal {
    OracleChanged {
        baseline: VersionedDigest,
        current: VersionedDigest,
    },
    ExperimentChanged {
        baseline: Sha256Digest,
        current: Sha256Digest,
    },
}

impl SequentialRefusal {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::OracleChanged { .. } => "oracle_changed",
            Self::ExperimentChanged { .. } => "experiment_changed",
        }
    }
}

/// A sequential retest is valid only if the oracle version and the
/// experiment digest are unchanged since the baseline ran (INV-51).
pub fn check_sequential(
    baseline: &Baseline,
    current: &CurrentExperiment,
) -> Result<(), Box<SequentialRefusal>> {
    if baseline.oracle != current.oracle {
        return Err(Box::new(SequentialRefusal::OracleChanged {
            baseline: baseline.oracle.clone(),
            current: current.oracle.clone(),
        }));
    }
    if baseline.experiment_digest != current.experiment_digest {
        return Err(Box::new(SequentialRefusal::ExperimentChanged {
            baseline: baseline.experiment_digest.clone(),
            current: current.experiment_digest.clone(),
        }));
    }
    Ok(())
}

/// The exact (Clopper–Pearson) one-sided 95% lower bound of a rate observed
/// as `true_rounds` in `rounds`: the rate p at which P(X ≥ k) = 0.05 for
/// X ~ Binomial(n, p). It is the bound that reproduces plan §6.8 and F-46:
/// 2 of 10 gives 0.0368 and 5 of 10 gives 0.2224. Wilson's bound (0.0686 for
/// 2 of 10) and the normal approximation (below zero) do not.
pub fn rate_lower_bound(true_rounds: u64, rounds: u64) -> f64 {
    if true_rounds == 0 || rounds == 0 {
        return 0.0;
    }
    let alpha = 1.0 - LOWER_BOUND_CONFIDENCE;
    let k = true_rounds.min(rounds);
    if k == rounds {
        // P(X ≥ n) = p^n.
        return alpha.powf(1.0 / rounds as f64);
    }
    // The upper tail grows with p, so bisect. A fixed iteration count keeps
    // the result identical on every run.
    let (mut low, mut high) = (0.0_f64, 1.0_f64);
    for _ in 0..200 {
        let middle = (low + high) / 2.0;
        if upper_tail(k, rounds, middle) > alpha {
            high = middle;
        } else {
            low = middle;
        }
    }
    low
}

/// P(X ≥ k) for X ~ Binomial(n, p), 0 < p < 1, summed in log space so that a
/// large n cannot overflow a binomial coefficient.
fn upper_tail(k: u64, n: u64, p: f64) -> f64 {
    let (ln_p, ln_q) = (p.ln(), (1.0 - p).ln());
    // ln C(n, i) built term by term from ln C(n, 0) = 0.
    let mut ln_choose = 0.0;
    let mut tail = 0.0;
    for i in 0..=n {
        if i > 0 {
            ln_choose += ((n - i + 1) as f64).ln() - (i as f64).ln();
        }
        if i >= k {
            tail += (ln_choose + i as f64 * ln_p + (n - i) as f64 * ln_q).exp();
        }
    }
    tail
}

/// The probability that an unfixed target whose rate is `rate` shows no true
/// round in `rounds`: (1 − rate)^N.
pub fn miss_probability(rate: f64, rounds: u64) -> f64 {
    (1.0 - rate).powf(rounds as f64)
}

/// The fewest rounds whose miss probability is at most `threshold`, or `None`
/// when the rate is zero and no finite count can bound the miss.
pub fn rounds_for(rate: f64, threshold: f64) -> Option<u64> {
    if rate <= 0.0 || !(threshold > 0.0 && threshold < 1.0) {
        return None;
    }
    if rate >= 1.0 {
        return Some(1);
    }
    let estimate = (threshold.ln() / (1.0 - rate).ln()).ceil().max(1.0);
    if !estimate.is_finite() || estimate > crate::json_input::MAX_SAFE_INTEGER as f64 {
        return None;
    }
    // Correct any rounding in the logarithms against the exact rule.
    let mut rounds = estimate as u64;
    while miss_probability(rate, rounds) > threshold {
        rounds += 1;
    }
    while rounds > 1 && miss_probability(rate, rounds - 1) <= threshold {
        rounds -= 1;
    }
    Some(rounds)
}

/// The sampling plan for an intermittent baseline, in the fields the record's
/// `intermittent_sampling` keeps (§6.9), before any round has run.
#[derive(Clone, Debug, PartialEq)]
pub struct IntermittentPlan {
    pub baseline_true: u64,
    pub baseline_rounds: u64,
    pub rate_lower_bound: f64,
    pub miss_threshold: f64,
    /// The miss probability at the planned round count.
    pub miss_probability: f64,
}

/// How many rounds a retest needs and how many it plans.
#[derive(Clone, Debug, PartialEq)]
pub struct RoundPlan {
    /// The fewest rounds that meet §6.8: at least the baseline's rounds and,
    /// for an intermittent baseline, a miss probability within the threshold.
    pub required: u64,
    /// The operator's `--rounds`, or `required`.
    pub planned: u64,
    pub intermittent: Option<IntermittentPlan>,
}

impl RoundPlan {
    /// Fewer rounds than required can at best give an `inconclusive`
    /// property result, with the miss probability stated.
    pub fn sufficient(&self) -> bool {
        self.planned >= self.required
    }
}

/// Plan the round count for a retest of `baseline`. `threshold` is the
/// engagement's `retest_miss_threshold`; `requested` is the operator's
/// `--rounds`. Fails only when no finite count bounds the miss.
pub fn round_plan(
    baseline: &Baseline,
    threshold: Option<f64>,
    requested: Option<u64>,
) -> Result<RoundPlan, ErrorCode> {
    let threshold = threshold.unwrap_or(DEFAULT_MISS_THRESHOLD);
    let mut required = baseline.rounds.max(1);
    let mut intermittent = None;
    if baseline.intermittent() {
        let bound = rate_lower_bound(baseline.true_rounds, baseline.rounds);
        let needed = rounds_for(bound, threshold).ok_or(ErrorCode::CapabilityUnavailable)?;
        required = required.max(needed);
        intermittent = Some(IntermittentPlan {
            baseline_true: baseline.true_rounds,
            baseline_rounds: baseline.rounds,
            rate_lower_bound: bound,
            miss_threshold: threshold,
            miss_probability: 0.0,
        });
    }
    let planned = requested.unwrap_or(required);
    if let Some(plan) = &mut intermittent {
        plan.miss_probability = miss_probability(plan.rate_lower_bound, planned);
    }
    Ok(RoundPlan {
        required,
        planned,
        intermittent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn baseline(profile: Profile, true_rounds: u64, rounds: u64) -> Baseline {
        Baseline {
            record_id: "V-baseline".parse().unwrap(),
            record_digest: Sha256Digest::of(b"baseline record"),
            profile,
            oracle: VersionedDigest {
                id: "web.private-object-read".parse().unwrap(),
                version: "1".parse().unwrap(),
                digest: Sha256Digest::of(b"oracle"),
            },
            experiment_digest: Sha256Digest::of(b"experiment"),
            true_rounds,
            rounds,
        }
    }

    fn rounded(value: f64, places: usize) -> String {
        format!("{value:.places$}")
    }

    /// F-46 and plan §6.8: a 2-in-10 baseline has a bound of 0.037 and needs
    /// 80 rounds; with 14 the miss probability is 59%, with 80 it is 5%.
    #[test]
    fn f46_two_in_ten_needs_eighty_rounds_and_fourteen_miss_59_percent() {
        let bound = rate_lower_bound(2, 10);
        assert_eq!(rounded(bound, 4), "0.0368");
        assert_eq!(rounds_for(bound, 0.05), Some(80));
        assert!(miss_probability(bound, 79) > 0.05);
        assert!(miss_probability(bound, 80) <= 0.05);
        assert_eq!(rounded(miss_probability(bound, 80), 2), "0.05");
        assert_eq!(rounded(miss_probability(bound, 14), 2), "0.59");

        let intermittent = baseline(Profile::RuntimeIntermittentV1, 2, 10);
        let planned = round_plan(&intermittent, None, None).unwrap();
        assert_eq!((planned.required, planned.planned), (80, 80));
        assert!(planned.sufficient());
        let sampling = planned.intermittent.unwrap();
        assert_eq!((sampling.baseline_true, sampling.baseline_rounds), (2, 10));
        assert_eq!(sampling.miss_threshold, DEFAULT_MISS_THRESHOLD);
        assert_eq!(rounded(sampling.miss_probability, 2), "0.05");

        let short = round_plan(&intermittent, None, Some(14)).unwrap();
        assert_eq!((short.required, short.planned), (80, 14));
        assert!(!short.sufficient());
        assert_eq!(
            rounded(short.intermittent.unwrap().miss_probability, 2),
            "0.59"
        );
    }

    #[test]
    fn five_in_ten_has_bound_0_22_and_needs_twelve_rounds() {
        let bound = rate_lower_bound(5, 10);
        assert_eq!(rounded(bound, 4), "0.2224");
        assert_eq!(rounds_for(bound, 0.05), Some(12));
        let planned =
            round_plan(&baseline(Profile::RuntimeIntermittentV1, 5, 10), None, None).unwrap();
        assert_eq!(planned.required, 12);
    }

    #[test]
    fn lower_bound_is_the_exact_binomial_tail_root() {
        for (k, n) in [(2, 10), (5, 10), (3, 5), (2, 2), (7, 40), (2, 400)] {
            let bound = rate_lower_bound(k, n);
            assert!(bound > 0.0 && bound < k as f64 / n as f64, "{k}/{n}");
            let tail = upper_tail(k, n, bound);
            assert!((tail - 0.05).abs() < 1e-9, "{k}/{n}: {tail}");
        }
        // All rounds true: p^n = 0.05.
        assert!((rate_lower_bound(10, 10).powi(10) - 0.05).abs() < 1e-12);
        assert_eq!(rate_lower_bound(0, 10), 0.0);
        assert_eq!(rounds_for(0.0, 0.05), None);
    }

    #[test]
    fn the_engagement_threshold_changes_the_count_and_the_baseline_count_is_a_floor() {
        let intermittent = baseline(Profile::RuntimeIntermittentV1, 2, 10);
        let strict = round_plan(&intermittent, Some(0.01), None).unwrap();
        let bound = rate_lower_bound(2, 10);
        assert_eq!(strict.required, rounds_for(bound, 0.01).unwrap());
        assert!(strict.required > 80);
        assert!(miss_probability(bound, strict.required) <= 0.01);
        assert!(miss_probability(bound, strict.required - 1) > 0.01);

        // A bound high enough to need fewer rounds than the baseline ran.
        let dense =
            round_plan(&baseline(Profile::RuntimeIntermittentV1, 9, 10), None, None).unwrap();
        assert!(rounds_for(rate_lower_bound(9, 10), 0.05).unwrap() < 10);
        assert_eq!(dense.required, 10);

        // A controlled baseline plans its own round count and no sampling.
        let controlled =
            round_plan(&baseline(Profile::RuntimeControlledV1, 2, 2), None, None).unwrap();
        assert_eq!((controlled.required, controlled.planned), (2, 2));
        assert!(controlled.intermittent.is_none());
    }

    /// A status record shaped as `runtime-intermittent.v1` will write it:
    /// every declared round retained, k of them true.
    fn status_record(profile: &str, results: &[&str]) -> VerificationV1 {
        let mut record: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../fixtures/contracts/scourge-v1/verification-record.json"
        ))
        .unwrap();
        let round = record["rounds"][0].clone();
        record["profile"] = profile.into();
        record["result"] = "true".into();
        record["exposure"] = "cross_principal".into();
        record["reproduction"] = if results.iter().all(|result| *result == "true") {
            "reproduced"
        } else {
            "intermittent"
        }
        .into();
        record["rounds"] = results
            .iter()
            .enumerate()
            .map(|(index, result)| {
                let mut round = round.clone();
                round["number"] = (index + 1).into();
                round["result"] = (*result).into();
                round
            })
            .collect();
        crate::wire::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap()
    }

    #[test]
    fn an_intermittent_baseline_is_recognised_from_the_record_fields() {
        let artifact = Artifact {
            artifact_id: "art-baseline".parse().unwrap(),
            digest: Sha256Digest::of(b"baseline bytes"),
        };
        let mut results = vec!["false"; 10];
        results[3] = "true";
        results[8] = "true";
        let record = status_record("runtime-intermittent.v1", &results);
        let baseline = Baseline::from_status_record(&artifact, &record).unwrap();
        assert!(baseline.intermittent());
        assert_eq!((baseline.true_rounds, baseline.rounds), (2, 10));
        assert_eq!(baseline.record_digest, artifact.digest);
        assert_eq!(baseline.record_id, record.record_id);
        assert_eq!(baseline.oracle, record.oracle);
        assert_eq!(baseline.experiment_digest, record.experiment_digest);
        assert_eq!(round_plan(&baseline, None, None).unwrap().required, 80);

        let controlled = status_record("runtime-controlled.v1", &["true", "true"]);
        let controlled = Baseline::from_status_record(&artifact, &controlled).unwrap();
        assert!(!controlled.intermittent());
        assert_eq!((controlled.true_rounds, controlled.rounds), (2, 2));

        // Only a true verify record is a baseline.
        let mut not_true = record.clone();
        not_true.result = OracleResult::False;
        assert!(Baseline::from_status_record(&artifact, &not_true).is_none());
        let mut retest = record;
        retest.kind = RecordKind::Retest;
        assert!(Baseline::from_status_record(&artifact, &retest).is_none());
    }

    #[test]
    fn sequential_needs_the_same_oracle_and_experiment() {
        let base = baseline(Profile::RuntimeControlledV1, 2, 2);
        let current = CurrentExperiment {
            oracle: base.oracle.clone(),
            experiment_digest: base.experiment_digest.clone(),
            miss_threshold: None,
        };
        assert_eq!(check_sequential(&base, &current), Ok(()));

        let mut oracle = current.clone();
        oracle.oracle.version = "2".parse().unwrap();
        let refused = check_sequential(&base, &oracle).unwrap_err();
        assert_eq!(refused.reason(), "oracle_changed");

        let mut experiment = current;
        experiment.experiment_digest = Sha256Digest::of(b"another experiment");
        let refused = check_sequential(&base, &experiment).unwrap_err();
        assert_eq!(
            *refused,
            SequentialRefusal::ExperimentChanged {
                baseline: base.experiment_digest.clone(),
                current: experiment.experiment_digest,
            }
        );
    }
}
