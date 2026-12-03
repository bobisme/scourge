//! The refutation of a lead that has no true record (plan §5.6, INV-10).
//!
//! A refutation needs a premise the claim cannot do without, and evidence for
//! that same basis. The only evidence a machine can check is the admitted
//! policy of an engagement revision. The same revision as the claim's, and an
//! admitted rule that allows the access the claim calls a violation, refutes
//! it. A later revision limits where the claim applies and refutes nothing. A
//! missing document or a missing rule leaves the lead unresolved. A target
//! response or an agent's note is never evidence here.

use crate::{
    engagement::{Label, ManifestRevision},
    policy::{Access, Policy, PolicyContext, PolicyDecision},
    wire::Exposure,
};

/// What one refutation established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The same-revision admitted rule allows the access. The claim is refuted.
    Refuted,
    /// The evidence is later than the claim's revision. It limits where the
    /// claim applies now (applicability `unestablished`) and refutes nothing.
    LaterPolicy,
    /// The evidence is older than the claim's revision: another basis.
    EarlierPolicy,
    /// The admitted rule does not allow the access, so it supports the claim.
    PolicyDenies,
    /// The policy document, the property or the rule is missing, so the
    /// contrary evidence for this basis does not exist yet.
    Unresolved(Gap),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// No manifest for the cited revision could be read.
    PolicyDocument,
    /// The cited revision does not declare the property.
    Property,
    /// The property has no admitted audience rule, or a principal is undeclared.
    Rule,
}

impl Outcome {
    pub const fn refutes(self) -> bool {
        matches!(self, Self::Refuted)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Refuted => "refuted",
            Self::LaterPolicy | Self::EarlierPolicy | Self::PolicyDenies => "not_refuted",
            Self::Unresolved(_) => "unresolved",
        }
    }

    pub const fn reason(self) -> &'static str {
        match self {
            Self::Refuted => "same-revision-policy-allows",
            Self::LaterPolicy => "later-policy-change",
            Self::EarlierPolicy => "earlier-policy-revision",
            Self::PolicyDenies => "policy-does-not-allow",
            Self::Unresolved(Gap::PolicyDocument) => "policy-document-missing",
            Self::Unresolved(Gap::Property) => "property-not-declared",
            Self::Unresolved(Gap::Rule) => "policy-rule-missing",
        }
    }

    /// A policy that changed later limits current applicability.
    pub const fn applicability(self) -> Option<&'static str> {
        match self {
            Self::LaterPolicy => Some("unestablished"),
            _ => None,
        }
    }
}

/// The access a claim calls a violation.
pub struct Basis<'a> {
    pub property: &'a Label,
    pub exposure: Exposure,
    /// The access the claim's oracle calls a violation.
    pub access: Access,
    pub owner: &'a Label,
    /// The authenticated non-owner, present only for a cross-principal claim.
    pub actor: Option<&'a Label>,
    /// The engagement revision the claim is about.
    pub claim_revision: u64,
    /// The engagement revision whose admitted policy is offered as evidence.
    pub policy_revision: u64,
}

/// Judge one refutation. `policy` is the manifest of `policy_revision` when it
/// could be read and checked against its recorded digest.
pub fn judge(basis: &Basis<'_>, policy: Option<&ManifestRevision>) -> Outcome {
    let Some(manifest) = policy else {
        return Outcome::Unresolved(Gap::PolicyDocument);
    };
    let Some(property) = manifest.properties().get(basis.property) else {
        return Outcome::Unresolved(Gap::Property);
    };
    let decision = Policy::allows_engagement(
        basis.exposure,
        PolicyContext {
            manifest,
            property: basis.property,
            resource: &property.resource,
            target_version: manifest.target_version(),
            access: basis.access,
            owner: basis.owner,
            actor: basis.actor,
        },
    );
    match decision {
        PolicyDecision::NoRule => Outcome::Unresolved(Gap::Rule),
        PolicyDecision::Denied => Outcome::PolicyDenies,
        PolicyDecision::Allowed => match basis.policy_revision.cmp(&basis.claim_revision) {
            std::cmp::Ordering::Equal => Outcome::Refuted,
            std::cmp::Ordering::Greater => Outcome::LaterPolicy,
            std::cmp::Ordering::Less => Outcome::EarlierPolicy,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical::Sha256Digest,
        engagement::{EngagementDraft, PassPin},
    };

    const DECLARATION: &str =
        include_str!("../../../../fixtures/target/schema-examples/engagement.toml");

    fn revision_one() -> ManifestRevision {
        revise(DECLARATION, None)
    }

    fn revise(declaration: &str, parent: Option<&ManifestRevision>) -> ManifestRevision {
        let draft = EngagementDraft::parse_toml(declaration.as_bytes()).unwrap();
        let reference = draft.settings().pass_ref.clone();
        let pass = PassPin {
            reference: &reference,
            digest: &Sha256Digest::of(b"pass"),
        };
        match parent {
            Some(parent) => parent.amend(draft, pass).unwrap(),
            None => draft.accept(pass).unwrap(),
        }
    }

    /// `orders` is owner-only at revision 1 and open to any signed-in user at
    /// revision 2.
    fn revision_two(one: &ManifestRevision) -> ManifestRevision {
        let (head, tail) = DECLARATION.split_once("[property.orders]").unwrap();
        let tail = tail.replacen("readers = \"owner\"", "readers = \"authenticated\"", 1);
        revise(&format!("{head}[property.orders]{tail}"), Some(one))
    }

    fn label(value: &str) -> Label {
        value.parse().unwrap()
    }

    fn basis<'a>(
        property: &'a Label,
        owner: &'a Label,
        actor: &'a Label,
        claim: u64,
        policy: u64,
    ) -> Basis<'a> {
        Basis {
            property,
            exposure: Exposure::CrossPrincipal,
            access: Access::Read,
            owner,
            actor: Some(actor),
            claim_revision: claim,
            policy_revision: policy,
        }
    }

    #[test]
    fn same_revision_policy_contradiction_refutes() {
        let one = revision_one();
        let two = revision_two(&one);
        let (orders, bulletins) = (label("orders"), label("bulletins"));
        let (alice, bob) = (label("alice"), label("bob"));
        // Revision 1 declares bulletins readable by any signed-in user.
        let outcome = judge(&basis(&bulletins, &alice, &bob, 1, 1), Some(&one));
        assert_eq!(outcome, Outcome::Refuted);
        assert!(outcome.refutes());
        // So does the revision-2 rule on orders, for a claim about revision 2.
        assert_eq!(
            judge(&basis(&orders, &alice, &bob, 2, 2), Some(&two)),
            Outcome::Refuted
        );
        // An owner-only rule supports the claim and refutes nothing.
        assert_eq!(
            judge(&basis(&orders, &alice, &bob, 1, 1), Some(&one)),
            Outcome::PolicyDenies
        );
    }

    #[test]
    fn a_later_policy_change_does_not_refute_and_leaves_applicability_unestablished() {
        let one = revision_one();
        let two = revision_two(&one);
        let (orders, alice, bob) = (label("orders"), label("alice"), label("bob"));
        let outcome = judge(&basis(&orders, &alice, &bob, 1, 2), Some(&two));
        assert_eq!(outcome, Outcome::LaterPolicy);
        assert!(!outcome.refutes());
        assert_eq!(outcome.name(), "not_refuted");
        assert_eq!(outcome.applicability(), Some("unestablished"));
        // The earlier rule is another basis, too.
        assert_eq!(
            judge(&basis(&orders, &alice, &bob, 2, 1), Some(&two)),
            Outcome::EarlierPolicy
        );
    }

    #[test]
    fn a_missing_policy_document_or_rule_is_unresolved() {
        let one = revision_one();
        let (orders, alice, bob) = (label("orders"), label("alice"), label("bob"));
        let missing = judge(&basis(&orders, &alice, &bob, 1, 1), None);
        assert_eq!(missing, Outcome::Unresolved(Gap::PolicyDocument));
        assert_eq!(missing.name(), "unresolved");
        assert!(!missing.refutes());
        assert_eq!(
            judge(&basis(&label("absent"), &alice, &bob, 1, 1), Some(&one)),
            Outcome::Unresolved(Gap::Property)
        );
        // A principal the policy never declared leaves no rule to apply.
        assert_eq!(
            judge(
                &basis(&label("bulletins"), &alice, &label("mallory"), 1, 1),
                Some(&one)
            ),
            Outcome::Unresolved(Gap::Rule)
        );
    }

    fn orders_with(readers: &str, writers: &str) -> ManifestRevision {
        let declaration = DECLARATION.replacen(
            "readers = \"owner\"\nwriters = \"owner\"",
            &format!("readers = \"{readers}\"\nwriters = \"{writers}\""),
            1,
        );
        revise(&declaration, None)
    }

    #[test]
    fn a_state_change_claim_is_judged_by_writers_not_readers() {
        let (orders, alice, bob) = (label("orders"), label("alice"), label("bob"));
        let write = |manifest: &ManifestRevision| {
            let mut basis = basis(&orders, &alice, &bob, 1, 1);
            basis.access = Access::for_claim_class("web-authz/state-change");
            judge(&basis, Some(manifest))
        };
        // Readers allow the actor, writers do not: the write is forbidden.
        let readable = orders_with("authenticated", "owner");
        assert_eq!(write(&readable), Outcome::PolicyDenies);
        // The same claim read as an object read would wrongly refute.
        assert_eq!(
            judge(&basis(&orders, &alice, &bob, 1, 1), Some(&readable)),
            Outcome::Refuted
        );
        // Writers allow the actor: the claim is refuted.
        let writable = orders_with("owner", "authenticated");
        assert_eq!(write(&writable), Outcome::Refuted);
    }
}
