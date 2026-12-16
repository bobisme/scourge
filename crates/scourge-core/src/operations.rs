//! Compiled request grammar for the shipped M1 fixture pack.
//!
//! Engagements and frozen experiments deliberately contain inert registered
//! references, never methods, routes, bodies, or extractors.  This module is
//! the typed half of that contract.  It recognizes only the operation and
//! selector tuples compiled into this build and checks the exact property
//! digest before returning executable request grammar.

use crate::{
    canonical::{self, Sha256Digest},
    engagement::{ManifestRevision, Property},
    ids::{SessionName, WireText},
    operator_registry::{OperatorRegistry, Shape, WriteShape},
    template::{BoundPrincipal, FrozenExperiment, Method},
    wire::VersionedDigest,
};

pub(crate) const REGISTRY_ID: &str = "scourge.fixture-operations.v1";
pub(crate) const ANONYMOUS_SESSION: &str = "scourge_anonymous";
pub(crate) const IDENTITY_PATH: &str = "/app/api/me";
pub(crate) const IDENTITY_OPERATION: &str = "operation.identity.probe";
pub(crate) const IDENTITY_SELECTOR: &str = "selector.identity.subject";
pub(crate) const IDENTITY_SUBJECT_FIELD: &str = "id";
pub(crate) const OBJECT_ID_FIELD: &str = "id";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FieldSpec {
    pub selector: String,
    pub json_name: String,
}

/// One registered resource: the compiled fixture's, or an operator entry's
/// (plan 6.2). The executor derives every request from these strings alone.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ResourceSpec {
    resource: String,
    read: String,
    plant: String,
    remove: String,
    /// The registered field write, when the resource has one. Operator
    /// entries carry none until the registry vocabulary grows a write route.
    write: Option<String>,
    id_from: String,
    fields: Vec<FieldSpec>,
    collection: String,
    macro_name: String,
    /// The request grammar: compiled for the fixture, derived from the
    /// operator entry otherwise.
    shape: Shape,
    /// `(operation reference, path template)` of each alternate read route.
    alt_reads: Vec<(String, String)>,
    /// Collection paths that serve the same objects by another route. A retest
    /// reads through each of them (plan 6.8, F-18). Plant and remove never use
    /// one, and an ordinary verify ignores them.
    alternates: Vec<String>,
    /// `(operation reference, write)` of each alternate write.
    alt_writes: Vec<(String, WriteShape)>,
}

impl ResourceSpec {
    /// Whether `operation` is this resource's write or one of its alternates.
    fn write_named(&self, operation: &str) -> bool {
        self.write.as_deref() == Some(operation)
            || self
                .alt_writes
                .iter()
                .any(|(reference, _)| reference == operation)
    }

    /// The path template an operation reference names as this resource's
    /// read: the item read, or an alternate read of the same object.
    fn read_path(&self, operation: &str) -> Option<&str> {
        if operation == self.read {
            return Some(self.shape.item.as_str());
        }
        self.alt_reads
            .iter()
            .find(|(reference, _)| reference == operation)
            .map(|(_, path)| path.as_str())
    }
}

struct StaticSpec {
    resource: &'static str,
    read: &'static str,
    plant: &'static str,
    remove: &'static str,
    /// The registered field write: `PATCH {collection}/{id}` with one JSON
    /// member per registered field. `None` when the resource has no
    /// registered write, so no state-change experiment can bind it.
    write: Option<&'static str>,
    id_from: &'static str,
    fields: &'static [(&'static str, &'static str)],
    collection: &'static str,
    macro_name: &'static str,
}

/// The item read templates a retest reads through besides `read_path`: the
/// resource's other declared read routes (the compiled fixture's second route,
/// or an operator entry's `alt_reads`, plus the plain item read when the
/// property itself reads an alternate). Each is a full path template.
fn retest_alternates(spec: &ResourceSpec, read_path: &str) -> Vec<String> {
    let mut routes: Vec<String> = Vec::new();
    for route in
        std::iter::once(spec.shape.item.as_str()).chain(spec.alternates.iter().map(String::as_str))
    {
        if route != read_path && !routes.iter().any(|seen| seen == route) {
            routes.push(route.to_owned());
        }
    }
    routes
}

/// The compiled fixture's second read routes, by resource reference.
const ALTERNATES: &[(&str, &str)] = &[
    ("resource.orders", "/app/api/order-lookup"),
    ("resource.private-reports", "/app/api/private-report-lookup"),
    ("resource.cached-reports", "/app/api/cached-report-lookup"),
];

fn compiled_alternates(resource: &str) -> Vec<String> {
    ALTERNATES
        .iter()
        .filter(|(reference, _)| *reference == resource)
        .map(|(_, path)| (*path).to_owned())
        .collect()
}

const NOTE: &[(&str, &str)] = &[("note", "note")];
const NOTE_DETAIL: &[(&str, &str)] = &[("note", "note"), ("detail", "detail")];

macro_rules! resource {
    ($name:literal, $path:literal, $macro:literal, $fields:expr) => {
        resource!($name, $path, $macro, $fields, None)
    };
    ($name:literal, $path:literal, $macro:literal, $fields:expr, $write:expr) => {
        StaticSpec {
            resource: concat!("resource.", $name),
            read: concat!("operation.", $name, ".read"),
            plant: concat!("operation.", $name, ".create"),
            remove: concat!("operation.", $name, ".delete"),
            write: $write,
            id_from: concat!("selector.", $name, ".response.id"),
            fields: $fields,
            collection: concat!("/app/api/", $path),
            macro_name: $macro,
        }
    };
}

const RESOURCES: &[StaticSpec] = &[
    resource!(
        "orders",
        "orders",
        "create-order",
        NOTE_DETAIL,
        Some("operation.orders.write")
    ),
    resource!("invoices", "invoices", "create-invoice", NOTE),
    resource!("tenant-notes", "tenant-notes", "create-tenant-note", NOTE),
    resource!("bulletins", "bulletins", "create-bulletin", NOTE),
    resource!("catalog", "catalog", "create-catalog-entry", NOTE),
    resource!(
        "private-reports",
        "private-reports",
        "create-private-report",
        NOTE_DETAIL
    ),
    resource!(
        "cached-reports",
        "cached-reports",
        "create-cached-report",
        NOTE_DETAIL
    ),
    resource!(
        "login-reports",
        "login-reports",
        "create-login-report",
        NOTE
    ),
    resource!(
        "stale-reports",
        "stale-reports",
        "create-stale-report",
        NOTE
    ),
    resource!(
        "forbidden-reports",
        "forbidden-reports",
        "create-forbidden-report",
        NOTE
    ),
    resource!("echo-reports", "echo-reports", "create-echo-report", NOTE),
    resource!(
        "expiring-reports",
        "expiring-reports",
        "create-expiring-report",
        NOTE
    ),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DispatchPrincipal {
    Owner,
    Other,
    Anonymous,
    /// The outbound-fetch template's `actor` slot principal.
    Actor,
}

/// The compiled round recipe a frozen experiment names through its oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recipe {
    /// `web.private-object-read.v1`: two plants and five reads.
    ObjectRead,
    /// `web.forbidden-state-change.v1`: one plant, three writes, three owner
    /// reads.
    StateChange,
    /// `web.ssrf-callback.v1`: the actor's fetch route, observed through the
    /// bound out-of-band collector (docs/adr/out-of-band-observer.md §4).
    OutboundFetch,
}

impl Recipe {
    fn of(experiment: &FrozenExperiment) -> Result<Self, RegistryError> {
        Self::for_oracle(&experiment.oracle)
    }

    /// The recipe a registered oracle identity runs. A template names the
    /// same identity its experiments freeze, so a plan can know the recipe
    /// before any slot is resolved.
    pub(crate) fn for_oracle(oracle: &VersionedDigest) -> Result<Self, RegistryError> {
        match (oracle.id.as_str(), oracle.version.as_str()) {
            (crate::verification::registry::ORACLE_ID, "1") => Ok(Self::ObjectRead),
            (crate::verification::state_change::registry::ORACLE_ID, "1") => Ok(Self::StateChange),
            (crate::verification::ssrf_callback::registry::ORACLE_ID, "1") => {
                Ok(Self::OutboundFetch)
            }
            _ => Err(RegistryError::Unsupported),
        }
    }

    /// The input artifacts one round adds to its record. Every dispatched
    /// action retains one original flow, and a round's identity probes cite
    /// the originals of their own flows, so the count is the dispatch
    /// table's action total, each removal's confirming read included.
    pub(crate) fn inputs_per_round(self) -> u64 {
        self.dispatches().iter().map(DispatchSpec::sends).sum()
    }

    /// The exact per-round dispatch table for this recipe.
    pub(crate) fn dispatches(self) -> &'static [DispatchSpec] {
        match self {
            Self::ObjectRead => ROUND_DISPATCHES,
            Self::StateChange => STATE_CHANGE_DISPATCHES,
            Self::OutboundFetch => OUTBOUND_FETCH_DISPATCHES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DispatchSpec {
    pub flow: &'static str,
    pub principal: DispatchPrincipal,
    pub actions: u64,
    /// The confirming reads the step may add: one owner read after each
    /// removal answered with a 2xx other than `204` (bn-3e9a). Only `C` has
    /// any.
    pub confirm_reads: u64,
}

/// The plant steps: a resource's setup steps are sent inside each, before
/// its create (M3.7).
pub(crate) const PLANT_FLOWS: [&str; 2] = ["P", "P2"];

impl DispatchSpec {
    /// Every send the step may make, its confirming reads included.
    pub(crate) fn sends(&self) -> u64 {
        self.actions + self.confirm_reads
    }
}

/// The exact per-round action cardinality used by both admission and execution.
/// An authenticated Teapot send reserves request+login+retry; anonymous sends
/// reserve only their request.
pub(crate) const ROUND_DISPATCHES: &[DispatchSpec] = &[
    DispatchSpec {
        flow: "I1",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I2",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "P",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "P2",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "F0",
        principal: DispatchPrincipal::Anonymous,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "F1",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "F2",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "F3",
        principal: DispatchPrincipal::Anonymous,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "F4",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I3",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I4",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "C",
        principal: DispatchPrincipal::Owner,
        actions: 2,
        confirm_reads: 2,
    },
];

/// The state-change round. Every write and read targets the one planted
/// object; only `W1` (other) and `W3` (anonymous) are treatments.
pub(crate) const STATE_CHANGE_DISPATCHES: &[DispatchSpec] = &[
    DispatchSpec {
        flow: "I1",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I2",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "P",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "W2",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "R2",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "W1",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "R1",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "W3",
        principal: DispatchPrincipal::Anonymous,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "R3",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I3",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I4",
        principal: DispatchPrincipal::Other,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "C",
        principal: DispatchPrincipal::Owner,
        actions: 1,
        confirm_reads: 1,
    },
];

/// The outbound-fetch round (docs/adr/out-of-band-observer.md §4): the
/// actor's identity probes, the verifier's anonymous request to the probe
/// token's callback URL (K), the baseline and stimulus fetches, and a cleanup
/// step that sends nothing, since a fetch plants nothing.
pub(crate) const OUTBOUND_FETCH_DISPATCHES: &[DispatchSpec] = &[
    DispatchSpec {
        flow: "I1",
        principal: DispatchPrincipal::Actor,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "K",
        principal: DispatchPrincipal::Anonymous,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "B",
        principal: DispatchPrincipal::Actor,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "S",
        principal: DispatchPrincipal::Actor,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "I2",
        principal: DispatchPrincipal::Actor,
        actions: 1,
        confirm_reads: 0,
    },
    DispatchSpec {
        flow: "C",
        principal: DispatchPrincipal::Actor,
        actions: 0,
        confirm_reads: 0,
    },
];

/// One frozen experiment's executable registration. What every recipe
/// shares sits here; what only a property recipe or only the outbound-fetch
/// recipe has sits in [`OperationsPart`], so neither is ever filled with the
/// other's data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RegisteredOperations {
    pub recipe: Recipe,
    pub registry_digest: Sha256Digest,
    /// The binding's pinned operator-entries digest, only when operator
    /// entries extend the compiled table. Built-in-only records carry none.
    pub operator_registry_digest: Option<Sha256Digest>,
    pub anonymous_session: SessionName,
    /// The identity probe route (`GET`).
    pub identity_path: String,
    pub part: OperationsPart,
}

/// The recipe-specific half of [`RegisteredOperations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OperationsPart {
    /// A private-object-read or state-change experiment's property.
    Property(Box<PropertyOperations>),
    /// An outbound-fetch experiment's fetch route (bn-3qqc).
    Outbound(OutboundOperations),
}

/// What an outbound-fetch round sends: the actor's session, the registry
/// fetch route the engagement's `[fetch.LABEL]` names, and where the identity
/// probe names its subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutboundOperations {
    pub actor_session: SessionName,
    /// The engagement fetch's operation, `operation.NAME.fetch`.
    pub fetch_operation: crate::engagement::OperationRef,
    /// The registry's `fetches.NAME` route.
    pub fetch: crate::operator_registry::Fetch,
    /// The identity subject's JSON pointer in the identity response.
    pub identity_subject: String,
}

/// What a property recipe plants, reads, writes and removes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PropertyOperations {
    pub owner_session: SessionName,
    pub other_session: SessionName,
    pub collection: String,
    /// The request grammar of the property's resource.
    pub shape: Shape,
    /// The read route template the treatment reads (F0 to F4) and a replay
    /// use: the property's own read, or the documented alternate the lead
    /// named (bn-b9xy).
    pub read_path: String,
    /// The resource's item read. Every read that confirms a removal goes
    /// here, never to a lead-chosen route, so a cached or lagging alternate
    /// can neither block nor fake a removal's confirmation (INV-40).
    pub confirm_path: String,
    /// Other read routes to the same objects, in registry order.
    pub alternates: Vec<String>,
    /// Passive Teapot dry-run probe only. Execution never replays this mutable macro.
    pub macro_name: WireText,
    pub fields: Vec<FieldSpec>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum RegistryError {
    #[error("the frozen experiment is not executable by the compiled operation registry")]
    Unsupported,
    #[error("the retained engagement does not match the frozen experiment")]
    EngagementMismatch,
    #[error("the frozen principal session cannot be used by Teapot")]
    Session,
}

/// The trusted registry an engagement resolves against: the compiled
/// development-fixture entries, extended by the operator entries pinned in
/// the verifier runtime binding. It is built only from the compiled table and
/// an [`OperatorRegistry`] read from operator authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Registry {
    specs: Vec<ResourceSpec>,
    identity_path: String,
    identity_subject: String,
    operator: Option<Sha256Digest>,
}

/// Whether the compiled registry already registers `resource.<name>`.
pub(crate) fn compiled_resource(name: &str) -> bool {
    let reference = format!("resource.{name}");
    RESOURCES.iter().any(|spec| spec.resource == reference)
}

impl Registry {
    #[cfg(test)]
    pub fn compiled() -> Self {
        Self::extended(None)
    }

    /// The registry of a retained manifest: compiled, plus the operator
    /// entries the binding attached to it.
    pub fn of(manifest: &ManifestRevision) -> Self {
        Self::extended(manifest.operator_registry())
    }

    pub fn extended(operator: Option<&OperatorRegistry>) -> Self {
        let mut specs: Vec<ResourceSpec> = RESOURCES
            .iter()
            .map(|spec| ResourceSpec {
                resource: spec.resource.to_owned(),
                read: spec.read.to_owned(),
                plant: spec.plant.to_owned(),
                remove: spec.remove.to_owned(),
                write: spec.write.map(str::to_owned),
                id_from: spec.id_from.to_owned(),
                fields: spec
                    .fields
                    .iter()
                    .map(|(selector, json_name)| FieldSpec {
                        selector: (*selector).to_owned(),
                        json_name: (*json_name).to_owned(),
                    })
                    .collect(),
                collection: spec.collection.to_owned(),
                macro_name: spec.macro_name.to_owned(),
                shape: Shape::compiled(
                    spec.collection,
                    spec.write.map(|_| {
                        spec.fields
                            .iter()
                            .map(|(selector, json)| ((*selector).to_owned(), (*json).to_owned()))
                            .collect()
                    }),
                ),
                alt_reads: Vec::new(),
                alternates: compiled_alternates(spec.resource)
                    .into_iter()
                    .map(|path| format!("{path}/{}", crate::operator_registry::KEY))
                    .collect(),
                alt_writes: Vec::new(),
            })
            .collect();
        let mut identity_path = IDENTITY_PATH.to_owned();
        let mut identity_subject = crate::operator_registry::DEFAULT_POINTER.to_owned();
        if let Some(operator) = operator {
            if let Some(path) = &operator.identity_path {
                identity_path.clone_from(path);
            }
            if let Some(subject) = &operator.identity_subject {
                identity_subject.clone_from(subject);
            }
            for (name, entry) in &operator.resources {
                let shape = operator
                    .shape(name)
                    .expect("a registered resource has a shape");
                specs.push(ResourceSpec {
                    resource: format!("resource.{name}"),
                    read: format!("operation.{name}.read"),
                    plant: format!("operation.{name}.create"),
                    remove: format!("operation.{name}.delete"),
                    write: shape
                        .write
                        .as_ref()
                        .map(|_| format!("operation.{name}.write")),
                    id_from: format!("selector.{name}.response.id"),
                    fields: entry
                        .fields
                        .iter()
                        .map(|(selector, json_name)| FieldSpec {
                            selector: selector.clone(),
                            json_name: json_name.clone(),
                        })
                        .collect(),
                    collection: entry.create.path.clone(),
                    macro_name: operator_macro(name),
                    alt_reads: shape
                        .alt_reads
                        .iter()
                        .map(|(alt, path)| (format!("operation.{name}.read.{alt}"), path.clone()))
                        .collect(),
                    alt_writes: shape
                        .alt_writes
                        .iter()
                        .map(|(alt, write)| {
                            (format!("operation.{name}.write.{alt}"), write.clone())
                        })
                        .collect(),
                    alternates: shape
                        .alt_reads
                        .iter()
                        .map(|(_, path)| path.clone())
                        .collect(),
                    shape,
                });
            }
        }
        Self {
            specs,
            identity_path,
            identity_subject,
            operator: operator.map(|operator| operator.digest.clone()),
        }
    }

    /// The digest of the operator entries pinned in the runtime binding, when
    /// they extend the compiled table. This is the value `init --runtime`
    /// reports; [`Self::digest`] folds it together with the compiled table.
    pub fn operator_digest(&self) -> Option<Sha256Digest> {
        self.operator.clone()
    }

    pub fn identity_path(&self) -> &str {
        &self.identity_path
    }

    pub fn identity_subject(&self) -> &str {
        &self.identity_subject
    }

    fn spec(&self, resource: &str) -> Option<&ResourceSpec> {
        self.specs.iter().find(|spec| spec.resource == resource)
    }

    /// The method an operation reference resolves to, for the INV-37 guard.
    /// The shape of the registry fixes it: reads are `GET`, creates `POST`
    /// and deletes `DELETE`; operator entries are validated to say the same.
    pub fn method_of(&self, operation: &str) -> Option<Method> {
        self.specs.iter().find_map(|spec| {
            if spec.read == operation || spec.alt_reads.iter().any(|(alt, _)| alt == operation) {
                Some(Method::Get)
            } else if spec.write.as_deref() == Some(operation) {
                spec.shape.write.as_ref().map(|write| write.method)
            } else if let Some((_, write)) = spec
                .alt_writes
                .iter()
                .find(|(reference, _)| reference == operation)
            {
                Some(write.method)
            } else if spec.plant == operation {
                Some(Method::Post)
            } else if spec.remove == operation {
                Some(Method::Delete)
            } else {
                None
            }
        })
    }

    /// The pinned identity of this registry. Compiled-only registries keep
    /// the digest they always had; an extension folds in the operator
    /// entries' own digest.
    pub fn digest(&self) -> Sha256Digest {
        let compiled = compiled_digest();
        match &self.operator {
            None => compiled,
            Some(operator) => Sha256Digest::of(
                format!(
                    "{}\noperator-registry={}",
                    compiled.as_str(),
                    operator.as_str()
                )
                .as_bytes(),
            ),
        }
    }

    /// Classify one property against this registry without sending anything.
    /// Returns the resource shape only when there is no gap.
    pub fn classify_property(
        &self,
        property: &Property,
    ) -> Result<CheckResource, Vec<PropertyGap>> {
        let Some(spec) = self.spec(property.resource.as_str()) else {
            return Err(vec![PropertyGap::UnregisteredResource]);
        };
        let expected = expected_fields(spec);
        let mut gaps = Vec::new();
        let canary_fields = property
            .plant
            .fields
            .iter()
            .filter(|field| expected.iter().any(|expected| expected == field.as_str()))
            .count();
        if canary_fields == 0 {
            gaps.push(PropertyGap::NoCanaryField);
        } else if !plant_fields_registered(property, &expected) {
            gaps.push(PropertyGap::UnregisteredField);
        }
        if property.remove.as_str() != spec.remove {
            gaps.push(PropertyGap::NoRemoveRoute);
        }
        if spec.read_path(property.read.as_str()).is_none()
            || property.plant.operation.as_str() != spec.plant
            || property.plant.id_from.as_str() != spec.id_from
            || !write_registered(property, spec)
        {
            gaps.push(PropertyGap::UnregisteredOperation);
        }
        debug_assert_eq!(gaps.is_empty(), validate_property(property, spec).is_ok());
        match spec.read_path(property.read.as_str()) {
            Some(read_path) if gaps.is_empty() => Ok(CheckResource {
                collection: spec.collection.clone(),
                fields: spec.fields.clone(),
                shape: spec.shape.clone(),
                read_path: read_path.to_owned(),
            }),
            _ => Err(gaps),
        }
    }
}

impl Registry {
    /// The first key of a stored-script stanza that names nothing this
    /// registry registers, with the reason, or `None` when every key resolves
    /// (docs/adr/browser-observer.md). The store is a resource's create, the
    /// field one of that resource's registered fields, the removal the same
    /// resource's delete, and the page one of the operator registry's pages.
    pub fn script_gap(
        &self,
        script: &crate::engagement::ScriptProperty,
        operator: Option<&crate::operator_registry::OperatorRegistry>,
    ) -> Option<(&'static str, &'static str)> {
        let Some(spec) = self
            .specs
            .iter()
            .find(|spec| spec.plant == script.store.as_str())
        else {
            return Some((
                "store",
                "names a create operation the registry does not register",
            ));
        };
        if !expected_fields(spec)
            .iter()
            .any(|field| field == script.field.as_str())
        {
            return Some((
                "field",
                "names a field the store's resource does not register",
            ));
        }
        let page = crate::engagement::page_name(&script.page);
        if !page
            .is_some_and(|page| operator.is_some_and(|registry| registry.pages.contains_key(page)))
        {
            return Some(("page", "names a page the registry does not register"));
        }
        if spec.remove != script.remove.as_str() {
            return Some((
                "remove",
                "is not the registered removal operation of the store's resource",
            ));
        }
        None
    }
}

impl crate::template::OperationMethods for Registry {
    fn method(&self, operation: &crate::engagement::OperationRef) -> Option<Method> {
        self.method_of(operation.as_str())
    }

    fn read_routes(
        &self,
        resource: &crate::engagement::ResourceRef,
    ) -> Vec<crate::engagement::OperationRef> {
        self.documented_reads(resource.as_str())
            .into_iter()
            .filter_map(|route| route.parse().ok())
            .collect()
    }
}

impl Registry {
    /// The read routes this registry documents for one resource, as
    /// operation references: the item read, then each `alt_reads` entry in
    /// registry order. Empty for an unregistered resource.
    pub(crate) fn documented_reads(&self, resource: &str) -> Vec<String> {
        self.spec(resource).map_or_else(Vec::new, |spec| {
            std::iter::once(spec.read.clone())
                .chain(
                    spec.alt_reads
                        .iter()
                        .map(|(reference, _)| reference.clone()),
                )
                .collect()
        })
    }
}

/// The read routes the registry of a workspace documents for `resource`: the
/// compiled entries plus the operator entries bound to the engagement. A lead
/// may name only one of these as its read route (bn-b9xy).
pub fn documented_reads(operator: Option<&OperatorRegistry>, resource: &str) -> Vec<String> {
    Registry::extended(operator).documented_reads(resource)
}

/// bn-2ccs: the read routes the registry documents for the experiment's
/// resource that its run does not read through, as the operation references
/// a lead's `read=` slot takes, in registry order. A flaw reachable only on
/// one of them reads `false` through the route the run did use. Empty for a
/// state-change experiment, which reads only through the property's own
/// read, and for an experiment the registry cannot resolve.
pub fn untested_read_routes(
    experiment: &FrozenExperiment,
    manifest: &ManifestRevision,
) -> Vec<String> {
    let Ok(operations) = RegisteredOperations::resolve(experiment, manifest) else {
        return Vec::new();
    };
    let (Some(binding), Ok(read)) = (&experiment.property, slot_value(experiment, "read")) else {
        return Vec::new();
    };
    if operations.recipe == Recipe::StateChange {
        return Vec::new();
    }
    Registry::of(manifest)
        .documented_reads(binding.resource.as_str())
        .into_iter()
        .filter(|route| route != read)
        .collect()
}

/// The path template of `operation` when the registry documents it as a read
/// route of `resource`: the item read or one of its alternates. A coverage
/// read uses it to tell whether a route names `{actor.NAME}`.
pub fn read_route_path(
    operator: Option<&OperatorRegistry>,
    resource: &str,
    operation: &str,
) -> Option<String> {
    Registry::extended(operator)
        .spec(resource)?
        .read_path(operation)
        .map(str::to_owned)
}

/// The role of one documented route of a resource in the surface map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteRole {
    Read,
    AltRead,
    Write,
    AltWrite,
    Create,
    Delete,
}

impl RouteRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::AltRead => "alt_read",
            Self::Write => "write",
            Self::AltWrite => "alt_write",
            Self::Create => "create",
            Self::Delete => "delete",
        }
    }
}

/// One route the registry documents for a resource: its role, method and
/// path template as the registry writes it (`{id}` where the key goes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegistryRoute {
    pub role: RouteRole,
    pub method: &'static str,
    pub path: String,
    /// Whether the key may span several `/`-separated segments.
    pub slashes: bool,
}

/// Every route the registry of a workspace (compiled entries plus the
/// operator entries bound to the engagement) documents for `resource`: the
/// item read and its alternates, the writes, the create and the delete.
/// `None` for a resource the registry does not register.
pub fn resource_routes(
    operator: Option<&OperatorRegistry>,
    resource: &str,
) -> Option<Vec<RegistryRoute>> {
    let registry = Registry::extended(operator);
    let spec = registry.spec(resource)?;
    let shape = &spec.shape;
    let slashes = shape.key_slashes;
    let delete_slashes = shape
        .delete_key
        .as_ref()
        .map_or(slashes, |delete| delete.key_slashes);
    let route = |role, method: Method, path: &str, slashes| RegistryRoute {
        role,
        method: method.as_str(),
        path: path.to_owned(),
        slashes,
    };
    let mut routes = vec![route(RouteRole::Read, Method::Get, &shape.item, slashes)];
    for (_, path) in &spec.alt_reads {
        routes.push(route(RouteRole::AltRead, Method::Get, path, slashes));
    }
    for path in &spec.alternates {
        routes.push(route(RouteRole::AltRead, Method::Get, path, slashes));
    }
    let writes = shape
        .write
        .iter()
        .map(|write| (RouteRole::Write, write))
        .chain(
            spec.alt_writes
                .iter()
                .map(|(_, write)| (RouteRole::AltWrite, write)),
        );
    for (role, write) in writes {
        routes.push(route(role, write.method, &write.path, slashes));
        if let Some(owner) = &write.owner_path {
            routes.push(route(role, write.method, owner, slashes));
        }
    }
    routes.push(route(
        RouteRole::Create,
        shape.create_method,
        &shape.collection,
        false,
    ));
    routes.push(route(
        RouteRole::Delete,
        Method::Delete,
        &shape.delete,
        delete_slashes,
    ));
    routes.sort();
    routes.dedup();
    Some(routes)
}

/// The resources the registry of a workspace registers, as references.
pub fn registered_resources(operator: Option<&OperatorRegistry>) -> Vec<String> {
    Registry::extended(operator)
        .specs
        .iter()
        .map(|spec| spec.resource.clone())
        .collect()
}

pub(crate) use crate::operator_registry::operator_macro;

impl RegisteredOperations {
    pub fn resolve(
        experiment: &FrozenExperiment,
        manifest: &ManifestRevision,
    ) -> Result<Self, RegistryError> {
        if experiment.engagement.revision != manifest.revision()
            || experiment.engagement.digest != *manifest.digest()
        {
            return Err(RegistryError::EngagementMismatch);
        }
        let registry = Registry::of(manifest);
        // An outbound-fetch experiment binds a fetch route, never a
        // property (bn-24uj).
        if experiment.fetch.is_some() {
            return Self::resolve_outbound(experiment, manifest, &registry);
        }
        let binding = experiment
            .property
            .as_ref()
            .ok_or(RegistryError::Unsupported)?;
        let property = manifest
            .properties()
            .get(&binding.label)
            .ok_or(RegistryError::EngagementMismatch)?;
        let property_bytes = canonical::to_vec(property).map_err(|_| RegistryError::Unsupported)?;
        if property.resource != binding.resource
            || Sha256Digest::of(&property_bytes) != binding.digest
        {
            return Err(RegistryError::EngagementMismatch);
        }
        let spec = registry
            .spec(property.resource.as_str())
            .ok_or(RegistryError::Unsupported)?;
        validate_property(property, spec)?;
        let mut shape = spec.shape.clone();
        let recipe = Recipe::of(experiment)?;
        if recipe == Recipe::OutboundFetch {
            return Err(RegistryError::Unsupported);
        }
        // The run reads through the route its frozen `read` slot names: the
        // property's own read, or a route the lead chose (bn-b9xy). Either
        // way it must be one this registry documents for the resource, so
        // the verifier never reads through an undocumented route.
        let read_operation = slot_value(experiment, "read")?;
        if recipe == Recipe::StateChange && read_operation != property.read.as_str() {
            return Err(RegistryError::Unsupported);
        }
        let read_path = spec
            .read_path(read_operation)
            .ok_or(RegistryError::Unsupported)?
            .to_owned();
        validate_slot(experiment, "plant", &spec.plant)?;
        validate_slot(experiment, "remove", &spec.remove)?;
        if recipe == Recipe::StateChange {
            // FSC-11: only the registered canary-capable fields are written,
            // and they are exactly the fields the plant fills.
            let declared = property.write.as_ref().ok_or(RegistryError::Unsupported)?;
            if !spec.write_named(declared.operation.as_str())
                || !fields_registered(&declared.fields, &expected_fields(spec))
            {
                return Err(RegistryError::Unsupported);
            }
            validate_slot(experiment, "write", declared.operation.as_str())?;
            // A property that names an alternate write is executed through it.
            if let Some((_, write)) = spec
                .alt_writes
                .iter()
                .find(|(reference, _)| reference == declared.operation.as_str())
            {
                shape.write = Some(write.clone());
            }
        }
        let owner = principal(experiment, "owner")?;
        let other = principal(experiment, "other")?;
        validate_probe(owner)?;
        validate_probe(other)?;

        let alternates = retest_alternates(spec, &read_path);
        Ok(Self {
            recipe,
            registry_digest: registry.digest(),
            operator_registry_digest: registry.operator_digest(),
            anonymous_session: anonymous_session()?,
            identity_path: registry.identity_path.clone(),
            part: OperationsPart::Property(Box::new(PropertyOperations {
                owner_session: instrument_session(session(owner))?,
                other_session: instrument_session(session(other))?,
                collection: spec.collection.clone(),
                shape,
                read_path,
                confirm_path: spec.shape.item.clone(),
                alternates,
                macro_name: spec
                    .macro_name
                    .parse()
                    .map_err(|_| RegistryError::Unsupported)?,
                fields: spec.fields.clone(),
            })),
        })
    }

    /// The outbound-fetch branch of [`Self::resolve`]: the experiment's fetch
    /// binding must be the retained engagement's `[fetch.LABEL]`, byte for
    /// byte, and its operation must name a fetch route of the bound registry.
    fn resolve_outbound(
        experiment: &FrozenExperiment,
        manifest: &ManifestRevision,
        registry: &Registry,
    ) -> Result<Self, RegistryError> {
        let recipe = Recipe::of(experiment)?;
        let binding = experiment
            .fetch
            .as_ref()
            .ok_or(RegistryError::Unsupported)?;
        if recipe != Recipe::OutboundFetch || experiment.property.is_some() {
            return Err(RegistryError::Unsupported);
        }
        let declared = manifest
            .fetches()
            .get(&binding.label)
            .ok_or(RegistryError::EngagementMismatch)?;
        let declared_bytes = canonical::to_vec(declared).map_err(|_| RegistryError::Unsupported)?;
        if declared.operation != binding.operation
            || Sha256Digest::of(&declared_bytes) != binding.digest
        {
            return Err(RegistryError::EngagementMismatch);
        }
        validate_slot(
            experiment,
            crate::template::FETCH_SLOT,
            declared.operation.as_str(),
        )?;
        let fetch = crate::engagement::fetch_name(&declared.operation)
            .and_then(|name| manifest.operator_registry()?.fetches.get(name))
            .ok_or(RegistryError::Unsupported)?;
        let actor = principal(experiment, crate::template::ACTOR_SLOT)?;
        validate_probe(actor)?;
        Ok(Self {
            recipe,
            registry_digest: registry.digest(),
            operator_registry_digest: registry.operator_digest(),
            anonymous_session: anonymous_session()?,
            identity_path: registry.identity_path.clone(),
            part: OperationsPart::Outbound(OutboundOperations {
                actor_session: instrument_session(session(actor))?,
                fetch_operation: declared.operation.clone(),
                fetch: fetch.clone(),
                identity_subject: registry.identity_subject.clone(),
            }),
        })
    }

    /// The property half, for a property recipe.
    pub(crate) fn property(&self) -> Result<&PropertyOperations, RegistryError> {
        match &self.part {
            OperationsPart::Property(property) => Ok(property.as_ref()),
            OperationsPart::Outbound(_) => Err(RegistryError::Unsupported),
        }
    }

    /// The outbound half, for the outbound-fetch recipe.
    pub(crate) fn outbound(&self) -> Result<&OutboundOperations, RegistryError> {
        match &self.part {
            OperationsPart::Outbound(outbound) => Ok(outbound),
            OperationsPart::Property(_) => Err(RegistryError::Unsupported),
        }
    }

    /// The property half, for a test that changes the request grammar.
    #[cfg(test)]
    pub(crate) fn property_mut(&mut self) -> &mut PropertyOperations {
        match &mut self.part {
            OperationsPart::Property(property) => property.as_mut(),
            OperationsPart::Outbound(_) => panic!("an outbound-fetch registration has no property"),
        }
    }

    pub fn dispatch_spec(&self, flow: &str) -> Option<DispatchSpec> {
        self.dispatches().into_iter().find(|spec| spec.flow == flow)
    }

    /// This run's per-round dispatch table: the recipe's, with each plant
    /// step's setup steps (M3.7) counted as owner actions of that step, so
    /// admission, the plan and execution all count every send.
    pub(crate) fn dispatches(&self) -> Vec<DispatchSpec> {
        let setup = self
            .property()
            .map_or(0, |property| property.shape.setup.len() as u64);
        self.recipe
            .dispatches()
            .iter()
            .map(|spec| DispatchSpec {
                actions: if PLANT_FLOWS.contains(&spec.flow) {
                    spec.actions + setup
                } else {
                    spec.actions
                },
                ..*spec
            })
            .collect()
    }

    /// The input artifacts one round adds to its record: one original per
    /// send of this run's dispatch table, setup steps included.
    pub(crate) fn inputs_per_round(&self) -> u64 {
        self.dispatches().iter().map(DispatchSpec::sends).sum()
    }

    /// The session a dispatch principal sends with; `None` for a principal
    /// this recipe does not have.
    pub fn session(&self, principal: DispatchPrincipal) -> Option<&SessionName> {
        match (principal, &self.part) {
            (DispatchPrincipal::Anonymous, _) => Some(&self.anonymous_session),
            (DispatchPrincipal::Owner, OperationsPart::Property(property)) => {
                Some(&property.owner_session)
            }
            (DispatchPrincipal::Other, OperationsPart::Property(property)) => {
                Some(&property.other_session)
            }
            (DispatchPrincipal::Actor, OperationsPart::Outbound(outbound)) => {
                Some(&outbound.actor_session)
            }
            _ => None,
        }
    }

    pub fn request_bound(&self, round_count: u64) -> Option<(u64, u64)> {
        let per_round = self.dispatches().iter().try_fold(0_u64, |total, spec| {
            let per_action = match spec.principal {
                DispatchPrincipal::Owner | DispatchPrincipal::Other | DispatchPrincipal::Actor => {
                    3_u64
                }
                DispatchPrincipal::Anonymous => 1_u64,
            };
            total.checked_add(spec.sends().checked_mul(per_action)?)
        })?;
        per_round
            .checked_mul(round_count)
            .map(|required| (per_round, required))
    }
}

/// What the registry is missing for one declared property, as
/// `engagement check` names it. Every gap is one the verifier's own
/// [`RegisteredOperations::resolve`] would refuse, so a property with no gap
/// resolves for a template and a property with any gap cannot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PropertyGap {
    /// No registered resource has this reference.
    UnregisteredResource,
    /// No declared plant field is a registered free-text field, so a plant
    /// cannot carry a canary.
    NoCanaryField,
    /// Some declared plant fields are not the registered free-text fields.
    UnregisteredField,
    /// `remove` is not the registered removal for this resource.
    NoRemoveRoute,
    /// `read`, `plant.operation` or `plant.id_from` is not registered for
    /// this resource.
    UnregisteredOperation,
}

/// A registered property's executable shape, exposed only for the
/// plant-and-remove probe of `engagement check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckResource {
    pub collection: String,
    pub fields: Vec<FieldSpec>,
    pub shape: Shape,
    /// The read route template the property names, through which a removal
    /// answered with a 2xx other than `204` is confirmed.
    pub read_path: String,
}

/// Classify one property against the compiled registry only.
#[cfg(test)]
pub(crate) fn classify_property(property: &Property) -> Result<CheckResource, Vec<PropertyGap>> {
    Registry::compiled().classify_property(property)
}

/// Whether a principal's identity probe names the compiled identity probe.
pub(crate) fn registered_identity_probe(probe: &crate::engagement::IdentityProbe) -> bool {
    probe.operation.as_str() == IDENTITY_OPERATION && probe.subject.as_str() == IDENTITY_SELECTOR
}

fn expected_fields(spec: &ResourceSpec) -> Vec<String> {
    spec.fields
        .iter()
        .map(|field| {
            format!(
                "selector.{}.{}",
                resource_suffix(&spec.resource),
                field.selector
            )
        })
        .collect()
}

/// Whether a property's plant fields are exactly the registered canary
/// fields. The contract gives the list no meaning by position: the schema
/// requires its entries to be unique and the registry, not the list, fixes
/// the canary order, so the comparison is as sets. Entries are unique, so equal
/// length plus every registered field present means the same set.
fn plant_fields_registered(property: &Property, expected: &[String]) -> bool {
    fields_registered(&property.plant.fields, expected)
}

fn fields_registered(fields: &[crate::engagement::SelectorRef], expected: &[String]) -> bool {
    fields.len() == expected.len()
        && expected
            .iter()
            .all(|expected| fields.iter().any(|actual| actual.as_str() == expected))
}

/// An operator entry's resource answers for the write a property declares:
/// the write operation must be the one the entry registers, with exactly the
/// registered canary fields. A declared write against a resource that
/// registers none has always been ignored unless the oracle writes, so only
/// an operator entry that registers a write is checked.
fn write_registered(property: &Property, spec: &ResourceSpec) -> bool {
    let Some(declared) = &property.write else {
        return true;
    };
    !spec.shape.lenient
        || (spec.write.is_none() && spec.alt_writes.is_empty())
        || (spec.write_named(declared.operation.as_str())
            && fields_registered(&declared.fields, &expected_fields(spec)))
}

fn validate_property(property: &Property, spec: &ResourceSpec) -> Result<(), RegistryError> {
    let expected_fields = expected_fields(spec);
    if spec.read_path(property.read.as_str()).is_none()
        || property.plant.operation.as_str() != spec.plant
        || property.remove.as_str() != spec.remove
        || property.plant.id_from.as_str() != spec.id_from
        || !plant_fields_registered(property, &expected_fields)
        || !write_registered(property, spec)
    {
        return Err(RegistryError::Unsupported);
    }
    Ok(())
}

/// Whether the compiled registry resolves this property's operation,
/// resource and selector references.
#[cfg(test)]
pub(crate) fn registered_property(property: &Property) -> bool {
    let registry = Registry::compiled();
    registry
        .spec(property.resource.as_str())
        .is_some_and(|spec| validate_property(property, spec).is_ok())
}

fn resource_suffix(resource: &str) -> &str {
    resource
        .strip_prefix("resource.")
        .expect("registered resource has a prefix")
}

fn slot_value<'a>(experiment: &'a FrozenExperiment, name: &str) -> Result<&'a str, RegistryError> {
    experiment
        .slots
        .iter()
        .find(|(slot, _)| slot.as_str() == name)
        .map(|(_, binding)| binding.value.as_str())
        .ok_or(RegistryError::Unsupported)
}

fn validate_slot(
    experiment: &FrozenExperiment,
    name: &str,
    expected: &str,
) -> Result<(), RegistryError> {
    (slot_value(experiment, name)? == expected)
        .then_some(())
        .ok_or(RegistryError::Unsupported)
}

fn principal<'a>(
    experiment: &'a FrozenExperiment,
    name: &str,
) -> Result<&'a BoundPrincipal, RegistryError> {
    experiment
        .principals
        .iter()
        .find(|(slot, _)| slot.as_str() == name)
        .map(|(_, principal)| principal)
        .ok_or(RegistryError::Unsupported)
}

fn validate_probe(principal: &BoundPrincipal) -> Result<(), RegistryError> {
    if principal.identity_probe.operation.as_str() != IDENTITY_OPERATION
        || principal.identity_probe.subject.as_str() != IDENTITY_SELECTOR
    {
        return Err(RegistryError::Unsupported);
    }
    Ok(())
}

fn anonymous_session() -> Result<SessionName, RegistryError> {
    ANONYMOUS_SESSION
        .parse()
        .map_err(|_| RegistryError::Session)
}

fn session(principal: &BoundPrincipal) -> &str {
    principal
        .verifier_session
        .as_ref()
        .unwrap_or(&principal.session)
        .as_str()
}

pub(crate) fn instrument_session(reference: &str) -> Result<SessionName, RegistryError> {
    let native = reference
        .strip_prefix("session.")
        .ok_or(RegistryError::Session)?
        .replace('.', "_");
    native.parse().map_err(|_| RegistryError::Session)
}

fn compiled_digest() -> Sha256Digest {
    let declarations = RESOURCES
        .iter()
        .map(|spec| {
            let fields = spec
                .fields
                .iter()
                .map(|(selector, json_name)| format!("{selector}={json_name}"))
                .collect::<Vec<_>>()
                .join(",");
            let mut line = format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}",
                spec.resource,
                spec.read,
                spec.plant,
                spec.remove,
                spec.write.unwrap_or("-"),
                spec.id_from,
                spec.collection,
                spec.macro_name,
                fields
            );
            for alternate in compiled_alternates(spec.resource) {
                line.push_str(&format!("|alternate={alternate}"));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n");
    Sha256Digest::of(
        format!(
            "{REGISTRY_ID}\nanonymous={ANONYMOUS_SESSION}\nidentity={IDENTITY_OPERATION}|{IDENTITY_SELECTOR}|{IDENTITY_PATH}|{IDENTITY_SUBJECT_FIELD}\nobject-id={OBJECT_ID_FIELD}\ndispatch={ROUND_DISPATCHES:?}\nstate-change-dispatch={STATE_CHANGE_DISPATCHES:?}\nwrite=PATCH {{collection}}/{{id}}\n{declarations}"
        )
        .as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engagement::OperationRef,
        operator_registry::{Resource, Route},
        template::{ResolveError, guard_lead_read},
        wire::ErrorCode,
    };

    fn route(method: &str, path: &str) -> Route {
        Route {
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }

    fn operator() -> OperatorRegistry {
        OperatorRegistry::build(
            Some("/edge/v2/whoami".to_owned()),
            [(
                "purchases".to_owned(),
                Resource {
                    fields: [("note".to_owned(), "memo".to_owned())].into(),
                    read: route("GET", "/edge/v2/purchases/{id}"),
                    create: route("POST", "/edge/v2/purchases"),
                    delete: route("DELETE", "/edge/v2/purchases/{id}"),
                },
            )]
            .into(),
        )
        .unwrap()
    }

    #[test]
    fn the_compiled_digest_is_unchanged_and_an_extension_changes_it() {
        let compiled = Registry::compiled();
        assert_eq!(compiled.digest(), compiled_digest());
        let extended = Registry::extended(Some(&operator()));
        assert_ne!(extended.digest(), compiled.digest());
        assert_eq!(extended.identity_path(), "/edge/v2/whoami");
        assert_eq!(compiled.identity_path(), IDENTITY_PATH);
        // A changed entry is a changed registry.
        let mut other = operator();
        other
            .resources
            .get_mut("purchases")
            .unwrap()
            .fields
            .insert("note".into(), "text".into());
        let other = OperatorRegistry::build(other.identity_path, other.resources).unwrap();
        assert_ne!(Registry::extended(Some(&other)).digest(), extended.digest());
    }

    #[test]
    fn a_read_selector_resolves_to_a_safe_method_in_the_extended_registry() {
        let registry = Registry::extended(Some(&operator()));
        let reference = |text: &str| text.parse::<OperationRef>().unwrap();
        assert!(guard_lead_read(&reference("operation.purchases.read"), &registry).is_ok());
        assert!(guard_lead_read(&reference("operation.orders.read"), &registry).is_ok());
        // A create, a delete and an unregistered operation are refused, and
        // the compiled registry does not know the operator's operations.
        for refused in [
            "operation.purchases.create",
            "operation.purchases.delete",
            "operation.orders.create",
            "operation.purchases.list",
        ] {
            let error = guard_lead_read(&reference(refused), &registry).unwrap_err();
            assert_eq!(error.code(), ErrorCode::MethodRefused, "{refused}");
            assert!(matches!(error, ResolveError::MethodRefused { .. }));
        }
        assert!(
            guard_lead_read(
                &reference("operation.purchases.read"),
                &Registry::compiled()
            )
            .is_err()
        );
    }

    #[test]
    fn an_operator_entrys_alt_reads_are_the_retests_alternate_routes() {
        let decl: crate::operator_registry::ResourceDecl = toml::from_str(
            r#"
fields = { note = "memo" }
read = { method = "GET", path = "/edge/v2/purchases/{id}" }
create = { method = "POST", path = "/edge/v2/purchases" }
delete = { method = "DELETE", path = "/edge/v2/purchases/{id}" }

[alt_reads.export]
method = "GET"
path = "/edge/v2/purchases/{id}/export.json"
"#,
        )
        .unwrap();
        let operator =
            OperatorRegistry::from_decls(None, [("purchases".to_owned(), decl)].into()).unwrap();
        let registry = Registry::extended(Some(&operator));
        let spec = registry
            .specs
            .iter()
            .find(|spec| spec.resource == "resource.purchases")
            .unwrap();
        let item = "/edge/v2/purchases/{id}";
        let export = "/edge/v2/purchases/{id}/export.json";
        // A property that reads the item also reads through the alternate.
        assert_eq!(retest_alternates(spec, item), [export]);
        // A property bound to the alternate reads the item as its alternate.
        assert_eq!(retest_alternates(spec, export), [item]);
        // The compiled orders resource keeps its one second route, now as a
        // full template.
        let orders = registry
            .specs
            .iter()
            .find(|spec| spec.resource == "resource.orders")
            .unwrap();
        assert_eq!(
            retest_alternates(orders, "/app/api/orders/{id}"),
            ["/app/api/order-lookup/{id}"]
        );
    }
}
