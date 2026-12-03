//! Operator-declared extensions of the trusted operation registry (plan 6.2,
//! INV-21, INV-36, INV-37).
//!
//! The compiled registry in `operations` knows the development fixture's
//! routes. An operator binding an external target adds entries for that
//! target's own routes in the `[registry]` table of the operator runtime file
//! (`scourge init --runtime`), which sits outside the inspected tree. Entries
//! are validated here, strictly and before any traffic, and pinned into the
//! binding together with a digest. Engagement declarations keep naming entries
//! by registered reference: an entry `gadgets` registers `resource.gadgets`,
//! `operation.gadgets.read|create|delete`, `selector.gadgets.response.id` and
//! `selector.gadgets.<field>`. Nothing here can come from the inspected tree,
//! a lead, or a worker's forwarded command: the only constructor is the
//! operator runtime loader, and the binding is read from operator state.
//!
//! An entry never overrides a compiled resource, and a read that resolves to a
//! method other than a safe one is `METHOD_REFUSED` (INV-37).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{canonical::Sha256Digest, template::Method, wire::ErrorCode};

pub const REGISTRY_SCHEMA: &str = "scourge.operator-registry.v1";
const MAX_RESOURCES: usize = 32;
const MAX_FIELDS: usize = 4;
const MAX_PATH: usize = 128;
const ID_SUFFIX: &str = "/{id}";

/// One operator-declared route: the HTTP method and the path template. The
/// only placeholder is a final `{id}` segment.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub method: String,
    pub path: String,
}

/// One operator-declared resource. `fields` maps each registered selector
/// name to the JSON body field that carries its canary on a plant.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub fields: BTreeMap<String, String>,
    pub read: Route,
    pub create: Route,
    pub delete: Route,
}

/// The validated operator entries and their digest. The digest is part of the
/// binding, so a changed entry is a changed binding, and part of every
/// verification record's registry digest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperatorRegistry {
    /// Replaces the identity probe route (always `GET`).
    pub identity_path: Option<String>,
    pub resources: BTreeMap<String, Resource>,
    pub digest: Sha256Digest,
}

/// The Teapot dry-run macro installed for an operator resource.
pub fn operator_macro(name: &str) -> String {
    format!("create-{name}")
}

/// A refused entry: the error code and the field that caused it, relative to
/// the `[registry]` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryRefusal {
    pub code: ErrorCode,
    pub field: String,
    pub problem: &'static str,
}

fn refuse(code: ErrorCode, field: impl Into<String>, problem: &'static str) -> EntryRefusal {
    EntryRefusal {
        code,
        field: field.into(),
        problem,
    }
}

impl OperatorRegistry {
    /// Validate declared entries and pin them. `identity_path` and the
    /// resources are as the operator wrote them.
    pub fn build(
        identity_path: Option<String>,
        resources: BTreeMap<String, Resource>,
    ) -> Result<Self, EntryRefusal> {
        let mut registry = Self {
            identity_path,
            resources,
            digest: Sha256Digest::of(b""),
        };
        registry.check()?;
        registry.digest = registry.compute_digest();
        Ok(registry)
    }

    /// Whether a binding's stored entries still validate and match their
    /// pinned digest. A binding that fails this is a conflict.
    pub fn intact(&self) -> bool {
        self.check().is_ok() && self.digest == self.compute_digest()
    }

    fn compute_digest(&self) -> Sha256Digest {
        let mut text = format!(
            "{REGISTRY_SCHEMA}\nidentity={}",
            self.identity_path.as_deref().unwrap_or("-")
        );
        for (name, resource) in &self.resources {
            let fields = resource
                .fields
                .iter()
                .map(|(selector, json)| format!("{selector}={json}"))
                .collect::<Vec<_>>()
                .join(",");
            text.push_str(&format!(
                "\n{name}|{} {}|{} {}|{} {}|{fields}",
                resource.read.method,
                resource.read.path,
                resource.create.method,
                resource.create.path,
                resource.delete.method,
                resource.delete.path,
            ));
        }
        Sha256Digest::of(text.as_bytes())
    }

    fn check(&self) -> Result<(), EntryRefusal> {
        if let Some(path) = &self.identity_path
            && !valid_path(path)
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "identity.path",
                "must be an absolute path of letters, digits and '_.~-' segments",
            ));
        }
        if self.resources.len() > MAX_RESOURCES {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "resources",
                "declares too many resources",
            ));
        }
        let mut collections = BTreeMap::new();
        for (name, resource) in &self.resources {
            let at = |tail: &str| {
                if tail.is_empty() {
                    format!("resources.{}", shown(name))
                } else {
                    format!("resources.{}.{tail}", shown(name))
                }
            };
            if !valid_name(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "resources.*",
                    "is not a resource name of lowercase letters, digits and '-'",
                ));
            }
            if crate::operations::compiled_resource(name) {
                return Err(refuse(
                    ErrorCode::SlotConflict,
                    at(""),
                    "is already registered by the compiled registry; an operator entry cannot replace it",
                ));
            }
            self.check_resource(resource, &at)?;
            if collections
                .insert(resource.create.path.as_str(), name)
                .is_some()
            {
                return Err(refuse(
                    ErrorCode::SlotConflict,
                    at("create.path"),
                    "is the collection of another operator resource",
                ));
            }
        }
        Ok(())
    }

    fn check_resource(
        &self,
        resource: &Resource,
        at: &dyn Fn(&str) -> String,
    ) -> Result<(), EntryRefusal> {
        // INV-37: a read selector resolves to a safe method, and only the
        // methods the executor sends are accepted at all.
        match Method::try_from(resource.read.method.clone()).ok() {
            Some(method) if method.is_safe_read() => {
                if method != Method::Get {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        at("read.method"),
                        "the verifier sends reads as GET",
                    ));
                }
            }
            _ => {
                return Err(refuse(
                    ErrorCode::MethodRefused,
                    at("read.method"),
                    "resolves to a method that is not GET or HEAD; a read selector must be safe",
                ));
            }
        }
        if resource.create.method != "POST" {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.method"),
                "must be POST",
            ));
        }
        if resource.delete.method != "DELETE" {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("delete.method"),
                "must be DELETE",
            ));
        }
        if !valid_path(&resource.create.path) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.path"),
                "must be an absolute collection path of letters, digits and '_.~-' segments",
            ));
        }
        let item = format!("{}{ID_SUFFIX}", resource.create.path);
        if resource.read.path != item {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("read.path"),
                "must be the create path followed by /{id}",
            ));
        }
        if resource.delete.path != item {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("delete.path"),
                "must be the create path followed by /{id}",
            ));
        }
        if resource.fields.is_empty() || resource.fields.len() > MAX_FIELDS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("fields"),
                "must register between one and four canary fields",
            ));
        }
        for (selector, json) in &resource.fields {
            if !valid_name(selector) || selector == "response" {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("fields.*"),
                    "is not a selector name of lowercase letters, digits and '-'",
                ));
            }
            if !valid_json_name(json) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at(&format!("fields.{selector}")),
                    "must be a JSON body field name of letters, digits and '_'",
                ));
            }
        }
        let mut bodies: Vec<_> = resource.fields.values().collect();
        bodies.sort();
        bodies.dedup();
        if bodies.len() != resource.fields.len() {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("fields"),
                "places two selectors in one body field",
            ));
        }
        Ok(())
    }
}

/// A resource name for a field path: the name when it is valid, otherwise `*`,
/// so a refusal never echoes arbitrary operator text.
fn shown(name: &str) -> &str {
    if valid_name(name) { name } else { "*" }
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !name.ends_with('-')
}

fn valid_json_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && !bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn valid_path(path: &str) -> bool {
    if path.len() > MAX_PATH || !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path[1..].split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'~' | b'-'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(method: &str, path: &str) -> Route {
        Route {
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }

    fn gadgets() -> Resource {
        Resource {
            fields: [("note".to_owned(), "memo".to_owned())].into(),
            read: route("GET", "/edge/gadgets/{id}"),
            create: route("POST", "/edge/gadgets"),
            delete: route("DELETE", "/edge/gadgets/{id}"),
        }
    }

    fn build(resource: Resource) -> Result<OperatorRegistry, EntryRefusal> {
        OperatorRegistry::build(None, [("gadgets".to_owned(), resource)].into())
    }

    #[test]
    fn a_valid_entry_is_pinned_and_a_changed_entry_changes_the_digest() {
        let first = build(gadgets()).unwrap();
        assert!(first.intact());
        let mut other = gadgets();
        other.fields.insert("note".into(), "remarks".into());
        let second = build(other).unwrap();
        assert_ne!(first.digest, second.digest);
        let mut tampered = first.clone();
        tampered.resources.get_mut("gadgets").unwrap().create.path = "/edge/other".into();
        assert!(!tampered.intact());
    }

    #[test]
    fn malformed_entries_name_their_field() {
        type Case = (&'static str, fn(&mut Resource), ErrorCode);
        let cases: [Case; 7] = [
            (
                "resources.gadgets.read.method",
                |r| r.read.method = "POST".into(),
                ErrorCode::MethodRefused,
            ),
            (
                "resources.gadgets.read.method",
                |r| r.read.method = "HEAD".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.create.method",
                |r| r.create.method = "PUT".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.delete.path",
                |r| r.delete.path = "/x/{id}".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.create.path",
                |r| r.create.path = "/a/../b".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.fields",
                |r| r.fields.clear(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.fields.note",
                |r| {
                    r.fields.insert("note".into(), "bad name".into());
                },
                ErrorCode::SchemaInvalid,
            ),
        ];
        for (field, edit, code) in cases {
            let mut resource = gadgets();
            edit(&mut resource);
            let refusal = build(resource).unwrap_err();
            assert_eq!(
                (refusal.field.as_str(), refusal.code),
                (field, code),
                "{field}"
            );
        }
    }

    #[test]
    fn an_entry_cannot_replace_a_compiled_resource_or_share_a_collection() {
        let refusal =
            OperatorRegistry::build(None, [("orders".to_owned(), gadgets())].into()).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::SlotConflict);
        let refusal = OperatorRegistry::build(
            None,
            [("a".to_owned(), gadgets()), ("b".to_owned(), gadgets())].into(),
        )
        .unwrap_err();
        assert_eq!(refusal.field, "resources.b.create.path");
    }
}
