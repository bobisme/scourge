//! The subset used by the frozen Teapot schemas. Unknown schema keywords
//! fail closed, so a newer capture cannot silently weaken validation.

use serde_json::Value;

pub(super) fn accepts(schema: &Value, value: &Value) -> bool {
    matches_schema(schema, schema, value, 0, false)
}

/// Reject unlisted fields in structured objects, including nested objects.
/// Opaque fields in the native schema still need a command-specific check.
pub(super) fn accepts_strict(schema: &Value, value: &Value) -> bool {
    matches_schema(schema, schema, value, 0, true)
}

fn matches_schema(schema: &Value, root: &Value, value: &Value, depth: usize, strict: bool) -> bool {
    if depth > 128 {
        return false;
    }
    if let Some(boolean) = schema.as_bool() {
        return boolean;
    }
    let Some(keywords) = schema.as_object() else {
        return false;
    };
    let check =
        |schema: &Value, value: &Value| matches_schema(schema, root, value, depth + 1, strict);
    keywords
        .iter()
        .all(|(keyword, rule)| match keyword.as_str() {
            "$defs" | "default" | "description" | "format" => true,
            "$ref" => rule
                .as_str()
                .and_then(|reference| reference.strip_prefix("#/$defs/"))
                .and_then(|name| root.get("$defs")?.get(name))
                .is_some_and(|definition| check(definition, value)),
            "type" => match rule.as_str() {
                Some(kind) => has_type(value, kind),
                None => rule.as_array().is_some_and(|types| {
                    types
                        .iter()
                        .any(|kind| kind.as_str().is_some_and(|kind| has_type(value, kind)))
                }),
            },
            "const" => value == rule,
            // The pinned build lists closed string sets this way (bn-32if).
            "enum" => rule
                .as_array()
                .is_some_and(|options| options.contains(value)),
            "anyOf" => rule
                .as_array()
                .is_some_and(|options| options.iter().any(|option| check(option, value))),
            "oneOf" => rule.as_array().is_some_and(|options| {
                options
                    .iter()
                    .filter(|option| check(option, value))
                    .take(2)
                    .count()
                    == 1
            }),
            "minimum" => bound(value, rule, |value, bound| value >= bound),
            "maximum" => bound(value, rule, |value, bound| value <= bound),
            "items" => value
                .as_array()
                .is_none_or(|items| items.iter().all(|item| check(rule, item))),
            "required" => value.as_object().is_none_or(|fields| {
                rule.as_array().is_some_and(|names| {
                    names
                        .iter()
                        .all(|name| name.as_str().is_some_and(|name| fields.contains_key(name)))
                })
            }),
            "properties" => value.as_object().is_none_or(|fields| {
                rule.as_object().is_some_and(|rules| {
                    fields.iter().all(|(name, value)| match rules.get(name) {
                        Some(rule) => check(rule, value),
                        None => !strict || schema.get("additionalProperties").is_some(),
                    })
                })
            }),
            "additionalProperties" => value.as_object().is_none_or(|fields| {
                fields.iter().all(|(name, value)| {
                    schema
                        .get("properties")
                        .and_then(|properties| properties.get(name))
                        .is_some()
                        || check(rule, value)
                })
            }),
            _ => false,
        })
}

fn bound(value: &Value, rule: &Value, compare: impl Fn(f64, f64) -> bool) -> bool {
    value
        .as_f64()
        .is_none_or(|value| rule.as_f64().is_some_and(|bound| compare(value, bound)))
}

fn has_type(value: &Value, kind: &str) -> bool {
    match kind {
        "array" => value.is_array(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "object" => value.is_object(),
        "string" => value.is_string(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{accepts, accepts_strict};

    #[test]
    fn an_enum_admits_only_its_listed_values() {
        let schema = json!({"type": "string", "enum": ["HTTP/1.1", "HTTP/2"]});
        assert!(accepts(&schema, &json!("HTTP/2")));
        assert!(!accepts(&schema, &json!("HTTP/3")));
        assert!(!accepts(&schema, &json!(2)));
        assert!(!accepts(&json!({"enum": "HTTP/2"}), &json!("HTTP/2")));
    }

    #[test]
    fn an_unknown_keyword_still_fails_closed() {
        assert!(!accepts(&json!({"pattern": "^a"}), &json!("a")));
        assert!(!accepts_strict(&json!({"pattern": "^a"}), &json!("a")));
    }
}
