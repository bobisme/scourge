//! `scourge map`: the surface map (notes/plan.later.md §1.1) and the
//! coverage cells it feeds (§1.2, docs/adr/coverage-cells.md).
//!
//! Read-only and black-box. It reads the bound Teapot project through the
//! passive adapter (site map with its sessions, parameter inventory without
//! values, authorization matrix and Teapot leads), lays it over the
//! engagement's resource classes through the registry's documented routes,
//! and derives the coverage cells as `scourge coverage` does, with
//! Teapot's records as the only source of `explored`. It sends no target
//! traffic, starts no crawl and changes nothing. When Teapot cannot be read
//! the map still answers from Scourge's own records, with a blocker saying
//! the surface is unknown.

use std::io::{self, Write};

use scourge_core::{
    coverage::{SURFACE_READ, SURFACE_UNKNOWN},
    engagement::EngagementDraft,
    ids::{EngagementId, WireText},
    response::Context,
    surface::{self, Observed},
    teapot::passive::{PassiveError, PassiveTeapot},
    wire::{Advice, ErrorCode, ResponseV1},
    workspace::{BoundWorkspace, WorkspaceError},
};
use serde_json::{Value, json};

use crate::{
    Format,
    coverage::{self, advice},
    lead::HintRefusal,
};

pub(crate) const AFTER_HELP: &str = "Examples:\n  scourge map\n  scourge map --engagement demo --format json\n\nReads the Teapot project the engagement explores in (the bound project under shared custody, the operator-bound exploration project under isolated custody): its site map with the sessions seen on each route, its parameter inventory without sample values, its authorization matrix and every Teapot lead. Lists each resource class the engagement's properties declare, the registry's documented routes for it and whether Teapot's site map or matrix shows each, the captured routes that reach it, the parameter that carries its object identifier, and the declared principals Teapot saw on each route. A route the registry does not document for a declared resource is listed as unmapped with a reason, and so is a session no principal declares, a verifier session, or a session a principal shares with the verifier because it declares no verifier_session.\n\nThen the coverage cells, as scourge coverage derives them, with one more state. A cell owner>actor is explored when Teapot's authorization matrix records a same, different, denied or own-data answer for the actor's session (anon for no login) compared against the owner's reference session, on an item route of the cell's resource and operation whose key position is a Teapot placeholder, and nothing above untested decides the cell. Site-map sessions name no owner and only say who was seen; traffic with no session is not no login. Explored never outranks a blocked lead or any test result, and a visited route never marks a cell tested.\n\nMap sends nothing, crawls nothing and changes nothing; crawling is teapot crawl. Without a readable Teapot project it still answers from Scourge's own records, with a blocker and the surface marked unknown.";

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let store = match coverage::open_store(&context, workspace) {
        Ok(store) => store,
        Err(refused) => return *refused,
    };
    let Ok(draft) = coverage::parse_draft(declaration) else {
        return crate::workspace_failure(&context, WorkspaceError::InvalidEngagement);
    };
    let declared = coverage::declared(
        workspace,
        &engagement,
        &draft,
        coverage::declared_audience(&draft),
    );
    let mut response = context.success("mapped");
    let observed = match read_teapot(workspace, &engagement, &draft) {
        Ok(observed) => Some(observed),
        Err(unread) => {
            response.blockers.push(unread.code);
            response
                .advice
                .push(advice("surface-unknown", unread.message));
            if let Some(engine) = unread.engine {
                response.advice.push(engine);
            }
            None
        }
    };
    let surface = surface::map(&declared, observed.as_ref());
    let mut derived = match coverage::derive(
        &context,
        workspace,
        &store,
        &engagement,
        &declared,
        &surface.explorations,
        &mut response,
    ) {
        Ok(derived) => derived,
        Err(refused) => return *refused,
    };
    let disclosed = if observed.is_some() {
        SURFACE_READ
    } else {
        SURFACE_UNKNOWN
    };
    for item in &mut derived.not_inventoried {
        if let Some(surface) = disclosed.iter().find(|entry| entry.kind == item.kind) {
            *item = surface.clone();
        }
    }
    let mut map = serde_json::to_value(&surface).expect("surface map serializes");
    let mut sources = Vec::new();
    if observed.is_some() {
        sources.extend([
            "teapot:sitemap",
            "teapot:params",
            "teapot:authz-matrix",
            "teapot:list-leads",
        ]);
    }
    sources.push("registry");
    map["sources"] = json!(sources);
    map["target_traffic"] = json!(false);
    response.extensions.insert("map".into(), map);
    response.extensions.insert(
        "coverage".into(),
        serde_json::to_value(&derived).expect("coverage serializes"),
    );
    response
}

/// Why Teapot was not read.
struct Unread {
    code: ErrorCode,
    message: &'static str,
    engine: Option<Advice>,
}

fn read_teapot(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    draft: &EngagementDraft,
) -> Result<Observed, Unread> {
    let reader = crate::lead::hint_reader(workspace, engagement, draft).map_err(|refusal| {
        match refusal {
            HintRefusal::Unbound(code) => Unread {
                code,
                message: "The surface is unknown: no operator-bound Teapot project is readable for this engagement's instrument. The map lists the declared resources and their documented routes, and coverage from Scourge's own records.",
                engine: None,
            },
            HintRefusal::ExplorationUnbound => Unread {
                code: ErrorCode::AuthorityRequired,
                message: "The surface is unknown: this isolated engagement binds no exploration project, and the verifier's project is never read in its place. The operator binds it in the runtime file's [exploration] table with scourge init --runtime.",
                engine: None,
            },
        }
    })?;
    observe(&reader).map_err(|error| Unread {
        code: error.code(),
        message: match &error {
            PassiveError::EngineUnavailable(_) => {
                "The surface is unknown: the bound Teapot engine could not be used. It stopped, or another engine or process now holds its project lock."
            }
            PassiveError::PaginationLimit => {
                "The surface is unknown: Teapot's site map lags its capture, or a read exceeds its page bound. Run map again once capture has settled."
            }
            PassiveError::InvalidOutput => {
                "The surface is unknown: Teapot returned an invalid site map, parameter inventory, authorization matrix or Teapot lead list."
            }
            _ => "The surface is unknown: a passive Teapot read was unavailable.",
        },
        engine: match &error {
            PassiveError::EngineUnavailable(reason) => {
                Some(crate::lead::engine_advice(workspace, reason.as_str()))
            }
            _ => None,
        },
    })
}

/// Every passive read the map makes, in a fixed order. All or nothing: a
/// map is never drawn from part of Teapot's view.
fn observe(reader: &PassiveTeapot) -> Result<Observed, PassiveError> {
    let nodes = reader.site_map_sessions()?;
    let mut parameters = Vec::new();
    for location in ["path", "query", "json"] {
        parameters.extend(reader.parameters(location)?);
    }
    Ok(Observed {
        nodes,
        parameters,
        matrix: reader.authz_matrix()?,
        leads: reader.teapot_leads()?,
    })
}

/// Target text as printable ASCII without a space or comma: every other
/// character is escaped, so no captured path or session name can move a
/// column, split a list or reach the terminal.
fn shown(value: &Value) -> String {
    let Some(text) = value.as_str() else {
        return "-".to_owned();
    };
    text.chars()
        .flat_map(|character| {
            if character.is_ascii_graphic() && character != ',' {
                vec![character]
            } else {
                character.escape_unicode().collect()
            }
        })
        .collect()
}

fn joined(value: &Value, each: impl Fn(&Value) -> String) -> String {
    let words: Vec<String> = value
        .as_array()
        .map(|items| items.iter().map(each).collect())
        .unwrap_or_default();
    if words.is_empty() {
        "-".to_owned()
    } else {
        words.join(",")
    }
}

/// The surface lines, then the coverage lines of `scourge coverage`.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
) -> io::Result<bool> {
    if response.command.as_ref().map(WireText::as_str) != Some("map") {
        return Ok(false);
    }
    let Some(map) = response.extensions.get("map") else {
        return Ok(false);
    };
    let separator = coverage::separator(format);
    let line = |fields: Vec<String>| fields.join(separator);
    let empty = Vec::new();
    let list = |value: &Value| value.as_array().unwrap_or(&empty).clone();
    writeln!(
        stdout,
        "{}",
        line(vec![
            "surface".to_owned(),
            shown(&map["surface"]),
            format!("sources={}", joined(&map["sources"], shown)),
        ])
    )?;
    for resource in list(&map["resources"]) {
        let name = shown(&resource["resource"]);
        writeln!(
            stdout,
            "{}",
            line(vec![
                "resource".to_owned(),
                name.clone(),
                format!("properties={}", joined(&resource["properties"], shown)),
                format!("operations={}", joined(&resource["operations"], shown)),
                format!(
                    "registered={}",
                    if resource["registered"] == true {
                        "yes"
                    } else {
                        "no"
                    }
                ),
                format!(
                    "principals_seen={}",
                    joined(&resource["principals_seen"], shown)
                ),
                format!(
                    "no_login_seen={}",
                    if resource["no_login_seen"] == true {
                        "yes"
                    } else {
                        "no"
                    }
                ),
            ])
        )?;
        for route in list(&resource["documented_routes"]) {
            let captured = match route["captured"].as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            };
            writeln!(
                stdout,
                "{}",
                line(vec![
                    "documented".to_owned(),
                    name.clone(),
                    shown(&route["role"]),
                    format!("{} {}", shown(&route["method"]), shown(&route["path"])),
                    format!("captured={captured}"),
                ])
            )?;
        }
        for route in list(&resource["routes"]) {
            let mut seen: Vec<String> = list(&route["principals_seen"]).iter().map(shown).collect();
            if route["no_login_seen"] == true {
                seen.push("(no login)".to_owned());
            }
            let mut fields = vec![
                "route".to_owned(),
                name.clone(),
                format!("{} {}", shown(&route["method"]), shown(&route["path"])),
                format!("host={}", shown(&route["host"])),
                format!("roles={}", joined(&route["roles"], shown)),
                format!(
                    "seen={}",
                    if seen.is_empty() {
                        "-".to_owned()
                    } else {
                        seen.join(",")
                    }
                ),
            ];
            if let Some(identifier) = route["identifier"].as_object() {
                fields.push(format!(
                    "identifier={}:{}",
                    shown(&identifier["location"]),
                    shown(&identifier["name"])
                ));
            }
            if !list(&route["authz"]).is_empty() {
                fields.push(format!(
                    "authz={}",
                    joined(&route["authz"], |cell| format!(
                        "{}:{}@{}",
                        shown(&cell["session"]),
                        shown(&cell["state"]),
                        shown(&cell["reference"])
                    ))
                ));
            }
            if !list(&route["teapot_leads"]).is_empty() {
                fields.push(format!(
                    "teapot_leads={}",
                    joined(&route["teapot_leads"], Value::to_string)
                ));
            }
            fields.push(format!("sources={}", joined(&route["sources"], shown)));
            writeln!(stdout, "{}", line(fields))?;
        }
    }
    for route in list(&map["unmapped_routes"]) {
        let mut fields = vec![
            "unmapped".to_owned(),
            shown(&route["source"]),
            format!("{} {}", shown(&route["method"]), shown(&route["path"])),
            format!("host={}", shown(&route["host"])),
            shown(&route["reason"]),
        ];
        if route.get("resources").is_some() {
            fields.push(format!("resources={}", joined(&route["resources"], shown)));
        }
        if let Some(id) = route.get("teapot_lead") {
            fields.push(format!("teapot_lead={id}"));
        }
        writeln!(stdout, "{}", line(fields))?;
    }
    for session in list(&map["unmapped_sessions"]) {
        writeln!(
            stdout,
            "{}",
            line(vec![
                "unmapped_session".to_owned(),
                shown(&session["session"]),
                shown(&session["reason"]),
            ])
        )?;
    }
    for parameter in list(&map["identifier_parameters"]) {
        let mut fields = vec![
            "identifier".to_owned(),
            shown(&parameter["location"]),
            shown(&parameter["name"]),
            format!("basis={}", shown(&parameter["basis"])),
        ];
        if parameter.get("resource").is_some() {
            fields.push(format!("resource={}", shown(&parameter["resource"])));
        }
        if parameter.get("example").is_some() {
            fields.push(format!("example={}", shown(&parameter["example"])));
        }
        writeln!(stdout, "{}", line(fields))?;
    }
    for limit in list(&map["limits"]) {
        writeln!(stdout, "{}", line(vec!["limit".to_owned(), shown(&limit)]))?;
    }
    writeln!(
        stdout,
        "{}",
        line(vec!["map_disclosure".to_owned(), shown(&map["disclosure"])])
    )?;
    if let Some(coverage) = response.extensions.get("coverage") {
        coverage::write_cells(coverage, separator, stdout)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_text_is_one_printable_field_and_one_list_item() {
        assert_eq!(shown(&json!("/a/{id}")), "/a/{id}");
        assert_eq!(shown(&json!("a b")), "a\\u{20}b");
        assert_eq!(shown(&json!("a,b")), "a\\u{2c}b");
        assert_eq!(shown(&json!("x\u{1b}[2J\u{202e}")), "x\\u{1b}[2J\\u{202e}");
        assert_eq!(shown(&json!(null)), "-");
        assert_eq!(
            joined(&json!(["alice", "e,vil"]), shown),
            "alice,e\\u{2c}vil"
        );
        assert_eq!(joined(&json!([]), shown), "-");
    }
}
