//! The isolated-custody worker boundary (M2.4.3, bn-13w6).
//!
//! In the isolated tier the worker is a rootless, read-only container with no
//! network. Two Unix sockets are its only routes out: the broker socket, which
//! carries `scourge` commands to `scourge serve`, and the relay socket, which
//! `scourge serve --relay` forwards to the exploration project's HTTP proxy
//! (docs/adr/custody-topology.md). Scourge prints the host commands that build
//! this boundary and never runs them (INV-43). Every isolated-tier surface
//! names only the relay and the proxy route: no instrument control socket,
//! verifier session or pass path.

use std::path::Path;

use scourge_core::workspace::BoundWorkspace;

use crate::qualification;
use serde_json::{Value, json};

/// Where the worker's container sees the broker socket.
pub(crate) const WORKER_BROKER_SOCKET: &str = "/run/scourge/broker.sock";
/// Where the worker's container sees the relay socket.
pub(crate) const WORKER_RELAY_SOCKET: &str = "/run/scourge/relay.sock";
/// Where the worker's container sees the `scourge` client executable.
pub(crate) const WORKER_SCOURGE: &str = "/usr/local/bin/scourge";
/// The isolated tier's Explore line on the entry screen.
pub(crate) const EXPLORE: &str = "Explore  only through the relay to the exploration proxy: curl --unix-socket /run/scourge/relay.sock --request-target URL URL";
/// The exploration route as one command, for templates.
pub(crate) const ROUTE: &str =
    "curl --unix-socket /run/scourge/relay.sock --request-target URL URL";
/// Who runs the printed commands.
pub(crate) const RULE: &str =
    "The operator runs these on the host, outside the worker boundary. Scourge never runs them.";
/// The isolated tier's state caveat.
pub(crate) const STATE_CAVEAT: &str = "Pass validity and current findings require separate evidence. Isolated custody requires the printed worker boundary; Scourge does not establish it.";

/// A host value from operator authority, or its placeholder when it is not
/// bound or cannot be written into a mount option.
fn host_value(path: Option<&Path>, placeholder: &'static str) -> String {
    path.and_then(Path::to_str)
        .filter(|value| Path::new(value).is_absolute() && !value.contains([',', '=', '\n']))
        .map_or_else(|| placeholder.to_owned(), str::to_owned)
}

fn words(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// The host setup for the selected isolated engagement: the broker with its
/// relay, and the worker container. `target` is the bound target origin, if
/// a verifier runtime declares one.
pub(crate) fn setup(
    workspace: &BoundWorkspace,
    target: Option<&str>,
    qualification: bool,
) -> Value {
    let sockets = &workspace.authority.sockets;
    let broker = host_value(sockets.get("broker").map(AsRef::as_ref), "BROKER_SOCKET");
    let relay = host_value(sockets.get("relay").map(AsRef::as_ref), "RELAY_SOCKET");
    let serve = words(&[
        "scourge",
        "serve",
        "--socket",
        &broker,
        "--relay",
        &relay,
        "--proxy",
        "EXPLORATION_PROXY",
    ]);
    let worker = worker(workspace);
    let qualification = qualification.then(|| status_json(&host_qualification(workspace)));
    json!({
        "custody": "isolated",
        "qualification": qualification,
        "rule": RULE,
        "serve": serve,
        "worker": worker,
        "placeholders": {
            "EXPLORATION_PROXY": "the exploration project's proxy listener, HOST:PORT on loopback. Never the verifier's project.",
            "IMAGE": "a worker image with a glibc userland and the agent's tools",
            "COMMAND": "the agent command and its arguments",
            "BROKER_SOCKET": "an absolute path in a directory only the operator's account can change",
            "RELAY_SOCKET": "an absolute path in a directory only the operator's account can change",
        },
        "explore": {
            "relay": WORKER_RELAY_SOCKET,
            "proxy": "the exploration project's HTTP proxy",
            "example": words(&[
                "curl",
                "--unix-socket",
                WORKER_RELAY_SOCKET,
                "--request-target",
                "URL",
                "URL",
            ]),
            "target": target,
        },
    })
}

/// What the host's qualification record says about the running `scourge`
/// executable and the worker boundary this workspace prints (bn-3pfw). The
/// verifier reads it before declaring an isolated run (bn-1xsu, INV-38): the
/// record is in the operator's state root, outside the worker boundary.
pub(crate) fn host_qualification(workspace: &BoundWorkspace) -> qualification::Status {
    let state = crate::state_root(false).ok();
    let executable = std::env::current_exe().unwrap_or_default();
    qualification::host_status(state.as_deref(), &executable, Some(&shape(workspace)))
}

/// SHA-256 of the shape of the worker boundary this workspace prints.
pub(crate) fn shape(workspace: &BoundWorkspace) -> String {
    qualification::shape_digest(&worker(workspace))
}

/// The qualification status as the setup page and refusals print it.
pub(crate) fn status_json(status: &qualification::Status) -> Value {
    json!({
        "status": status.label(),
        "reason": status.reason(),
        "expires_at": match status {
            qualification::Status::Qualified { expires_at } => Some(*expires_at),
            _ => None,
        },
        "command": qualification::RECIPE,
    })
}

/// The printed worker container command for this workspace.
fn worker(workspace: &BoundWorkspace) -> Vec<String> {
    let sockets = &workspace.authority.sockets;
    let broker = host_value(sockets.get("broker").map(AsRef::as_ref), "BROKER_SOCKET");
    let relay = host_value(sockets.get("relay").map(AsRef::as_ref), "RELAY_SOCKET");
    let scourge = host_value(
        std::env::current_exe().ok().as_deref(),
        "SCOURGE_EXECUTABLE",
    );
    let root = host_value(Some(&workspace.root), "WORKSPACE");
    words(&[
        "podman",
        "run",
        "--rm",
        "--pull=never",
        "--read-only",
        "--network=none",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        // The worker runs as the operator's uid, so the broker's and relay's
        // SO_PEERCRED check sees their own account.
        "--userns=keep-id",
        "--pids-limit=256",
        "--mount",
        &format!("type=bind,src={scourge},dst={WORKER_SCOURGE},ro=true"),
        "--mount",
        &format!("type=bind,src={broker},dst={WORKER_BROKER_SOCKET},ro=true"),
        "--mount",
        &format!("type=bind,src={relay},dst={WORKER_RELAY_SOCKET},ro=true"),
        // An empty private directory at the workspace path, so the broker
        // resolves the worker's directory to the workspace. The workspace's
        // files are not mounted.
        "--mount",
        &format!("type=tmpfs,dst={root},tmpfs-mode=1777"),
        "--workdir",
        &root,
        "--env",
        &format!("SCOURGE_BROKER_SOCKET={WORKER_BROKER_SOCKET}"),
        "IMAGE",
        "COMMAND",
    ])
}

/// The setup page's boundary lines.
pub(crate) fn render(boundary: &Value, render_command: impl Fn(&[&str]) -> String) -> Vec<String> {
    let argv = |key: &str| -> String {
        let words: Vec<&str> = boundary[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        render_command(&words)
    };
    let mut lines = vec![
        format!("Boundary  isolated custody. {RULE}"),
        format!("Host  {}", argv("serve")),
        format!("Worker  {}", argv("worker")),
        "Replace  EXPLORATION_PROXY with the exploration project's proxy listener, IMAGE and COMMAND with the worker image and agent command".to_owned(),
        EXPLORE.to_owned(),
    ];
    let qualification = &boundary["qualification"];
    if let Some(status) = qualification["status"].as_str() {
        lines.push(match qualification["reason"].as_str() {
            None => format!(
                "Qualification  {status}. The probes passed on this host for this scourge and boundary"
            ),
            Some(reason) => format!(
                "Qualification  {status}. {reason}. Run {} before scored or third-party use",
                qualification["command"].as_str().unwrap_or(qualification::RECIPE)
            ),
        });
    }
    if let Some(target) = boundary["explore"]["target"].as_str() {
        let target: String = target.chars().flat_map(char::escape_debug).collect();
        lines.push(format!("Target  {target}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use scourge_core::{wire::Custody, workspace::managed_guide};

    #[test]
    fn the_managed_block_and_entry_screen_name_the_same_relay() {
        let body = managed_guide::body(Custody::Isolated);
        assert!(body.contains(&format!("`{WORKER_RELAY_SOCKET}`")));
        assert!(EXPLORE.ends_with(ROUTE));
        assert!(ROUTE.contains(WORKER_RELAY_SOCKET));
    }

    #[test]
    fn unsafe_or_unbound_host_values_stay_placeholders() {
        assert_eq!(host_value(None, "X"), "X");
        assert_eq!(host_value(Some(Path::new("rel/path")), "X"), "X");
        assert_eq!(host_value(Some(Path::new("/a,b")), "X"), "X");
        assert_eq!(host_value(Some(Path::new("/a=b")), "X"), "X");
        assert_eq!(
            host_value(Some(Path::new("/srv/b.sock")), "X"),
            "/srv/b.sock"
        );
    }
}
