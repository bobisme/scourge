//! Harness switch for the M1 process suites (bn-2v48).
//!
//! `SCOURGE_TEST_TRANSPORT=broker` routes every worker invocation through the
//! isolated-custody path: a private `scourge serve` started with the
//! invocation's own environment, and the `scourge` socket client selected by
//! `SCOURGE_BROKER_SOCKET`. The suites' assertions then apply to the bytes the
//! client printed. Unset or `direct` runs the binary itself.
//!
//! The broker refuses operator commands from the worker (bn-3qi8): `init`,
//! `demo`, `engagement add|check|draft`, `bundle export` and `show teapot:flow:N`. In
//! isolated custody the operator runs those outside the worker boundary, so
//! the wrapper runs them directly, as the operator would. `broker_process`
//! pins the refusals themselves.

#![allow(dead_code)]

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// The executable a suite launches as `scourge`.
pub fn scourge() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| match env::var("SCOURGE_TEST_TRANSPORT").as_deref() {
        Err(env::VarError::NotPresent) | Ok("direct") => direct().to_owned(),
        Ok("broker") => broker_wrapper(),
        other => panic!("SCOURGE_TEST_TRANSPORT must be direct or broker, not {other:?}"),
    })
}

/// The binary itself, for cases that test the handler process directly.
pub fn direct() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_scourge"))
}

/// Absolute path of a host tool, resolved once so the wrapper still works
/// when a suite clears or replaces PATH.
fn tool(name: &str) -> PathBuf {
    env::split_paths(&env::var_os("PATH").expect("PATH for harness tools"))
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("the broker harness needs {name}"))
}

fn quoted(path: &Path) -> String {
    let path = path.to_str().expect("UTF-8 harness path");
    assert!(!path.contains('\''), "{path}");
    format!("'{path}'")
}

/// A shell wrapper that starts a broker for one invocation, waits for its
/// ready line on a FIFO (no polling), runs the client and stops the broker.
/// The socket directory is private and short enough for sockaddr_un. It is
/// built once per test binary (`scourge()` memoises it) and removed by an
/// `atexit` hook: statics are never dropped, but libc runs `atexit` handlers
/// when the test harness returns from `main` or calls `process::exit`.
fn broker_wrapper() -> PathBuf {
    static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
    extern "C" fn remove_directory() {
        if let Some(directory) = DIRECTORY.get() {
            let _ = fs::remove_dir_all(directory);
        }
    }
    let directory = tempfile::Builder::new()
        .prefix("scourge-broker-")
        .tempdir_in(std::env::temp_dir())
        .unwrap()
        .keep();
    DIRECTORY
        .set(directory.clone())
        .expect("one broker wrapper per process");
    // SAFETY: registers a plain `extern "C"` function that takes no arguments.
    assert_eq!(unsafe { libc::atexit(remove_directory) }, 0);
    let script = directory.join("scourge");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
dir={dir}
real={real}
# Operator commands run directly. Skip the global options and their values
# to find the command words.
first= second= flow= skip=
for word in "$@"; do
    if [ -n "$skip" ]; then skip=; continue; fi
    case $word in
    --) break ;;
    --format|--workspace|--engagement) skip=1; continue ;;
    teapot:flow:*) flow=1; continue ;;
    -*) continue ;;
    esac
    if [ -z "$first" ]; then first=$word; elif [ -z "$second" ]; then second=$word; fi
done
case "$first:$second" in
init:*|demo:*|engagement:add|engagement:check|engagement:draft|bundle:export) exec "$real" "$@" ;;
show:*) [ -n "$flow" ] && exec "$real" "$@" ;;
esac
sock="$dir/broker-$$.sock"
ready="$dir/ready-$$"
log="$dir/broker-$$.err"
{mkfifo} -m 600 "$ready" || exit 125
"$real" serve --socket "$sock" --format json </dev/null >"$ready" 2>"$log" &
broker=$!
read -r line <"$ready"
case $line in
*'"result":"serving"'*) ;;
*) printf 'harness broker did not start: %s\n' "$line" >&2; kill "$broker" 2>/dev/null; exit 125 ;;
esac
SCOURGE_BROKER_SOCKET="$sock" "$real" "$@"
status=$?
kill "$broker" 2>/dev/null
wait "$broker" 2>/dev/null
{rm} -f "$ready" "$sock" "$log"
exit $status
"#,
            dir = quoted(&directory),
            real = quoted(direct()),
            mkfifo = quoted(&tool("mkfifo")),
            rm = quoted(&tool("rm")),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    script
}
