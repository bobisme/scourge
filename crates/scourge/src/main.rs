use std::{
    env,
    io::{self, IsTerminal},
    process::ExitCode,
};

use scourge_core::wire::ErrorCode;

fn main() -> ExitCode {
    if let Some(code) = scourge::run_fixture_child_if_requested() {
        return ExitCode::from(code);
    }
    let stdout = io::stdout();
    if let Some(socket) = env::var_os(scourge::BROKER_SOCKET_ENV) {
        // Isolated custody: the broker outside the worker boundary runs the
        // command and this process prints its outcome unchanged.
        let code = scourge::broker_client(
            &socket,
            env::args_os(),
            env::var_os("FORMAT").as_deref(),
            stdout.is_terminal(),
            env::var_os("AGENT"),
            &mut stdout.lock(),
            &mut io::stderr().lock(),
        );
        return ExitCode::from(
            code.unwrap_or_else(|_| ErrorCode::DependencyUnavailable.exit_code()),
        );
    }
    let code = scourge::run(
        env::args_os(),
        env::var_os("FORMAT").as_deref(),
        stdout.is_terminal(),
        scourge::dispatch,
        &mut stdout.lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code.unwrap_or_else(|_| ErrorCode::DependencyUnavailable.exit_code()))
}
