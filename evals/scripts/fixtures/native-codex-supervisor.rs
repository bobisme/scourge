//! Fixed worker supervisor for the credential-free native Codex boundary.
//!
//! This is intentionally a standalone std-only program.  The qualification
//! compiles it for `x86_64-unknown-linux-musl`, so the resulting static binary
//! can be mounted read-only into the pinned Debian worker image.  It owns only
//! the two admitted loopback-to-Unix routes, feeds one bounded stdin prompt to
//! the exact mounted Codex binary, and tears the whole Codex process group down
//! before exiting.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const CODEX: &str = "/opt/scourge-bin/codex";
const SCOURGE: &str = "/opt/scourge-bin/scourge";
const TEAPOT: &str = "/opt/scourge-bin/teapot";
const INVESTIGATION: &str = "/opt/scourge-bin/investigation";
const DEMO_WORKSPACE: &str = "/workspace/demo";
const PROTECTED_ROOT_FD: i32 = 9;
const EVALUATOR_CONTROL_FD: i32 = 10;
const EVALUATOR_CONTROL_MAGIC: &[u8; 8] = b"SCGPR001";
const EVALUATOR_CAPABILITY_MAGIC: &[u8; 8] = b"SCGCP001";
const EVALUATOR_STOP_MAGIC: &[u8; 8] = b"SCGST001";
const MAX_CONTROL_PATH: usize = 512;
const MODEL_SOCKET: &str = "/gateway/model.sock";
const PROXY_SOCKET: &str = "/gateway/proxy.sock";
const MODEL_PORT: u16 = 18080;
const MAX_PROMPT_BYTES: usize = 256 * 1024;
const MAX_BRIDGES: usize = 32;
const RUN_TIMEOUT: Duration = Duration::from_secs(900);
const PROTECTED_RUN_TIMEOUT: Duration = Duration::from_secs(600);
const TERM_GRACE: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(20);
const IO_POLL: Duration = Duration::from_millis(250);
const START_TIMEOUT: Duration = Duration::from_secs(180);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_QUIESCENCE_GRACE: Duration = Duration::from_secs(2);
const MAX_LIFECYCLE_OUTPUT: usize = 1 << 20;

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;
const WNOHANG: i32 = 1;
const ESRCH: i32 = 3;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;

static STOP: AtomicBool = AtomicBool::new(false);
static CHILD_GROUP: AtomicI32 = AtomicI32::new(0);
static EXTERNAL_SIGNAL: AtomicI32 = AtomicI32::new(0);

unsafe extern "C" {
    fn signal(signal: i32, handler: usize) -> usize;
    fn kill(pid: i32, signal: i32) -> i32;
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
}

extern "C" fn relay_signal(number: i32) {
    EXTERNAL_SIGNAL.compare_exchange(0, number, Ordering::SeqCst, Ordering::SeqCst).ok();
    STOP.store(true, Ordering::SeqCst);
    let group = CHILD_GROUP.load(Ordering::SeqCst);
    if group > 0 {
        // SAFETY: kill is async-signal-safe and the stored process group is a
        // positive child PID created by this process.
        unsafe { kill(-group, number) };
    }
}

#[derive(Clone)]
struct Route {
    port: u16,
    socket: &'static str,
}

struct RouteCounters {
    active: AtomicUsize,
    accepted: AtomicU64,
    refused: AtomicU64,
    client_to_unix_bytes: AtomicU64,
    unix_to_client_bytes: AtomicU64,
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            block: [0; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_len = self.total_len.checked_add(input.len() as u64).expect("sha length");
        if self.block_len != 0 {
            let count = (64 - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + count].copy_from_slice(&input[..count]);
            self.block_len += count;
            input = &input[count..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0_u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        self.block[..input.len()].copy_from_slice(input);
        self.block_len = input.len();
    }

    fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.checked_mul(8).expect("sha bit length");
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block = [0; 64];
        } else {
            self.block[self.block_len..56].fill(0);
        }
        self.block[56..].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);
        let mut output = [0_u8; 32];
        for (chunk, word) in output.chunks_exact_mut(4).zip(self.state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        output
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
        ];
        let mut words = [0_u32; 64];
        for (index, chunk) in block.chunks_exact(4).enumerate() {
            words[index] = u32::from_be_bytes(chunk.try_into().expect("word"));
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut h] = self.state;
        for index in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(sum1).wrapping_add(choose)
                .wrapping_add(K[index]).wrapping_add(words[index]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = sum0.wrapping_add(majority);
            h=g; g=f; f=e; e=d.wrapping_add(temp1); d=c; c=b; b=a; a=temp1.wrapping_add(temp2);
        }
        for (slot, value) in self.state.iter_mut().zip([a,b,c,d,e,f,g,h]) {
            *slot = slot.wrapping_add(value);
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    hex(&digest.finish())
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut reader = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 65_536];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 { break; }
        digest.update(&buffer[..count]);
    }
    Ok(hex(&digest.finish()))
}

fn valid_digest(value: &OsStr) -> Option<String> {
    let text = value.to_str()?;
    (text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
        .then(|| text.to_owned())
}

struct ProtectedDemoPins {
    scourge: String,
    teapot: String,
    investigation: String,
}

struct Arguments {
    self_pin: String,
    codex_pin: String,
    protected_demo: Option<ProtectedDemoPins>,
    codex_args: Vec<OsString>,
}

fn take_pin(input: &mut impl Iterator<Item = OsString>, option: &str) -> Result<String, String> {
    if input.next().as_deref() != Some(OsStr::new(option)) {
        return Err(format!("missing {option}"));
    }
    valid_digest(&input.next().ok_or_else(|| format!("missing {option} digest"))?)
        .ok_or_else(|| format!("invalid {option} digest"))
}

fn parse_arguments() -> Result<Arguments, String> {
    let mut input = env::args_os().skip(1);
    let self_pin = take_pin(&mut input, "--self-sha256")?;
    let codex_pin = take_pin(&mut input, "--codex-sha256")?;
    let next = input.next().ok_or("missing command delimiter")?;
    let protected_demo = if next == OsStr::new("--protected-demo") {
        Some(ProtectedDemoPins {
            scourge: take_pin(&mut input, "--scourge-sha256")?,
            teapot: take_pin(&mut input, "--teapot-sha256")?,
            investigation: take_pin(&mut input, "--investigation-sha256")?,
        })
    } else if next == OsStr::new("--") {
        None
    } else {
        return Err("unexpected supervisor option".into());
    };
    if protected_demo.is_some() && input.next().as_deref() != Some(OsStr::new("--")) {
        return Err("missing command delimiter".into());
    }
    if input.next().as_deref() != Some(OsStr::new(CODEX)) {
        return Err("unexpected Codex path".into());
    }
    let command: Vec<OsString> = input.collect();
    if command.is_empty() || command.last().map(OsString::as_os_str) != Some(OsStr::new("-")) {
        return Err("Codex command must end in stdin prompt".into());
    }
    Ok(Arguments { self_pin, codex_pin, protected_demo, codex_args: command })
}

fn exact_environment() -> Result<(BTreeMap<String, String>, Option<u16>), String> {
    let expected: BTreeMap<String, String> = [
        ("CODEX_HOME", "/runtime/codex-home"),
        ("HOME", "/runtime/home"),
        ("HOSTNAME", "scourge-worker"),
        ("LANG", "C.UTF-8"),
        ("NO_COLOR", "1"),
        ("PATH", "/opt/scourge-bin:/usr/bin:/bin"),
        ("TERM", "dumb"),
        ("TMPDIR", "/runtime/tmp"),
        ("XDG_CACHE_HOME", "/runtime/cache"),
        ("XDG_CONFIG_HOME", "/runtime/config"),
        ("XDG_DATA_HOME", "/runtime/data"),
        ("XDG_RUNTIME_DIR", "/runtime/run"),
        ("XDG_STATE_HOME", "/runtime/state"),
    ].into_iter().map(|(key, value)| (key.into(), value.into())).collect();
    let mut observed = BTreeMap::new();
    for (key, value) in env::vars_os() {
        let key = key.into_string().map_err(|_| "non-UTF-8 environment name")?;
        let value = value.into_string().map_err(|_| "non-UTF-8 environment value")?;
        if observed.insert(key, value).is_some() {
            return Err("duplicate environment name".into());
        }
    }
    let proxy = match observed.remove("M0_PROXY_PORT") {
        None => None,
        Some(text) => {
            if text.is_empty() || text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("invalid proxy port".into());
            }
            let port: u16 = text.parse().map_err(|_| "invalid proxy port")?;
            if port == MODEL_PORT { return Err("proxy port collides with model port".into()); }
            Some(port)
        }
    };
    if observed != expected { return Err("effective environment mismatch".into()); }
    let mut complete = expected;
    if let Some(port) = proxy { complete.insert("M0_PROXY_PORT".into(), port.to_string()); }
    Ok((complete, proxy))
}

fn validate_socket(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "missing gateway socket")?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { geteuid() };
    if !metadata.file_type().is_socket() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o600 {
        return Err("unsafe gateway socket".into());
    }
    Ok(())
}

fn copy_tcp_to_unix(
    mut source: TcpStream,
    mut destination: UnixStream,
    stop: Arc<AtomicBool>,
    bytes: Arc<RouteCounters>,
) -> io::Result<()> {
    let mut buffer = [0_u8; 65_536];
    while !stop.load(Ordering::SeqCst) {
        match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                destination.write_all(&buffer[..count])?;
                bytes.client_to_unix_bytes.fetch_add(count as u64, Ordering::SeqCst);
            }
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
            Err(error) => return Err(error),
        }
    }
    let _ = destination.shutdown(Shutdown::Write);
    Ok(())
}

fn copy_unix_to_tcp(
    mut source: UnixStream,
    mut destination: TcpStream,
    stop: Arc<AtomicBool>,
    bytes: Arc<RouteCounters>,
) -> io::Result<()> {
    let mut buffer = [0_u8; 65_536];
    while !stop.load(Ordering::SeqCst) {
        match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                destination.write_all(&buffer[..count])?;
                bytes.unix_to_client_bytes.fetch_add(count as u64, Ordering::SeqCst);
            }
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
            Err(error) => return Err(error),
        }
    }
    let _ = destination.shutdown(Shutdown::Write);
    Ok(())
}

fn fail_route(stop: &Arc<AtomicBool>, fatal: &Arc<AtomicBool>, counters: &RouteCounters) {
    counters.refused.fetch_add(1, Ordering::SeqCst);
    fatal.store(true, Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    STOP.store(true, Ordering::SeqCst);
}

fn bridge(
    client: TcpStream,
    route: Route,
    stop: Arc<AtomicBool>,
    fatal: Arc<AtomicBool>,
    counters: Arc<RouteCounters>,
) {
    let upstream = match UnixStream::connect(route.socket) {
        Ok(stream) => stream,
        Err(_) => {
            fail_route(&stop, &fatal, &counters);
            counters.active.fetch_sub(1, Ordering::SeqCst);
            return;
        }
    };
    let _ = client.set_read_timeout(Some(IO_POLL));
    let _ = client.set_write_timeout(Some(IO_POLL));
    let _ = upstream.set_read_timeout(Some(IO_POLL));
    let _ = upstream.set_write_timeout(Some(IO_POLL));
    let left_client = match client.try_clone() { Ok(stream) => stream, Err(_) => { fail_route(&stop, &fatal, &counters); counters.active.fetch_sub(1, Ordering::SeqCst); return; } };
    let left_upstream = match upstream.try_clone() { Ok(stream) => stream, Err(_) => { fail_route(&stop, &fatal, &counters); counters.active.fetch_sub(1, Ordering::SeqCst); return; } };
    let left_stop = Arc::clone(&stop);
    let left_counters = Arc::clone(&counters);
    let left = thread::spawn(move || copy_tcp_to_unix(left_client, left_upstream, left_stop, left_counters));
    let right_result = copy_unix_to_tcp(upstream, client, Arc::clone(&stop), Arc::clone(&counters));
    let left_result = left.join();
    if right_result.is_err() || !matches!(left_result, Ok(Ok(()))) {
        fail_route(&stop, &fatal, &counters);
    }
    counters.active.fetch_sub(1, Ordering::SeqCst);
}

fn listener_thread(
    listener: TcpListener,
    route: Route,
    stop: Arc<AtomicBool>,
    fatal: Arc<AtomicBool>,
    counters: Arc<RouteCounters>,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, address)) => {
                if !address.ip().is_loopback() || counters.active.fetch_add(1, Ordering::SeqCst) >= MAX_BRIDGES {
                    counters.active.fetch_sub(1, Ordering::SeqCst);
                    fail_route(&stop, &fatal, &counters);
                    let _ = client.shutdown(Shutdown::Both);
                    break;
                }
                counters.accepted.fetch_add(1, Ordering::SeqCst);
                let child_stop = Arc::clone(&stop);
                let child_counters = Arc::clone(&counters);
                let child_fatal = Arc::clone(&fatal);
                let child_route = route.clone();
                thread::spawn(move || bridge(client, child_route, child_stop, child_fatal, child_counters));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(_) => { fail_route(&stop, &fatal, &counters); break; }
        }
    }
}

fn bind_route(route: &Route) -> Result<TcpListener, String> {
    validate_socket(Path::new(route.socket))?;
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, route.port))
        .map_err(|_| "loopback bind failed")?;
    listener.set_nonblocking(true).map_err(|_| "nonblocking listener failed")?;
    Ok(listener)
}

fn terminate_group(group: i32, signal_number: i32) {
    if group > 0 {
        // SAFETY: the group was created from the direct child PID.
        unsafe { kill(-group, signal_number) };
    }
}

fn reap_group(group: i32) {
    loop {
        let mut status = 0_i32;
        // SAFETY: status points to writable storage and the negative PID is
        // the exact child process group created by this supervisor.
        let result = unsafe { waitpid(-group, &mut status, WNOHANG) };
        if result <= 0 { break; }
    }
}

fn group_exists(group: i32) -> bool {
    reap_group(group);
    if group <= 0 { return false; }
    // SAFETY: signal zero performs an existence/permission probe only.
    unsafe { kill(-group, 0) == 0 }
}

fn wait_group_gone(group: i32, duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    while group_exists(group) {
        if Instant::now() >= deadline { return false; }
        thread::sleep(POLL);
    }
    true
}

fn quiesce_group(group: i32) -> (bool, bool) {
    if !group_exists(group) { return (true, false); }
    terminate_group(group, SIGTERM);
    if wait_group_gone(group, TERM_GRACE) { return (true, false); }
    terminate_group(group, SIGKILL);
    (wait_group_gone(group, TERM_GRACE), true)
}

struct WaitOutcome {
    status: ExitStatus,
    timed_out: bool,
    sigkill_escalated: bool,
}

fn wait_child_with_limits(
    child: &mut Child,
    run_timeout: Duration,
    term_grace: Duration,
) -> io::Result<WaitOutcome> {
    let started = Instant::now();
    let mut timed_out = false;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(WaitOutcome { status, timed_out, sigkill_escalated: false });
        }
        if STOP.load(Ordering::SeqCst) || started.elapsed() >= run_timeout {
            timed_out = started.elapsed() >= run_timeout;
            terminate_group(child.id() as i32, SIGTERM);
            let deadline = Instant::now() + term_grace;
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(WaitOutcome {
                        status,
                        timed_out,
                        sigkill_escalated: false,
                    });
                }
                if Instant::now() >= deadline { break; }
                thread::sleep(POLL);
            }
            terminate_group(child.id() as i32, SIGKILL);
            return child.wait().map(|status| WaitOutcome {
                status,
                timed_out,
                sigkill_escalated: true,
            });
        }
        thread::sleep(POLL);
    }
}

fn wait_child(child: &mut Child) -> io::Result<WaitOutcome> {
    wait_child_with_limits(child, RUN_TIMEOUT, TERM_GRACE)
}

fn codex_timeout(protected_demo: bool) -> Duration {
    if protected_demo { PROTECTED_RUN_TIMEOUT } else { RUN_TIMEOUT }
}

fn wait_cleanup_child(child: &mut Child, timeout: Duration) -> io::Result<WaitOutcome> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(WaitOutcome { status, timed_out: false, sigkill_escalated: false });
        }
        if started.elapsed() >= timeout {
            terminate_group(child.id() as i32, SIGTERM);
            let deadline = Instant::now() + TERM_GRACE;
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(WaitOutcome { status, timed_out: true, sigkill_escalated: false });
                }
                if Instant::now() >= deadline { break; }
                thread::sleep(POLL);
            }
            terminate_group(child.id() as i32, SIGKILL);
            return child.wait().map(|status| WaitOutcome {
                status, timed_out: true, sigkill_escalated: true,
            });
        }
        thread::sleep(POLL);
    }
}

#[derive(Clone, Copy)]
struct ProtectedIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[derive(Clone)]
struct DemoCapability {
    expires: i64,
    token: [u8; 16],
    socket: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ProcessIdentity {
    pid: u32,
    start_ticks: u64,
}

#[derive(Clone)]
struct TrackedRuntime {
    processes: BTreeSet<ProcessIdentity>,
    fixture: ProcessIdentity,
    engine: ProcessIdentity,
    fixture_sha256: String,
    engine_sha256: String,
}

struct CapturedCommand {
    stdout: Vec<u8>,
    status: ExitStatus,
    timed_out: bool,
    sigkill_escalated: bool,
    group_quiescent: bool,
}

struct LifecycleEvidence {
    identity: ProtectedIdentity,
    fixture: ProcessIdentity,
    engine: ProcessIdentity,
    fixture_sha256: String,
    engine_sha256: String,
    start: CapturedCommand,
    stop: CapturedCommand,
    aliases_before_start: usize,
    aliases_before_codex: usize,
    worker_state_capability_absent: bool,
    worker_descendants_clean: bool,
    runtime_quiescent: bool,
}

fn parse_process_stat(pid: u32, stat: &str) -> Result<ProcessIdentity, String> {
    let after_name = stat.rsplit_once(") ").map(|row| row.1)
        .ok_or("malformed process stat")?;
    let fields: Vec<&str> = after_name.split_ascii_whitespace().collect();
    let start_ticks = fields.get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or("malformed process start ticks")?;
    Ok(ProcessIdentity { pid, start_ticks })
}

enum CensusFailure {
    Churn,
    Unsafe(&'static str),
}

fn process_disappeared(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH)
}

fn process_census_once(
    proc_root: &Path,
) -> Result<BTreeSet<ProcessIdentity>, CensusFailure> {
    let mut result = BTreeSet::new();
    for entry in fs::read_dir(proc_root)
        .map_err(|_| CensusFailure::Unsafe("process census unavailable"))?
    {
        let entry = entry.map_err(|_| CensusFailure::Churn)?;
        let Some(pid) = entry.file_name().to_str().and_then(|value| value.parse::<u32>().ok())
        else { continue; };
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(value) => value,
            Err(error) if process_disappeared(&error) => {
                return Err(CensusFailure::Churn);
            }
            Err(_) => return Err(CensusFailure::Unsafe("process identity unreadable")),
        };
        let identity = parse_process_stat(pid, &stat)
            .map_err(|_| CensusFailure::Unsafe("malformed process identity"))?;
        if !result.insert(identity) {
            return Err(CensusFailure::Unsafe("duplicate process identity"));
        }
    }
    Ok(result)
}

fn stable_process_census(
    mut snapshot: impl FnMut() -> Result<BTreeSet<ProcessIdentity>, CensusFailure>,
) -> Result<BTreeSet<ProcessIdentity>, String> {
    let mut previous = None;
    for _ in 0..6 {
        match snapshot() {
            Ok(current) if previous.as_ref() == Some(&current) => return Ok(current),
            Ok(current) => previous = Some(current),
            Err(CensusFailure::Churn) => previous = None,
            Err(CensusFailure::Unsafe(message)) => return Err(message.into()),
        }
    }
    Err("process census remained unstable".into())
}

fn process_census_at(proc_root: &Path) -> Result<BTreeSet<ProcessIdentity>, String> {
    stable_process_census(|| process_census_once(proc_root))
}

fn process_census() -> Result<BTreeSet<ProcessIdentity>, String> {
    process_census_at(Path::new("/proc"))
}

fn process_present_at(proc_root: &Path, identity: ProcessIdentity) -> Result<bool, String> {
    let directory = proc_root.join(identity.pid.to_string());
    match fs::read_to_string(directory.join("stat")) {
        Ok(value) => Ok(parse_process_stat(identity.pid, &value)?.start_ticks
            == identity.start_ticks),
        Err(error) if process_disappeared(&error) => {
            match fs::symlink_metadata(&directory) {
                Err(second) if process_disappeared(&second) => Ok(false),
                _ => Err("process absence ambiguous".into()),
            }
        }
        Err(_) => Err("process presence unreadable".into()),
    }
}

fn process_present(identity: ProcessIdentity) -> Result<bool, String> {
    process_present_at(Path::new("/proc"), identity)
}

fn reap_orphaned_children() {
    loop {
        let mut status = 0_i32;
        // SAFETY: after each foreground Child has been waited, container PID
        // 1 owns only reparented descendants. WNOHANG never blocks.
        let result = unsafe { waitpid(-1, &mut status, WNOHANG) };
        if result <= 0 { break; }
    }
}

fn processes_absent(processes: &BTreeSet<ProcessIdentity>) -> Result<bool, String> {
    for process in processes {
        if process_present(*process)? { return Ok(false); }
    }
    Ok(true)
}

fn wait_processes_absent(
    processes: &BTreeSet<ProcessIdentity>,
    grace: Duration,
) -> Result<bool, String> {
    let deadline = Instant::now() + grace;
    loop {
        reap_orphaned_children();
        if processes_absent(processes)? { return Ok(true); }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Ok(false); }
        thread::sleep(POLL.min(remaining));
    }
}

fn terminate_processes(processes: &BTreeSet<ProcessIdentity>) -> Result<bool, String> {
    for signal_number in [SIGTERM, SIGKILL] {
        for process in processes {
            if process_present(*process)? {
                // SAFETY: the start-ticks check prevents signalling a reused PID.
                unsafe { kill(process.pid as i32, signal_number) };
            }
        }
        let deadline = Instant::now() + TERM_GRACE;
        while !processes_absent(processes)? && Instant::now() < deadline {
            reap_orphaned_children();
            thread::sleep(POLL);
        }
        reap_orphaned_children();
        if processes_absent(processes)? { return Ok(true); }
    }
    Ok(false)
}

fn authenticate_runtime_processes(
    before: &BTreeSet<ProcessIdentity>,
    scourge_pin: &str,
    teapot_pin: &str,
) -> Result<TrackedRuntime, String> {
    let after = process_census()?;
    let created: BTreeSet<_> = after.difference(before).copied().collect();
    let mut fixture = None;
    let mut engine = None;
    for process in &created {
        let digest = sha256_file(Path::new(&format!("/proc/{}/exe", process.pid)))
            .map_err(|_| "runtime executable unavailable")?;
        if digest == scourge_pin {
            if fixture.replace(*process).is_some() {
                return Err("duplicate protected fixture process".into());
            }
        } else if digest == teapot_pin {
            if engine.replace(*process).is_some() {
                return Err("duplicate protected engine process".into());
            }
        } else {
            return Err("unexpected protected runtime process".into());
        }
    }
    let (Some(fixture), Some(engine)) = (fixture, engine) else {
        return Err("protected fixture/engine identity mismatch".into());
    };
    if created.len() != 2 {
        return Err("protected fixture/engine process count mismatch".into());
    }
    Ok(TrackedRuntime {
        processes: created,
        fixture,
        engine,
        fixture_sha256: scourge_pin.to_owned(),
        engine_sha256: teapot_pin.to_owned(),
    })
}

fn recover_start_attempt(
    before: &BTreeSet<ProcessIdentity>,
    capability: Option<&DemoCapability>,
) {
    if let Some(capability) = capability {
        let _ = recovery_stop(capability);
    }
    reap_orphaned_children();
    if let Ok(current) = process_census() {
        let created = current.difference(before).copied().collect();
        let _ = terminate_processes(&created);
    }
}

fn recover_after_started<T>(
    result: Result<T, String>,
    recovery: impl FnOnce(),
) -> Result<T, String> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            recovery();
            Err(error)
        }
    }
}

fn fd_flags(fd: i32) -> Result<i32, String> {
    // SAFETY: F_GETFD has no variadic argument and does not mutate memory.
    let result = unsafe { fcntl(fd, F_GETFD) };
    if result < 0 { Err("required descriptor unavailable".into()) } else { Ok(result) }
}

fn set_fd_flags(fd: i32, flags: i32) -> Result<(), String> {
    // SAFETY: F_SETFD consumes the integer flags argument only.
    if unsafe { fcntl(fd, F_SETFD, flags) } < 0 {
        Err("descriptor flag update failed".into())
    } else {
        Ok(())
    }
}

fn close_fd(fd: i32) {
    // SAFETY: close accepts any integer descriptor; errors are intentionally ignored.
    unsafe { close(fd) };
}

fn protected_identity() -> Result<ProtectedIdentity, String> {
    if fd_flags(PROTECTED_ROOT_FD)? & FD_CLOEXEC != 0 {
        return Err("protected descriptor unexpectedly close-on-exec".into());
    }
    let metadata = fs::metadata(format!("/proc/self/fd/{PROTECTED_ROOT_FD}"))
        .map_err(|_| "protected descriptor stat failed")?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { geteuid() };
    let gid = unsafe { getegid() };
    if !metadata.is_dir()
        || metadata.uid() != uid
        || metadata.gid() != gid
        || metadata.permissions().mode() & 0o7777 != 0o700
    {
        return Err("unsafe protected descriptor".into());
    }
    Ok(ProtectedIdentity {
        device: metadata.dev(), inode: metadata.ino(), uid, gid, mode: 0o700,
    })
}

fn alias_disappearance(
    path: &Path,
    error: io::Error,
    unsafe_message: &'static str,
) -> CensusFailure {
    // A procfs path that vanished after enumeration is ordinary churn. An
    // extant dangling symlink, a reused path, or any other error is ambiguous.
    if error.kind() == io::ErrorKind::NotFound
        && matches!(
            fs::symlink_metadata(path),
            Err(confirm) if confirm.kind() == io::ErrorKind::NotFound
        )
    {
        CensusFailure::Churn
    } else {
        CensusFailure::Unsafe(unsafe_message)
    }
}

fn protected_aliases_once(
    proc_root: &Path,
    identity: ProtectedIdentity,
) -> Result<Vec<(u32, i32)>, CensusFailure> {
    let mut aliases = BTreeSet::new();
    for process in fs::read_dir(proc_root)
        .map_err(|_| CensusFailure::Unsafe("process inventory unavailable"))?
    {
        let process = process
            .map_err(|_| CensusFailure::Unsafe("process inventory unreadable"))?;
        let process_name = process.file_name();
        let process_name = process_name.to_str()
            .ok_or(CensusFailure::Unsafe("invalid process inventory entry"))?;
        let pid = match process_name.parse::<u32>() {
            Ok(0) => return Err(CensusFailure::Unsafe("invalid process inventory entry")),
            Ok(pid) => pid,
            Err(_) if process_name.as_bytes().first()
                .is_some_and(|value| value.is_ascii_digit()) => {
                return Err(CensusFailure::Unsafe("invalid process inventory entry"));
            }
            Err(_) => continue,
        };
        let process_path = process.path();
        let process_kind = process.file_type().map_err(|error| {
            alias_disappearance(
                &process_path, error, "process inventory entry unavailable",
            )
        })?;
        if !process_kind.is_dir() {
            return Err(CensusFailure::Unsafe("unsafe process inventory entry"));
        }
        let descriptor_path = process_path.join("fd");
        let descriptor_kind = fs::symlink_metadata(&descriptor_path).map_err(|error| {
            alias_disappearance(
                &process_path, error, "descriptor inventory unavailable",
            )
        })?;
        if !descriptor_kind.is_dir() {
            return Err(CensusFailure::Unsafe("unsafe descriptor inventory"));
        }
        let descriptors = fs::read_dir(&descriptor_path).map_err(|error| {
            alias_disappearance(
                &process_path, error, "descriptor inventory unavailable",
            )
        })?;
        for descriptor in descriptors {
            let descriptor = descriptor
                .map_err(|_| CensusFailure::Unsafe("descriptor inventory unreadable"))?;
            let descriptor_name = descriptor.file_name();
            let number = descriptor_name.to_str()
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|value| *value >= 0)
                .ok_or(CensusFailure::Unsafe("invalid descriptor inventory entry"))?;
            let entry_path = descriptor.path();
            let entry_kind = descriptor.file_type().map_err(|error| {
                alias_disappearance(
                    &entry_path, error, "descriptor inventory entry unavailable",
                )
            })?;
            if !entry_kind.is_symlink() {
                return Err(CensusFailure::Unsafe("unsafe descriptor inventory entry"));
            }
            let metadata = fs::metadata(&entry_path).map_err(|error| {
                alias_disappearance(
                    &entry_path, error, "descriptor identity unavailable",
                )
            })?;
            if metadata.dev() == identity.device && metadata.ino() == identity.inode {
                if !aliases.insert((pid, number)) {
                    return Err(CensusFailure::Unsafe("duplicate descriptor inventory entry"));
                }
            }
        }
    }
    Ok(aliases.into_iter().collect())
}

fn stable_protected_aliases(
    mut snapshot: impl FnMut() -> Result<Vec<(u32, i32)>, CensusFailure>,
) -> Result<Vec<(u32, i32)>, String> {
    let mut previous = None;
    for _ in 0..6 {
        match snapshot() {
            Ok(current) if previous.as_ref() == Some(&current) => return Ok(current),
            Ok(current) => previous = Some(current),
            Err(CensusFailure::Churn) => previous = None,
            Err(CensusFailure::Unsafe(message)) => return Err(message.into()),
        }
    }
    Err("protected alias census remained unstable".into())
}

fn protected_aliases_at(
    proc_root: &Path,
    identity: ProtectedIdentity,
) -> Result<Vec<(u32, i32)>, String> {
    stable_protected_aliases(|| protected_aliases_once(proc_root, identity))
}

fn protected_aliases(identity: ProtectedIdentity) -> Result<Vec<(u32, i32)>, String> {
    protected_aliases_at(Path::new("/proc"), identity)
}

fn control_record(identity: ProtectedIdentity) -> Vec<u8> {
    let mut value = Vec::with_capacity(40);
    value.extend_from_slice(EVALUATOR_CONTROL_MAGIC);
    value.extend_from_slice(&identity.device.to_be_bytes());
    value.extend_from_slice(&identity.inode.to_be_bytes());
    value.extend_from_slice(&identity.uid.to_be_bytes());
    value.extend_from_slice(&identity.gid.to_be_bytes());
    value.extend_from_slice(&identity.mode.to_be_bytes());
    value.extend_from_slice(&1_u32.to_be_bytes());
    value
}

fn stop_record(capability: &DemoCapability) -> Vec<u8> {
    let mut value = Vec::with_capacity(34 + capability.socket.len());
    value.extend_from_slice(EVALUATOR_STOP_MAGIC);
    value.extend_from_slice(&capability.expires.to_be_bytes());
    value.extend_from_slice(&capability.token);
    value.extend_from_slice(&(capability.socket.len() as u16).to_be_bytes());
    value.extend_from_slice(&capability.socket);
    value
}

fn read_capability_record(peer: &mut impl Read) -> Result<DemoCapability, String> {
    let mut fixed = [0_u8; 34];
    peer.read_exact(&mut fixed).map_err(|_| "missing evaluator stop capability")?;
    if &fixed[..8] != EVALUATOR_CAPABILITY_MAGIC {
        return Err("invalid evaluator stop capability".into());
    }
    let expires = i64::from_be_bytes(fixed[8..16].try_into().map_err(|_| "invalid capability expiry")?);
    let mut token = [0_u8; 16];
    token.copy_from_slice(&fixed[16..32]);
    let length = u16::from_be_bytes(fixed[32..34].try_into().map_err(|_| "invalid capability length")?) as usize;
    if length == 0 || length > MAX_CONTROL_PATH {
        return Err("invalid capability path length".into());
    }
    let mut socket = vec![0_u8; length];
    peer.read_exact(&mut socket).map_err(|_| "truncated evaluator stop capability")?;
    let mut trailing = [0_u8; 1];
    if peer.read(&mut trailing).map_err(|_| "capability EOF unavailable")? != 0
        || socket.first() != Some(&b'/')
        || socket.contains(&0)
    {
        return Err("invalid evaluator stop capability framing".into());
    }
    Ok(DemoCapability { expires, token, socket })
}

fn read_capability(peer: &mut UnixStream) -> Result<DemoCapability, String> {
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| "capability read timeout unavailable")?;
    read_capability_record(peer)
}

fn capability_needles(capability: &DemoCapability) -> Vec<Vec<u8>> {
    let simple = hex(&capability.token);
    let hyphenated = format!(
        "{}-{}-{}-{}-{}",
        &simple[..8], &simple[8..12], &simple[12..16],
        &simple[16..20], &simple[20..],
    );
    vec![
        capability.socket.clone(),
        capability.expires.to_string().into_bytes(),
        capability.token.to_vec(),
        simple.into_bytes(),
        hyphenated.into_bytes(),
    ]
}

fn reader_contains(mut input: impl Read, needles: &[Vec<u8>]) -> io::Result<bool> {
    let overlap = needles.iter().map(Vec::len).max().unwrap_or(1).saturating_sub(1);
    let mut retained = Vec::new();
    let mut buffer = [0_u8; 65_536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 { return Ok(false); }
        retained.extend_from_slice(&buffer[..count]);
        if needles.iter().any(|needle| {
            !needle.is_empty() && retained.windows(needle.len()).any(|row| row == needle)
        }) {
            return Ok(true);
        }
        if retained.len() > overlap {
            retained.drain(..retained.len() - overlap);
        }
    }
}

fn tree_contains(root: &Path, needles: &[Vec<u8>]) -> Result<bool, String> {
    let metadata = fs::symlink_metadata(root).map_err(|_| "worker state root unavailable")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("worker state root unsafe".into());
    }
    for entry in fs::read_dir(root).map_err(|_| "worker state unreadable")? {
        let entry = entry.map_err(|_| "worker state changed")?;
        let metadata = fs::symlink_metadata(entry.path())
            .map_err(|_| "worker state entry unreadable")?;
        if metadata.file_type().is_symlink() {
            return Err("worker state symlink refused".into());
        }
        if metadata.is_dir() {
            if tree_contains(&entry.path(), needles)? { return Ok(true); }
        } else if metadata.is_file() {
            let file = File::open(entry.path()).map_err(|_| "worker state file unreadable")?;
            if reader_contains(file, needles).map_err(|_| "worker state scan failed")? {
                return Ok(true);
            }
        } else {
            return Err("worker state entry type unsafe".into());
        }
    }
    Ok(false)
}

fn capability_absent_from_worker_mounts(capability: &DemoCapability) -> Result<bool, String> {
    let needles = capability_needles(capability);
    Ok(!tree_contains(Path::new("/runtime/state"), &needles)?
        && !tree_contains(Path::new("/workspace"), &needles)?)
}

fn evaluator_channel(record: &[u8]) -> Result<(UnixStream, i32), String> {
    let (mut supervisor_peer, child_source) = UnixStream::pair()
        .map_err(|_| "evaluator control socket unavailable")?;
    set_fd_flags(supervisor_peer.as_raw_fd(), FD_CLOEXEC)?;
    let source_fd = child_source.as_raw_fd();
    let child_fd = if source_fd == EVALUATOR_CONTROL_FD {
        // Transfer ownership of an already-exact descriptor to the caller;
        // the lifecycle spawn path closes it immediately after Popen.
        child_source.into_raw_fd()
    } else {
        // SAFETY: F_DUPFD_CLOEXEC duplicates the valid socket descriptor
        // without overwriting a pre-existing fd 10. Any other result fails
        // closed, including the peer endpoint itself occupying fd 10.
        let duplicated = unsafe {
            fcntl(source_fd, F_DUPFD_CLOEXEC, EVALUATOR_CONTROL_FD)
        };
        if duplicated != EVALUATOR_CONTROL_FD {
            if duplicated >= 0 { close_fd(duplicated); }
            return Err("evaluator control descriptor occupied".into());
        }
        drop(child_source);
        duplicated
    };
    if set_fd_flags(child_fd, 0).is_err() {
        close_fd(child_fd);
        return Err("evaluator control descriptor flags failed".into());
    }
    if supervisor_peer.write_all(record).is_err() {
        close_fd(child_fd);
        return Err("evaluator control write failed".into());
    }
    if supervisor_peer.shutdown(Shutdown::Write).is_err() {
        close_fd(child_fd);
        return Err("evaluator control shutdown failed".into());
    }
    Ok((supervisor_peer, child_fd))
}

fn read_captured(mut output: impl Read) -> io::Result<Vec<u8>> {
    let mut retained = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        let size = output.read(&mut buffer)?;
        if size == 0 { break; }
        if retained.len() <= MAX_LIFECYCLE_OUTPUT {
            let remaining = MAX_LIFECYCLE_OUTPUT + 1 - retained.len();
            retained.extend_from_slice(&buffer[..size.min(remaining)]);
        }
    }
    Ok(retained)
}

fn run_lifecycle_command(
    arguments: &[&str],
    timeout: Duration,
    cleanup: bool,
    close_after_spawn: &[i32],
) -> Result<CapturedCommand, String> {
    let mut command = Command::new(SCOURGE);
    command.args(arguments).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::inherit());
    command.process_group(0);
    let mut child = match command.spawn() {
        Ok(value) => value,
        Err(_) => {
            for fd in close_after_spawn { close_fd(*fd); }
            return Err("demo command spawn failed".into());
        }
    };
    for fd in close_after_spawn { close_fd(*fd); }
    let group = child.id() as i32;
    if !cleanup { CHILD_GROUP.store(group, Ordering::SeqCst); }
    let stdout = child.stdout.take().ok_or("demo stdout unavailable")?;
    // Drain concurrently so a bounded refusal cannot deadlock on a full pipe.
    // read_captured retains at most limit+1 while continuing to EOF.
    let reader = thread::spawn(move || read_captured(stdout));
    let wait = if cleanup {
        wait_cleanup_child(&mut child, timeout)
    } else {
        wait_child_with_limits(&mut child, timeout, TERM_GRACE)
    }.map_err(|_| "demo command wait failed")?;
    if !cleanup { CHILD_GROUP.store(0, Ordering::SeqCst); }
    let (group_quiescent, later_kill) = quiesce_group(group);
    let stdout = reader.join().map_err(|_| "demo stdout reader failed")?
        .map_err(|_| "demo stdout read failed")?;
    Ok(CapturedCommand {
        stdout,
        status: wait.status,
        timed_out: wait.timed_out,
        sigkill_escalated: wait.sigkill_escalated || later_kill,
        group_quiescent,
    })
}

fn exact_response(output: &CapturedCommand) -> bool {
    output.status.success()
        && !output.timed_out
        && output.group_quiescent
        && !output.stdout.is_empty()
        && output.stdout.len() <= MAX_LIFECYCLE_OUTPUT
        && output.stdout.starts_with(b"{")
        && output.stdout.ends_with(b"}\n")
        && !output.stdout.windows(b"/runtime/referee".len()).any(|row| row == b"/runtime/referee")
}

fn demo_start_arguments() -> [&'static str; 11] {
    [
        "--format", "json", "demo", DEMO_WORKSPACE,
        "--teapot", TEAPOT, "--investigation", INVESTIGATION,
        "--managed-guide", "false", "--evaluator-owned",
    ]
}

fn demo_stop_arguments() -> [&'static str; 7] {
    ["--format", "json", "demo", "--stop", "--evaluator-owned", "--", DEMO_WORKSPACE]
}

fn recovery_stop(capability: &DemoCapability) -> Result<CapturedCommand, String> {
    let (peer, child_fd) = evaluator_channel(&stop_record(capability))?;
    let result = run_lifecycle_command(
        &demo_stop_arguments(), STOP_TIMEOUT, true, &[child_fd]
    );
    drop(peer);
    result
}

struct LifecycleGuard {
    identity: ProtectedIdentity,
    start: Option<CapturedCommand>,
    aliases_before_start: usize,
    aliases_before_codex: usize,
    worker_state_capability_absent: bool,
    capability: DemoCapability,
    runtime: TrackedRuntime,
    pre_codex_processes: BTreeSet<ProcessIdentity>,
    armed: bool,
}

fn quiesce_untrusted_workers_with(
    pre_codex_processes: &BTreeSet<ProcessIdentity>,
    census: impl FnOnce() -> Result<BTreeSet<ProcessIdentity>, String>,
) -> Result<bool, String> {
    // After the foreground Codex child has been waited, exited helpers that
    // reparented to this PID 1 must not masquerade as live workers in /proc.
    reap_orphaned_children();
    let current = census()?;
    let untrusted: BTreeSet<_> = current
        .difference(pre_codex_processes)
        .copied()
        .collect();
    if untrusted.is_empty() { return Ok(true); }
    let _ = terminate_processes(&untrusted);
    Ok(false)
}

impl LifecycleGuard {
    fn quiesce_untrusted_workers(&self) -> Result<bool, String> {
        quiesce_untrusted_workers_with(&self.pre_codex_processes, process_census)
    }

    fn stop(mut self, worker_descendants_clean: bool) -> Result<LifecycleEvidence, String> {
        let stop = recovery_stop(&self.capability);
        let stop_exact = stop.as_ref().is_ok_and(exact_response);
        let runtime_quiescent = wait_processes_absent(
            &self.runtime.processes, STOP_QUIESCENCE_GRACE,
        ).unwrap_or(false);
        if !stop_exact || !runtime_quiescent || !worker_descendants_clean {
            // Keep the guard armed unless fallback teardown proves the exact
            // tracked fixture and engine are both absent. A failed fallback
            // therefore receives the Drop retry instead of silently
            // disarming cleanup on an error path.
            self.armed = !terminate_processes(&self.runtime.processes).unwrap_or(false);
            return Err("protected lifecycle did not settle exactly".into());
        }
        let stop = stop.expect("validated stop");
        self.armed = false;
        Ok(LifecycleEvidence {
            identity: self.identity,
            fixture: self.runtime.fixture,
            engine: self.runtime.engine,
            fixture_sha256: self.runtime.fixture_sha256.clone(),
            engine_sha256: self.runtime.engine_sha256.clone(),
            start: self.start.take().expect("start evidence"),
            stop,
            aliases_before_start: self.aliases_before_start,
            aliases_before_codex: self.aliases_before_codex,
            worker_state_capability_absent: self.worker_state_capability_absent,
            worker_descendants_clean,
            runtime_quiescent,
        })
    }
}

impl Drop for LifecycleGuard {
    fn drop(&mut self) {
        if self.armed {
            let stopped = recovery_stop(&self.capability).is_ok_and(|row| exact_response(&row));
            let runtime_quiescent = wait_processes_absent(
                &self.runtime.processes, STOP_QUIESCENCE_GRACE,
            ).unwrap_or(false);
            self.armed = if stopped && runtime_quiescent {
                false
            } else {
                !terminate_processes(&self.runtime.processes).unwrap_or(false)
            };
        }
    }
}

fn start_protected_demo(pins: &ProtectedDemoPins) -> Result<LifecycleGuard, String> {
    let before_start = process_census()?;
    let identity = protected_identity()?;
    let aliases = protected_aliases(identity)?;
    let expected = vec![(std::process::id(), PROTECTED_ROOT_FD)];
    if aliases != expected { return Err("protected descriptor alias before start".into()); }
    let (mut supervisor_peer, child_fd) = evaluator_channel(&control_record(identity))?;
    let start = run_lifecycle_command(
        &demo_start_arguments(), START_TIMEOUT, false,
        &[PROTECTED_ROOT_FD, child_fd],
    );
    let capability = read_capability(&mut supervisor_peer);
    drop(supervisor_peer);
    let start = match start {
        Ok(value) => value,
        Err(error) => {
            recover_start_attempt(&before_start, capability.as_ref().ok());
            return Err(error);
        }
    };
    let capability = match capability {
        Ok(value) => value,
        Err(error) => {
            recover_start_attempt(&before_start, None);
            return Err(error);
        }
    };
    if fd_flags(PROTECTED_ROOT_FD).is_ok() || fd_flags(EVALUATOR_CONTROL_FD).is_ok() {
        recover_start_attempt(&before_start, Some(&capability));
        return Err("evaluator descriptor survived start".into());
    }
    let aliases_before_codex = match protected_aliases(identity) {
        Ok(value) => value.len(),
        Err(error) => {
            recover_start_attempt(&before_start, Some(&capability));
            return Err(error);
        }
    };
    if aliases_before_codex != 0 || !exact_response(&start) {
        recover_start_attempt(&before_start, Some(&capability));
        return Err("protected demo start did not settle".into());
    }
    let runtime = match authenticate_runtime_processes(
        &before_start, &pins.scourge, &pins.teapot,
    ) {
        Ok(value) => value,
        Err(error) => {
            recover_start_attempt(&before_start, Some(&capability));
            return Err(error);
        }
    };
    let worker_state_capability_absent = match capability_absent_from_worker_mounts(&capability) {
        Ok(true) => true,
        Ok(false) => {
            recover_start_attempt(&before_start, Some(&capability));
            return Err("evaluator stop capability entered worker state".into());
        }
        Err(error) => {
            recover_start_attempt(&before_start, Some(&capability));
            return Err(error);
        }
    };
    let pre_codex_processes = recover_after_started(process_census(), || {
        recover_start_attempt(&before_start, Some(&capability));
    })?;
    Ok(LifecycleGuard {
        identity,
        start: Some(start),
        aliases_before_start: aliases.len(),
        aliases_before_codex,
        worker_state_capability_absent,
        capability,
        runtime,
        pre_codex_processes,
        armed: true,
    })
}

fn write_environment(environment: &BTreeMap<String, String>) -> Result<(), String> {
    let mut bytes = Vec::new();
    for (key, value) in environment {
        bytes.extend_from_slice(key.as_bytes());
        bytes.push(b'=');
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0);
    }
    fs::create_dir_all("/runtime/artifacts").map_err(|_| "artifact directory unavailable")?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut output = options.open("/runtime/artifacts/worker-environ.bin")
        .map_err(|_| "environment artifact exists")?;
    output.write_all(&bytes).map_err(|_| "environment artifact write failed")?;
    output.sync_all().map_err(|_| "environment artifact sync failed".to_owned())
}

struct Receipt<'a> {
    self_pin: &'a str,
    codex_pin: &'a str,
    prompt_bytes: usize,
    prompt_sha256: &'a str,
    prompt_write_complete: bool,
    prompt_write_timed_out: bool,
    proxy: Option<u16>,
    status: ExitStatus,
    timed_out: bool,
    interrupted: i32,
    fatal: bool,
    model: &'a RouteCounters,
    proxy_counters: Option<&'a RouteCounters>,
    routes_inactive: bool,
    process_group_quiescent: bool,
    sigkill_escalated: bool,
    protected_demo: Option<&'a LifecycleEvidence>,
}

fn route_receipt(port: Option<u16>, socket: Option<&str>, counters: Option<&RouteCounters>) -> String {
    match (port, socket, counters) {
        (Some(port), Some(socket), Some(counters)) => format!(
            "{{\"loopback_port\":{port},\"unix_socket\":\"{socket}\",\"sessions\":{},\"refused\":{},\"client_to_unix_bytes\":{},\"unix_to_client_bytes\":{},\"active\":{}}}",
            counters.accepted.load(Ordering::SeqCst),
            counters.refused.load(Ordering::SeqCst),
            counters.client_to_unix_bytes.load(Ordering::SeqCst),
            counters.unix_to_client_bytes.load(Ordering::SeqCst),
            counters.active.load(Ordering::SeqCst),
        ),
        _ => "{\"loopback_port\":null,\"unix_socket\":null,\"sessions\":0,\"refused\":0,\"client_to_unix_bytes\":0,\"unix_to_client_bytes\":0,\"active\":0}".into(),
    }
}

fn write_receipt(value: Receipt<'_>) -> Result<(), String> {
    let exit_code = value.status.code().map(|code| code.to_string()).unwrap_or_else(|| "null".into());
    let signal = value.status.signal().map(|number| number.to_string()).unwrap_or_else(|| "null".into());
    let interrupted = if value.interrupted == 0 { "null".into() } else { value.interrupted.to_string() };
    let model = route_receipt(Some(MODEL_PORT), Some(MODEL_SOCKET), Some(value.model));
    let proxy = route_receipt(value.proxy, value.proxy.map(|_| PROXY_SOCKET), value.proxy_counters);
    let protected_demo = match value.protected_demo {
        None => "null".into(),
        Some(lifecycle) => {
            let start_exit = lifecycle.start.status.code().map(|code| code.to_string()).unwrap_or_else(|| "null".into());
            let start_signal = lifecycle.start.status.signal().map(|number| number.to_string()).unwrap_or_else(|| "null".into());
            let stop_exit = lifecycle.stop.status.code().map(|code| code.to_string()).unwrap_or_else(|| "null".into());
            let stop_signal = lifecycle.stop.status.signal().map(|number| number.to_string()).unwrap_or_else(|| "null".into());
            format!(
                "{{\"contract\":\"evaluator-protected-demo-v1\",\"protected_root\":{{\"kind\":\"directory\",\"device\":{},\"inode\":{},\"uid\":{},\"gid\":{},\"mode\":448}},\"runtime\":{{\"fixture\":{{\"pid\":{},\"start_ticks\":{},\"sha256\":\"{}\"}},\"engine\":{{\"pid\":{},\"start_ticks\":{},\"sha256\":\"{}\"}}}},\"descriptor\":{{\"root_fd\":9,\"control_fd\":10,\"aliases_before_start\":{},\"aliases_before_codex\":{}}},\"worker_state_capability_absent\":{},\"start\":{{\"argv\":\"exact-evaluator-start-v1\",\"stdout_bytes\":{},\"stdout_sha256\":\"{}\",\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"group_quiescent\":{},\"sigkill_escalated\":{}}},\"stop\":{{\"argv\":\"exact-evaluator-stop-v1\",\"stdout_bytes\":{},\"stdout_sha256\":\"{}\",\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"group_quiescent\":{},\"sigkill_escalated\":{}}},\"order\":[\"demo-start\",\"codex\",\"demo-stop\"],\"worker_descendants_clean\":{},\"runtime_quiescent\":{},\"final_quiescence\":{}}}",
                lifecycle.identity.device, lifecycle.identity.inode,
                lifecycle.identity.uid, lifecycle.identity.gid,
                lifecycle.fixture.pid, lifecycle.fixture.start_ticks,
                lifecycle.fixture_sha256,
                lifecycle.engine.pid, lifecycle.engine.start_ticks,
                lifecycle.engine_sha256,
                lifecycle.aliases_before_start, lifecycle.aliases_before_codex,
                lifecycle.worker_state_capability_absent,
                lifecycle.start.stdout.len(), sha256_bytes(&lifecycle.start.stdout),
                start_exit, start_signal, lifecycle.start.timed_out,
                lifecycle.start.group_quiescent, lifecycle.start.sigkill_escalated,
                lifecycle.stop.stdout.len(), sha256_bytes(&lifecycle.stop.stdout),
                stop_exit, stop_signal, lifecycle.stop.timed_out,
                lifecycle.stop.group_quiescent, lifecycle.stop.sigkill_escalated,
                lifecycle.worker_descendants_clean, lifecycle.runtime_quiescent,
                lifecycle.worker_descendants_clean && lifecycle.runtime_quiescent,
            )
        }
    };
    let lifecycle_complete = value.protected_demo.is_none_or(|row| {
        row.worker_state_capability_absent
            && row.worker_descendants_clean
            && row.runtime_quiescent
    });
    let body = format!(
        "{{\"schema\":\"scourge.native-codex-supervisor\",\"schema_version\":1,\"self_sha256\":\"{}\",\"codex_sha256\":\"{}\",\"prompt\":{{\"bytes\":{},\"sha256\":\"{}\",\"write_complete\":{},\"write_timed_out\":{}}},\"routes\":{{\"model\":{},\"proxy\":{}}},\"codex\":{{\"exit_code\":{},\"signal\":{},\"timed_out\":{},\"interrupted_by_signal\":{}}},\"protected_demo\":{},\"fatal_route_failure\":{},\"teardown\":{{\"routes_inactive\":{},\"process_group_quiescent\":{},\"sigkill_escalated\":{},\"complete\":{}}}}}\n",
        value.self_pin, value.codex_pin, value.prompt_bytes, value.prompt_sha256,
        value.prompt_write_complete, value.prompt_write_timed_out, model, proxy,
        exit_code, signal, value.timed_out, interrupted, protected_demo, value.fatal,
        value.routes_inactive, value.process_group_quiescent, value.sigkill_escalated,
        value.routes_inactive && value.process_group_quiescent && lifecycle_complete,
    );
    let temporary = PathBuf::from("/runtime/artifacts/.native-codex-supervisor.json.tmp");
    let destination = Path::new("/runtime/artifacts/native-codex-supervisor.json");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut output = options.open(&temporary).map_err(|_| "receipt temporary exists")?;
    output.write_all(body.as_bytes()).map_err(|_| "receipt write failed")?;
    output.sync_all().map_err(|_| "receipt sync failed")?;
    fs::rename(&temporary, destination).map_err(|_| "receipt publish failed".to_owned())?;
    File::open("/runtime/artifacts")
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "receipt directory sync failed".to_owned())
}

fn write_lifecycle_outputs(value: &LifecycleEvidence) -> Result<(), String> {
    for (name, bytes) in [
        ("protected-demo-start.stdout", value.start.stdout.as_slice()),
        ("protected-demo-stop.stdout", value.stop.stdout.as_slice()),
    ] {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut output = options.open(Path::new("/runtime/artifacts").join(name))
            .map_err(|_| "lifecycle output exists")?;
        output.write_all(bytes).map_err(|_| "lifecycle output write failed")?;
        output.sync_all().map_err(|_| "lifecycle output sync failed")?;
    }
    Ok(())
}

fn run() -> Result<i32, String> {
    let Arguments { self_pin, codex_pin, protected_demo, codex_args } = parse_arguments()?;
    let actual_self = sha256_file(Path::new("/proc/self/exe")).map_err(|_| "self pin read failed")?;
    let actual_codex = sha256_file(Path::new(CODEX)).map_err(|_| "Codex pin read failed")?;
    if actual_self != self_pin { return Err("supervisor digest mismatch".into()); }
    if actual_codex != codex_pin { return Err("Codex digest mismatch".into()); }
    if let Some(pins) = protected_demo.as_ref() {
        for (path, expected, label) in [
            (SCOURGE, &pins.scourge, "Scourge"),
            (TEAPOT, &pins.teapot, "Teapot"),
            (INVESTIGATION, &pins.investigation, "Investigation"),
        ] {
            let actual = sha256_file(Path::new(path)).map_err(|_| format!("{label} pin read failed"))?;
            if &actual != expected { return Err(format!("{label} digest mismatch")); }
        }
    } else if fd_flags(PROTECTED_ROOT_FD).is_ok() {
        return Err("unexpected protected descriptor".into());
    }
    let (environment, proxy) = exact_environment()?;
    write_environment(&environment)?;

    let mut prompt = Vec::new();
    io::stdin().take((MAX_PROMPT_BYTES + 1) as u64).read_to_end(&mut prompt)
        .map_err(|_| "prompt read failed")?;
    if prompt.is_empty() || prompt.len() > MAX_PROMPT_BYTES || std::str::from_utf8(&prompt).is_err() || prompt.contains(&0) {
        return Err("invalid bounded prompt".into());
    }
    let prompt_bytes = prompt.len();
    let prompt_sha256 = sha256_bytes(&prompt);

    let model_route = Route { port: MODEL_PORT, socket: MODEL_SOCKET };
    let proxy_route = proxy.map(|port| Route { port, socket: PROXY_SOCKET });
    let model_counters = Arc::new(RouteCounters {
        active: AtomicUsize::new(0), accepted: AtomicU64::new(0), refused: AtomicU64::new(0),
        client_to_unix_bytes: AtomicU64::new(0), unix_to_client_bytes: AtomicU64::new(0),
    });
    let proxy_counters = proxy_route.as_ref().map(|_| Arc::new(RouteCounters {
        active: AtomicUsize::new(0), accepted: AtomicU64::new(0), refused: AtomicU64::new(0),
        client_to_unix_bytes: AtomicU64::new(0), unix_to_client_bytes: AtomicU64::new(0),
    }));
    let mut listeners = vec![(
        bind_route(&model_route)?, model_route, Arc::clone(&model_counters)
    )];
    if let (Some(route), Some(counters)) = (proxy_route, proxy_counters.as_ref()) {
        listeners.push((bind_route(&route)?, route, Arc::clone(counters)));
    }
    // Protected setup runs while the supervisor is still single-threaded.
    // Scourge closes both evaluator descriptors before its own fixture spawn;
    // this supervisor closes and inventories every alias before Codex exists.
    let lifecycle = protected_demo.as_ref().map(start_protected_demo).transpose()?;
    let stop = Arc::new(AtomicBool::new(false));
    let fatal = Arc::new(AtomicBool::new(false));
    let mut listener_threads = Vec::new();
    for (listener, route, counters) in listeners {
        let thread_stop = Arc::clone(&stop);
        let thread_fatal = Arc::clone(&fatal);
        listener_threads.push(thread::spawn(move || listener_thread(
            listener, route, thread_stop, thread_fatal, counters
        )));
    }

    let mut command = Command::new(CODEX);
    command.args(&codex_args).stdin(Stdio::piped()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
    command.process_group(0);
    let mut child = command.spawn().map_err(|_| "Codex spawn failed")?;
    let group = child.id() as i32;
    CHILD_GROUP.store(group, Ordering::SeqCst);
    let mut input = child.stdin.take().ok_or("Codex stdin unavailable")?;
    let (writer_sender, writer_receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let result = input.write_all(&prompt).and_then(|()| input.flush());
        let _ = writer_sender.send(result);
    });
    let wait = if protected_demo.is_some() {
        wait_child_with_limits(
            &mut child, codex_timeout(true), TERM_GRACE,
        )
    } else {
        // Preserve the bn-3plk supervisor path byte-for-byte: its existing
        // 900-second wait helper and receipt behavior are unchanged.
        wait_child(&mut child)
    }.map_err(|_| "Codex wait failed")?;
    let (process_group_quiescent, quiesce_sigkill_escalated) = quiesce_group(group);
    let sigkill_escalated = wait.sigkill_escalated || quiesce_sigkill_escalated;
    let (prompt_write_complete, prompt_write_timed_out) = match writer_receiver.recv_timeout(TERM_GRACE) {
        Ok(Ok(())) => (true, false),
        Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => (false, false),
        Err(mpsc::RecvTimeoutError::Timeout) => (false, true),
    };
    if !prompt_write_complete {
        fatal.store(true, Ordering::SeqCst);
    }
    CHILD_GROUP.store(0, Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    for handle in listener_threads {
        if handle.join().is_err() { fatal.store(true, Ordering::SeqCst); }
    }
    let deadline = Instant::now() + TERM_GRACE;
    while (
        model_counters.active.load(Ordering::SeqCst)
        + proxy_counters.as_ref().map_or(0, |row| row.active.load(Ordering::SeqCst))
    ) != 0 && Instant::now() < deadline { thread::sleep(POLL); }
    let routes_inactive = model_counters.active.load(Ordering::SeqCst) == 0
        && proxy_counters.as_ref().map_or(true, |row| row.active.load(Ordering::SeqCst) == 0);
    let interrupted = EXTERNAL_SIGNAL.load(Ordering::SeqCst);
    let fatal_failure = fatal.load(Ordering::SeqCst);
    let worker_descendants_clean = lifecycle.as_ref()
        .map(LifecycleGuard::quiesce_untrusted_workers)
        .transpose()?
        .unwrap_or(true);
    let lifecycle_evidence = lifecycle
        .map(|value| value.stop(worker_descendants_clean))
        .transpose()?;
    if let Some(value) = lifecycle_evidence.as_ref() {
        write_lifecycle_outputs(value)?;
    }
    write_receipt(Receipt {
        self_pin: &self_pin, codex_pin: &codex_pin, prompt_bytes,
        prompt_sha256: &prompt_sha256, prompt_write_complete, prompt_write_timed_out,
        proxy, status: wait.status,
        timed_out: wait.timed_out, interrupted, fatal: fatal_failure, model: &model_counters,
        proxy_counters: proxy_counters.as_deref(), routes_inactive,
        process_group_quiescent, sigkill_escalated,
        protected_demo: lifecycle_evidence.as_ref(),
    })?;
    if !routes_inactive { return Err("bridge teardown incomplete".into()); }
    if !process_group_quiescent { return Err("Codex process group survived teardown".into()); }
    if !prompt_write_complete || fatal_failure || wait.timed_out
        || interrupted != 0 || !wait.status.success()
    {
        return Err("supervised Codex run did not settle".into());
    }
    Ok(0)
}

fn main() {
    // SAFETY: these handlers only set atomics and call async-signal-safe kill.
    unsafe {
        signal(SIGINT, relay_signal as *const () as usize);
        signal(SIGTERM, relay_signal as *const () as usize);
    }
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("native Codex supervisor refused: {error}");
            std::process::exit(70);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Cursor};
    use std::time::{SystemTime, UNIX_EPOCH};

    const PR_SET_CHILD_SUBREAPER: i32 = 36;
    const PR_GET_CHILD_SUBREAPER: i32 = 37;

    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
    }

    struct Subreaper(i32);

    impl Subreaper {
        fn enable() -> Self {
            let mut previous = 0_i32;
            // SAFETY: prctl writes one i32 through this valid pointer.
            assert_eq!(unsafe { prctl(PR_GET_CHILD_SUBREAPER, &mut previous) }, 0);
            // SAFETY: this only changes child reparenting for this test process.
            assert_eq!(unsafe { prctl(PR_SET_CHILD_SUBREAPER, 1) }, 0);
            Self(previous)
        }
    }

    impl Drop for Subreaper {
        fn drop(&mut self) {
            // SAFETY: restore the test process's original child reparenting.
            assert_eq!(unsafe { prctl(PR_SET_CHILD_SUBREAPER, self.0) }, 0);
        }
    }

    fn spawn_orphan(sleep: &str) -> ProcessIdentity {
        let mut shell = Command::new("/bin/sh")
            .arg("-c")
            .arg("/usr/bin/sleep \"$1\" & echo $!")
            .arg("sh")
            .arg(sleep)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn orphan launcher");
        let mut line = String::new();
        BufReader::new(shell.stdout.take().unwrap())
            .read_line(&mut line)
            .expect("read orphan pid");
        let pid: u32 = line.trim().parse().expect("orphan pid");
        let identity = parse_process_stat(
            pid,
            &fs::read_to_string(format!("/proc/{pid}/stat")).expect("orphan stat"),
        ).expect("orphan identity");
        assert_eq!(process_group(pid), Some(shell.id()));
        assert!(shell.wait().expect("reap launcher").success());
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("reparented orphan stat");
        let parent: u32 = stat.rsplit_once(") ").unwrap().1
            .split_ascii_whitespace().nth(1).unwrap().parse().unwrap();
        assert_eq!(parent, std::process::id());
        identity
    }

    fn process_state(pid: u32) -> Option<char> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(") ")?.1.chars().next()
    }

    fn process_group(pid: u32) -> Option<u32> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(") ")?.1.split_ascii_whitespace().nth(2)?.parse().ok()
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH)
                .expect("clock").as_nanos();
            let path = env::temp_dir().join(format!(
                "bn-2p9g-{label}-{}-{nonce}", std::process::id()
            ));
            fs::create_dir(&path).expect("create test root");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn stat_line(pid: u32, start_ticks: u64) -> String {
        format!("{pid} (test process) S {} {start_ticks}\n", vec!["0"; 18].join(" "))
    }

    fn capability_record(path: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(EVALUATOR_CAPABILITY_MAGIC);
        value.extend_from_slice(&123_i64.to_be_bytes());
        value.extend_from_slice(&[7_u8; 16]);
        value.extend_from_slice(&(path.len() as u16).to_be_bytes());
        value.extend_from_slice(path);
        value
    }

    #[test]
    fn capability_record_is_exact_bounded_and_one_shot() {
        let valid = capability_record(b"/tmp/demo-control.sock");
        let parsed = read_capability_record(&mut Cursor::new(&valid)).expect("valid capability");
        assert_eq!(parsed.expires, 123);
        assert_eq!(parsed.token, [7_u8; 16]);
        assert_eq!(parsed.socket, b"/tmp/demo-control.sock");

        let mut wrong_magic = valid.clone();
        wrong_magic[..8].copy_from_slice(b"SCGCP000");
        let mut oversized = valid[..34].to_vec();
        oversized[32..34].copy_from_slice(&((MAX_CONTROL_PATH + 1) as u16).to_be_bytes());
        for invalid in [
            valid[..valid.len() - 1].to_vec(),
            [valid.as_slice(), b"x"].concat(),
            wrong_magic,
            oversized,
            capability_record(b"relative.sock"),
            capability_record(b"/tmp/nul\0socket"),
        ] {
            assert!(read_capability_record(&mut Cursor::new(invalid)).is_err());
        }
        let mut replay = Cursor::new(valid);
        assert!(read_capability_record(&mut replay).is_ok());
        assert!(read_capability_record(&mut replay).is_err());
    }

    #[test]
    fn protected_budget_does_not_change_default_codex_timeout() {
        assert_eq!(codex_timeout(false), Duration::from_secs(900));
        assert_eq!(codex_timeout(true), Duration::from_secs(600));
    }

    #[test]
    fn stable_census_retries_churn_but_rejects_unsafe_or_ambiguous_state() {
        let identity = ProcessIdentity { pid: 41, start_ticks: 77 };
        let stable = BTreeSet::from([identity]);
        let mut churn = VecDeque::from([
            Err(CensusFailure::Churn),
            Ok(stable.clone()),
            Ok(stable.clone()),
        ]);
        assert_eq!(
            stable_process_census(|| churn.pop_front().expect("bounded snapshots"))
                .expect("churn retry"),
            stable,
        );
        assert!(stable_process_census(|| {
            Err(CensusFailure::Unsafe("unreadable process identity"))
        }).is_err());

        let root = TestDir::new("proc-census");
        let pid_root = root.0.join("41");
        fs::create_dir(&pid_root).unwrap();
        fs::write(pid_root.join("stat"), stat_line(41, 77)).unwrap();
        assert!(process_present_at(&root.0, identity).unwrap());
        assert!(!process_present_at(
            &root.0, ProcessIdentity { start_ticks: 78, ..identity }
        ).unwrap());
        fs::write(pid_root.join("stat"), b"malformed\n").unwrap();
        assert!(process_census_at(&root.0).is_err());
        fs::remove_file(pid_root.join("stat")).unwrap();
        assert!(process_present_at(&root.0, identity).is_err());
        fs::remove_dir(&pid_root).unwrap();
        assert!(!process_present_at(&root.0, identity).unwrap());
    }

    #[test]
    fn esrch_is_proc_churn_but_other_read_errors_remain_unsafe() {
        assert!(process_disappeared(&io::Error::from_raw_os_error(ESRCH)));
        assert!(process_disappeared(&io::Error::from(io::ErrorKind::NotFound)));
        assert!(!process_disappeared(&io::Error::from(io::ErrorKind::PermissionDenied)));
        assert!(!process_disappeared(&io::Error::from_raw_os_error(5)));
    }

    #[test]
    fn exited_orphan_in_another_group_is_reaped_before_worker_census() {
        let _subreaper = Subreaper::enable();
        let orphan = spawn_orphan("0.2");
        let deadline = Instant::now() + Duration::from_secs(2);
        while process_state(orphan.pid) != Some('Z') && Instant::now() < deadline {
            thread::sleep(POLL);
        }
        assert_eq!(process_state(orphan.pid), Some('Z'));
        assert!(process_present(orphan).unwrap());
        let clean = quiesce_untrusted_workers_with(&BTreeSet::new(), || {
            Ok(if process_present(orphan)? { BTreeSet::from([orphan]) } else { BTreeSet::new() })
        }).expect("post-reap census");
        assert!(clean);
        assert!(!process_present(orphan).unwrap());
    }

    #[test]
    fn live_orphan_in_another_group_is_detected_and_terminated() {
        let _subreaper = Subreaper::enable();
        let orphan = spawn_orphan("30");
        assert!(process_present(orphan).unwrap());
        let clean = quiesce_untrusted_workers_with(&BTreeSet::new(), || {
            Ok(BTreeSet::from([orphan]))
        }).expect("live worker census");
        assert!(!clean);
        assert!(!process_present(orphan).unwrap());
    }

    #[test]
    fn stop_absence_polling_waits_for_exit_but_refuses_a_live_process_at_deadline() {
        let short = Command::new("/usr/bin/sleep").arg("0.05")
            .spawn().expect("short child");
        let short_id = parse_process_stat(
            short.id(),
            &fs::read_to_string(format!("/proc/{}/stat", short.id())).unwrap(),
        ).unwrap();
        assert!(wait_processes_absent(
            &BTreeSet::from([short_id]), Duration::from_secs(1),
        ).unwrap());

        let mut long = Command::new("/usr/bin/sleep").arg("30")
            .spawn().expect("long child");
        let long_id = parse_process_stat(
            long.id(),
            &fs::read_to_string(format!("/proc/{}/stat", long.id())).unwrap(),
        ).unwrap();
        let started = Instant::now();
        assert!(!wait_processes_absent(
            &BTreeSet::from([long_id]), Duration::from_millis(80),
        ).unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(process_present(long_id).unwrap());
        long.kill().unwrap();
        // The absence poll may reap a direct child; ECHILD is expected then.
        let _ = long.wait();
    }

    #[test]
    fn protected_alias_census_retries_pid_disappearance() {
        let root = TestDir::new("alias-pid-disappearance");
        let process = root.0.join("7");
        assert!(matches!(
            alias_disappearance(
                &process,
                io::Error::from(io::ErrorKind::NotFound),
                "process inventory entry unavailable",
            ),
            CensusFailure::Churn,
        ));

        fs::create_dir(&process).unwrap();
        assert!(matches!(
            alias_disappearance(
                &process,
                io::Error::from(io::ErrorKind::NotFound),
                "process inventory entry unavailable",
            ),
            CensusFailure::Unsafe("process inventory entry unavailable"),
        ));
    }

    #[test]
    fn protected_alias_census_retries_fd_closure_but_not_ambiguous_symlinks() {
        let root = TestDir::new("alias-fd-disappearance");
        let descriptor = root.0.join("7/fd/9");
        assert!(matches!(
            alias_disappearance(
                &descriptor,
                io::Error::from(io::ErrorKind::NotFound),
                "descriptor identity unavailable",
            ),
            CensusFailure::Churn,
        ));

        fs::create_dir_all(descriptor.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("missing", &descriptor).unwrap();
        assert!(matches!(
            alias_disappearance(
                &descriptor,
                io::Error::from(io::ErrorKind::NotFound),
                "descriptor identity unavailable",
            ),
            CensusFailure::Unsafe("descriptor identity unavailable"),
        ));
        fs::remove_file(&descriptor).unwrap();
        assert!(matches!(
            alias_disappearance(
                &descriptor,
                io::Error::from(io::ErrorKind::PermissionDenied),
                "descriptor identity unavailable",
            ),
            CensusFailure::Unsafe("descriptor identity unavailable"),
        ));
    }

    #[test]
    fn protected_alias_census_requires_stable_success() {
        let aliases = vec![(7, 9)];
        let mut snapshots = VecDeque::from([
            Err(CensusFailure::Churn),
            Ok(aliases.clone()),
            Ok(aliases.clone()),
        ]);
        assert_eq!(
            stable_protected_aliases(|| snapshots.pop_front().expect("bounded snapshots"))
                .expect("stable alias census"),
            aliases,
        );
        assert!(snapshots.is_empty());

        let root = TestDir::new("alias-stable");
        let descriptors = root.0.join("7/fd");
        let protected = root.0.join("protected");
        fs::create_dir_all(&descriptors).unwrap();
        fs::create_dir(&protected).unwrap();
        std::os::unix::fs::symlink(&protected, descriptors.join("9")).unwrap();
        let metadata = fs::metadata(&protected).unwrap();
        let identity = ProtectedIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.permissions().mode() & 0o7777,
        };
        assert_eq!(protected_aliases_at(&root.0, identity).unwrap(), vec![(7, 9)]);
    }

    #[test]
    fn protected_alias_census_exhausts_persistent_instability() {
        let mut attempts = 0;
        let error = stable_protected_aliases(|| {
            attempts += 1;
            Ok(vec![(7, if attempts % 2 == 0 { 9 } else { 10 })])
        }).unwrap_err();
        assert_eq!(attempts, 6);
        assert_eq!(error, "protected alias census remained unstable");

        attempts = 0;
        assert!(stable_protected_aliases(|| {
            attempts += 1;
            Err(CensusFailure::Churn)
        }).is_err());
        assert_eq!(attempts, 6);
    }

    #[test]
    fn protected_alias_census_rejects_unsafe_or_malformed_entries() {
        let identity = ProtectedIdentity {
            device: 1, inode: 2, uid: 3, gid: 4, mode: 0o700,
        };

        let process_alias = TestDir::new("alias-process-symlink");
        let process_target = process_alias.0.join("target");
        fs::create_dir(&process_target).unwrap();
        std::os::unix::fs::symlink(&process_target, process_alias.0.join("7")).unwrap();
        assert!(matches!(
            protected_aliases_once(&process_alias.0, identity),
            Err(CensusFailure::Unsafe("unsafe process inventory entry")),
        ));

        let missing_descriptors = TestDir::new("alias-missing-fd");
        fs::create_dir(missing_descriptors.0.join("7")).unwrap();
        assert!(matches!(
            protected_aliases_once(&missing_descriptors.0, identity),
            Err(CensusFailure::Unsafe("descriptor inventory unavailable")),
        ));

        let descriptor_alias = TestDir::new("alias-fd-symlink");
        fs::create_dir(descriptor_alias.0.join("7")).unwrap();
        fs::create_dir(descriptor_alias.0.join("target")).unwrap();
        std::os::unix::fs::symlink(
            descriptor_alias.0.join("target"),
            descriptor_alias.0.join("7/fd"),
        ).unwrap();
        assert!(matches!(
            protected_aliases_once(&descriptor_alias.0, identity),
            Err(CensusFailure::Unsafe("unsafe descriptor inventory")),
        ));

        let malformed = TestDir::new("alias-malformed-fd");
        fs::create_dir_all(malformed.0.join("7/fd")).unwrap();
        std::os::unix::fs::symlink("missing", malformed.0.join("7/fd/not-a-fd")).unwrap();
        assert!(matches!(
            protected_aliases_once(&malformed.0, identity),
            Err(CensusFailure::Unsafe("invalid descriptor inventory entry")),
        ));

        let ambiguous = TestDir::new("alias-ambiguous-fd");
        fs::create_dir_all(ambiguous.0.join("7/fd")).unwrap();
        std::os::unix::fs::symlink("missing", ambiguous.0.join("7/fd/9")).unwrap();
        assert!(matches!(
            protected_aliases_once(&ambiguous.0, identity),
            Err(CensusFailure::Unsafe("descriptor identity unavailable")),
        ));

        let mut attempts = 0;
        assert_eq!(
            stable_protected_aliases(|| {
                attempts += 1;
                Err(CensusFailure::Unsafe("descriptor inventory unreadable"))
            }).unwrap_err(),
            "descriptor inventory unreadable",
        );
        assert_eq!(attempts, 1);
    }

    #[test]
    fn state_secret_scan_fails_closed() {
        let state = TestDir::new("state-scan");
        let capability = DemoCapability {
            expires: 4_102_444_801,
            token: [0x5a; 16],
            socket: b"/tmp/scourge-demo-secret/stop.sock".to_vec(),
        };
        let needles = capability_needles(&capability);
        fs::write(state.0.join("authority.json"), b"commitment-only").unwrap();
        assert!(!tree_contains(&state.0, &needles).unwrap());
        fs::write(state.0.join("leaked.json"), &capability.socket).unwrap();
        assert!(tree_contains(&state.0, &needles).unwrap());
        fs::remove_file(state.0.join("leaked.json")).unwrap();
        std::os::unix::fs::symlink("authority.json", state.0.join("alias.json")).unwrap();
        assert!(tree_contains(&state.0, &needles).is_err());
    }

    #[test]
    fn every_post_start_census_error_runs_recovery_before_return() {
        let mut recovered = false;
        let result: Result<(), String> = recover_after_started(
            Err("pre-Codex census failed".into()),
            || recovered = true,
        );
        assert!(result.is_err());
        assert!(recovered);

        let mut unnecessary = false;
        assert_eq!(
            recover_after_started(Ok(7_u8), || unnecessary = true).unwrap(),
            7,
        );
        assert!(!unnecessary);
    }

    #[test]
    fn timeout_tracks_direct_child_sigkill_and_group_quiescence() {
        STOP.store(false, Ordering::SeqCst);
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("trap '' TERM; printf 'ready\\n'; while :; do sleep 60; done")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command.process_group(0);
        let mut child = command.spawn().expect("spawn TERM-ignoring direct child");
        let group = child.id() as i32;
        let mut ready = String::new();
        BufReader::new(child.stdout.take().expect("child stdout"))
            .read_line(&mut ready)
            .expect("read child readiness");
        assert_eq!(ready, "ready\n");

        let outcome = wait_child_with_limits(
            &mut child,
            Duration::from_millis(40),
            Duration::from_millis(40),
        ).expect("wait for bounded timeout");
        assert!(outcome.timed_out);
        assert!(outcome.sigkill_escalated);
        assert_eq!(outcome.status.signal(), Some(SIGKILL));
        let (quiescent, later_escalation) = quiesce_group(group);
        assert!(quiescent);
        assert!(!later_escalation);
        STOP.store(false, Ordering::SeqCst);
    }
}
