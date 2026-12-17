//! Read-only inspection of coordination metadata. Recovery can decode the
//! exact stored request identity alongside the run, steps and audit history.

use std::{
    cell::OnceCell,
    fmt::Write as _,
    fs::{self, File},
    os::unix::{ffi::OsStrExt, fs::FileExt},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, config::DbConfig, ffi, params};

use super::checks::{self, CheckView};
use super::{
    BUSY_TIMEOUT, REQUEST_ACCEPT, RequestScope, Result, RunAcceptance, StoreError,
    VERIFY_REQUEST_ACCEPT, acceptance, check_workspace, exists, initialization_lock, json_value,
    run_metadata_revision, schema_version, stored_request, tag, tag_value, unsigned,
};
use crate::{
    canonical::Sha256Digest,
    domain::{
        LeadEvent, LeadEventKind, LeadOrigin, LeadRevision, VerificationIndex, derive_effects,
    },
    evidence::CaptureHandle,
    ids::{ArtifactId, EngagementId, LeadId, RequestKey, RunId, VerificationId, WireText},
    request::NormalizedInput,
    wire::{Artifact, Cleanup, Completeness, Effect, RunState, RunSummary, Timestamp},
};

const REQUEST_KEYS_SCHEMA_VERSION: usize = 3;
const RUN_EXPERIMENT_SCHEMA_VERSION: usize = 9;
const RUN_RECOVERY_SCHEMA_VERSION: usize = 15;
const RECOVERY_QUERY_SCHEMA_VERSION: usize = 19;
/// The first schema that records a run as linked records (migration 20).
const LINKED_RECORDS_SCHEMA_VERSION: usize = 20;

pub struct ReadStore {
    /// The WAL connection, opened once the store has its sidecars. A store an
    /// outside SQLite client closed cleanly is read without one.
    db: OnceCell<Connection>,
    path: PathBuf,
}

impl ReadStore {
    /// Open an existing operator-selected database without creating or migrating it.
    /// The Unix VFS may take WAL locks but may not create or write shared
    /// memory. A store that a crash left needing SQLite's own recovery (a lone
    /// `-wal`, an `-shm` of invalid size, a hot rollback journal) is recovered
    /// first, by [`recover_files`], under the exclusive initialization lock
    /// every reader and writer takes; no reader sees it half recovered.
    pub fn open(path: &Path) -> Result<Self> {
        recover_files(path)?;
        let _opening =
            initialization_lock(path, rustix::fs::FlockOperation::NonBlockingLockShared)?;
        let db = OnceCell::new();
        if validate_files(path)? == Family::Shared {
            let _ = db.set(connect(path, "readonly_shm=1")?);
        }
        Ok(Self {
            db,
            path: path.to_owned(),
        })
    }

    pub(crate) fn verify_workspace(&self, workspace_id: &str) -> Result<()> {
        self.snapshot(|snapshot| check_workspace(snapshot.db, workspace_id))
    }

    /// Verify the demo engagement's seed (exactly one row and revision for it;
    /// engagements the operator added later are left alone) used by an idempotent demo
    /// publication. A named SQLite file is not adopted on owner metadata alone.
    pub(crate) fn verify_demo_seed(
        &self,
        workspace_id: &str,
        engagement: &EngagementId,
        artifact: &Artifact,
        pass: &Sha256Digest,
    ) -> Result<()> {
        self.snapshot(|snapshot| {
            check_workspace(snapshot.db, workspace_id)?;
            let present: i64 = snapshot.db.query_row(
                "SELECT count(*) FROM engagements WHERE id=?1",
                [engagement.as_str()],
                |row| row.get(0),
            )?;
            // An engagement the operator added later carries a manifest
            // revision; a bare row has no provenance and is not adopted.
            let unmanifested: i64 = snapshot.db.query_row(
                "SELECT count(*) FROM engagements WHERE NOT EXISTS \
                 (SELECT 1 FROM engagement_revisions WHERE engagement_id=engagements.id)",
                [],
                |row| row.get(0),
            )?;
            let revisions: i64 = snapshot.db.query_row(
                "SELECT count(*) FROM engagement_revisions WHERE engagement_id=?1",
                [engagement.as_str()],
                |row| row.get(0),
            )?;
            let seed: Option<(i64, String, String, String)> = snapshot
                .db
                .query_row(
                    "SELECT revision, manifest_artifact_id, manifest_digest, pass_digest \
                     FROM engagement_revisions WHERE engagement_id=?1",
                    [engagement.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let expected = (
                1,
                artifact.artifact_id.as_str(),
                artifact.digest.as_str(),
                pass.as_str(),
            );
            if present != 1
                || unmanifested != 0
                || revisions != 1
                || seed.as_ref().map(|(revision, id, digest, pass)| {
                    (*revision, id.as_str(), digest.as_str(), pass.as_str())
                }) != Some(expected)
            {
                return Err(StoreError::Conflict);
            }
            Ok(())
        })
    }

    /// Read an accepted run and its recovery metadata in one SQLite snapshot.
    pub fn recover(
        &self,
        scope: &RequestScope,
        selector: RecoverySelector<'_>,
    ) -> Result<RunRecovery> {
        self.snapshot(|snapshot| snapshot.recover(scope, selector))
    }

    /// All lookups in the callback see one deferred SQLite read transaction.
    /// The transaction ends before the response is rendered or written.
    ///
    /// # Readers and the initialization lock
    ///
    /// The shared initialization lock is held while the file family is
    /// checked, the connection is opened and the read transaction begins:
    /// that is the window in which a writer's setup (switch to WAL, creation
    /// and initialization of the sidecars) or [`recover_files`] could change
    /// what the reader opens. For a `Family::Shared` store it is released
    /// once the transaction has its first read, before `inspect` runs, so a
    /// reader inside a snapshot never refuses a writer. From then on SQLite
    /// itself keeps the view and the files:
    ///
    /// - The read transaction holds a WAL read mark (or, when no writer has
    ///   the `-shm` mapped and this `readonly_shm` connection reads from a
    ///   private copy of the index, read mark 0). A commit appends frames
    ///   past the snapshot; a checkpoint backfills only frames no reader
    ///   still needs and cannot restart the log over them, and nothing can
    ///   backfill at all while read mark 0 is held.
    /// - Every open connection to a WAL-mode file, this one included, holds
    ///   a SHARED lock on the main file until it closes. A closing
    ///   connection checkpoints, truncates or deletes the sidecars only
    ///   after it takes the EXCLUSIVE lock (and then ignores read marks), so
    ///   no writer, recovery connection or outside `sqlite3` client can do
    ///   so under this reader. That lock is a POSIX lock, which closing any
    ///   descriptor of the main file in this process would release, so this
    ///   process opens the main file only through [`MAIN_FILES`]
    ///   ([`with_main_file`], [`main_file_at`]) and never closes it.
    ///   Scourge writers also persist the WAL (`PersistWal`), and no Scourge
    ///   path checkpoints an installed store explicitly (only
    ///   `checkpoint_new_file`, on a staged file no reader can open).
    ///   Writers also set `journal_size_limit` ([`WAL_SIZE_LIMIT`]). SQLite
    ///   then truncates the `-wal` file in two places only: when a writer
    ///   restarts the log (every frame backfilled, no read mark held, so no
    ///   reader's snapshot needs any frame), and when the last connection
    ///   closes (under the EXCLUSIVE lock above, after its checkpoint, to
    ///   zero length; the empty log persists and readers accept it). It
    ///   never truncates while a reader holds a read mark.
    /// - A switch out of WAL mode needs the EXCLUSIVE lock too.
    pub fn snapshot<T>(&self, inspect: impl FnOnce(Snapshot<'_>) -> Result<T>) -> Result<T> {
        let deadline = Instant::now() + BUSY_TIMEOUT;
        loop {
            recover_files(&self.path)?;
            let opening = initialization_lock(
                &self.path,
                rustix::fs::FlockOperation::NonBlockingLockShared,
            )?;
            let family = validate_files(&self.path)?;
            let checkpointed;
            let db = match family {
                Family::Shared => match self.db.get() {
                    Some(db) => db,
                    None => {
                        let _ = self.db.set(connect(&self.path, "readonly_shm=1")?);
                        self.db.get().expect("connection was just set")
                    }
                },
                Family::Held => {
                    // A connection that is still open keeps its WAL. Without
                    // the sidecars on disk, its committed pages are invisible.
                    drop(opening);
                    if Instant::now() >= deadline {
                        return Err(refuse(
                            &self.path,
                            "its -wal and -shm files are missing while another SQLite \
                             connection still holds it open, so committed changes may exist \
                             only in that connection's write-ahead log; close the other \
                             program, then retry",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Family::Checkpointed(_) => {
                    checkpointed = connect(&self.path, "immutable=1")?;
                    &checkpointed
                }
            };
            // The immutable read takes no SQLite locks. Any writer that
            // touched the main file during it changes its identity stamp.
            let moved = || match family {
                Family::Checkpointed(stamp) => Stamp::of(&self.path).ok() != Some(stamp),
                Family::Shared | Family::Held => false,
            };
            match begin_snapshot(db) {
                Ok((snapshot, schema_version)) => {
                    // SQLite's own locks now hold this read transaction's view
                    // (see "Readers and the initialization lock" above), so
                    // writers may open, commit and close during `inspect`. The
                    // immutable read of a checkpointed file has no SQLite lock
                    // and keeps the initialization lock to the end.
                    if family == Family::Shared {
                        drop(opening);
                    }
                    let result = inspect(Snapshot {
                        db: &snapshot,
                        schema_version,
                    });
                    return if moved() {
                        Err(StoreError::Busy)
                    } else {
                        result
                    };
                }
                Err(error) if retryable_snapshot_error(&error) || moved() => {
                    drop(opening);
                    if Instant::now() >= deadline {
                        return Err(StoreError::Busy);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Whether the main file's header says rollback journal mode (file format
/// versions 1 and 1) rather than WAL (2 and 2). Reads through the retained
/// descriptor, so no lock this process holds is dropped.
fn rollback_mode(path: &Path) -> Result<bool> {
    with_main_file(path, |file| {
        let mut format = [0_u8; 2];
        file.read_exact_at(&mut format, 18)
            .map_err(|_| StoreError::Schema)?;
        Ok(format == [1, 1])
    })
}

/// Whether the index in the `-shm` file was ever initialized. A file of the
/// right size that is still zero (a crash after SQLite extended it) cannot be
/// read by a client that may not write shared memory. The first word of the
/// index header is its version and the `isInit` flag is the byte at offset 12.
fn shm_initialized(path: &Path) -> Result<bool> {
    let (shm_path, _) = sidecar(path, "-shm")?;
    with_main_file(&shm_path, |file| {
        let mut flag = [0_u8; 1];
        file.read_exact_at(&mut flag, 12)
            .map_err(|_| refuse(path, "its -shm file could not be read"))?;
        Ok(flag[0] != 0)
    })
}

/// Whether the file family is one a crash left for SQLite to recover: the
/// `-wal` without its `-shm`, an `-shm` of invalid size beside a `-wal`, a
/// rollback journal with content (hot, unless its transaction finished), or a
/// `-wal` beside a main file in rollback mode (the leftover of a switch to WAL
/// that was rolled back, or never finished).
fn needs_recovery(path: &Path) -> Result<bool> {
    const SHM_PAGE: u64 = 32 * 1024;
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return Ok(false);
    }
    let (_, wal) = sidecar(path, "-wal")?;
    let (_, shm) = sidecar(path, "-shm")?;
    let (_, journal) = sidecar(path, "-journal")?;
    if journal.is_some_and(|journal| journal.len() != 0) {
        return Ok(true);
    }
    match (wal, shm) {
        (Some(_), None) => Ok(true),
        (Some(_), Some(shm)) if shm.len() < SHM_PAGE || !shm.len().is_multiple_of(SHM_PAGE) => {
            Ok(true)
        }
        (Some(_), Some(_)) => Ok(rollback_mode(path)? || !shm_initialized(path)?),
        _ => Ok(false),
    }
}

/// Let SQLite recover a store a crash interrupted, before any read. The
/// recovery is SQLite's own (replay the log, rebuild the index, roll back a
/// hot journal) on a writable connection that never creates the file, taken
/// under the exclusive initialization lock, so a concurrent Scourge reader or
/// writer waits until the files are whole. Only a file that starts with the
/// SQLite header is opened. A rolled-back switch to WAL can leave a log of
/// just its header beside a rollback-mode file; it holds no commit, SQLite
/// would not read it, and it is removed with its index.
fn recover_files(path: &Path) -> Result<()> {
    if !needs_recovery(path)? {
        return Ok(());
    }
    let _exclusive =
        initialization_lock(path, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    // Another process may have recovered while this one waited.
    if !needs_recovery(path)? {
        return Ok(());
    }
    let not_sqlite = || refuse(path, "it does not start with a SQLite header");
    let mut header = [0_u8; 16];
    with_main_file(path, |file| {
        file.read_exact_at(&mut header, 0).map_err(|_| not_sqlite())
    })?;
    if &header != b"SQLite format 3\0" {
        return Err(not_sqlite());
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(BUSY_TIMEOUT)?;
    db.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
        row.get::<_, i64>(0)
    })?;
    // The last connection to close checkpoints the log and removes both
    // sidecars; a reader then reads the main file alone (`Family::Checkpointed`)
    // and the next writer recreates them. A log with no frame is no state a
    // read-only client can open.
    drop(db);
    let (wal_path, wal) = sidecar(path, "-wal")?;
    if let Some(wal) = wal
        && rollback_mode(path)?
    {
        if wal.len() > 32 {
            return Err(refuse(
                path,
                "it is in rollback journal mode but has a write-ahead log with content",
            ));
        }
        let (shm_path, _) = sidecar(path, "-shm")?;
        for stale in [wal_path, shm_path] {
            match fs::remove_file(stale) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(refuse(
                        path,
                        "its stale write-ahead log could not be removed",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn connect(path: &Path, mode: &str) -> Result<Connection> {
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes().iter().copied() {
        if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("write to string");
        }
    }
    uri.push('?');
    uri.push_str(mode);
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.busy_timeout(Duration::ZERO)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY")?;
    Ok(db)
}

fn begin_snapshot(db: &Connection) -> Result<(rusqlite::Transaction<'_>, usize)> {
    let transaction = db.unchecked_transaction()?;
    let version = schema_version(&transaction)?;
    if version == 0 {
        return Err(StoreError::Schema);
    }
    Ok((transaction, version))
}

fn retryable_snapshot_error(error: &StoreError) -> bool {
    match error {
        StoreError::Busy => true,
        StoreError::Database(rusqlite::Error::SqliteFailure(error, _)) => matches!(
            error.extended_code,
            ffi::SQLITE_READONLY_RECOVERY
                | ffi::SQLITE_READONLY_CANTLOCK
                | ffi::SQLITE_READONLY_CANTINIT
                | ffi::SQLITE_PROTOCOL
        ),
        _ => false,
    }
}

#[cfg(test)]
#[test]
fn only_documented_contention_is_retryable() {
    let error =
        |code| StoreError::from(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
    assert_eq!(ffi::SQLITE_READONLY_RECOVERY, 264);
    for code in [
        ffi::SQLITE_READONLY_RECOVERY,
        ffi::SQLITE_READONLY_CANTINIT,
        ffi::SQLITE_READONLY_CANTLOCK,
        ffi::SQLITE_PROTOCOL,
        ffi::SQLITE_BUSY_RECOVERY,
    ] {
        assert!(retryable_snapshot_error(&error(code)));
    }
    for code in [
        ffi::SQLITE_READONLY,
        ffi::SQLITE_CANTOPEN,
        ffi::SQLITE_CORRUPT,
        ffi::SQLITE_NOTADB,
        ffi::SQLITE_IOERR_SHORT_READ,
    ] {
        assert!(!retryable_snapshot_error(&error(code)));
    }
}

fn refuse(path: &Path, problem: &'static str) -> StoreError {
    StoreError::Files {
        path: path.to_owned(),
        problem,
    }
}

fn read_regular(path: &Path) -> Option<File> {
    use rustix::fs::{Mode, OFlags, open};

    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?,
    );
    file.metadata()
        .is_ok_and(|metadata| metadata.is_file())
        .then_some(file)
}

fn sidecar(path: &Path, suffix: &str) -> Result<(PathBuf, Option<fs::Metadata>)> {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    let sidecar = PathBuf::from(name);
    let metadata = match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.is_file() => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        _ => return Err(refuse(path, "its -wal or -shm file is not a regular file")),
    };
    Ok((sidecar, metadata))
}

/// How a reader may open the store's file family.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    /// SQLite's own locks and WAL index govern the read.
    Shared,
    /// A WAL-mode main file with neither sidecar. SQLite removes the WAL only
    /// as the last connection closes, after a complete checkpoint and while it
    /// holds the exclusive lock, so the main file alone is the whole store. A
    /// Scourge connection persists its WAL and never leaves this state.
    Checkpointed(Stamp),
    /// Neither sidecar exists, yet a SQLite connection holds or awaits a lock
    /// on the main file. An open connection keeps its WAL, so its committed
    /// pages may be missing from the main file.
    Held,
}

/// The main file's identity and last change, to detect a concurrent writer.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp([u64; 3], [i64; 4]);

impl Stamp {
    fn of(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path)?;
        Ok(Self(
            [meta.dev(), meta.ino(), meta.size()],
            [
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
            ],
        ))
    }
}

fn validate_files(path: &Path) -> Result<Family> {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return Err(refuse(path, "it is missing or is not a regular file"));
    }
    let (wal_path, wal) = sidecar(path, "-wal")?;
    let (_, shm) = sidecar(path, "-shm")?;
    match (wal, shm) {
        (None, None) => {
            let stamp = Stamp::of(path).map_err(|_| refuse(path, "it could not be inspected"))?;
            let format = with_main_file(path, |file| {
                if sqlite_holds(path, file)? {
                    return Ok(None);
                }
                let mut format = [0_u8; 2];
                file.read_exact_at(&mut format, 18)
                    .map_err(|_| StoreError::Schema)?;
                Ok(Some(format))
            })?;
            let Some(format) = format else {
                return Ok(Family::Held);
            };
            // A WAL-mode header is never read through SQLite's WAL code
            // here: a read-only connection would create the missing sidecars.
            if format.contains(&2) {
                return Ok(Family::Checkpointed(stamp));
            }
        }
        (Some(wal), Some(shm)) => {
            const SHM_PAGE: u64 = 32 * 1024;
            if shm.len() < SHM_PAGE || !shm.len().is_multiple_of(SHM_PAGE) {
                return Err(refuse(path, "its -shm file has an invalid size"));
            }
            if wal.len() != 0 {
                validate_wal_header(path, &wal_path)?;
            }
        }
        // SQLite deletes the -shm file before the WAL when it closes, so a
        // lone WAL is a close or crash that SQLite can still recover.
        (Some(_), None) => {
            return Err(refuse(
                path,
                "its -shm file is missing while its -wal file remains; open the store once \
                 with the sqlite3 command so SQLite recovers its write-ahead log, then retry",
            ));
        }
        // No clean close leaves the index without its log.
        (None, Some(_)) => {
            return Err(refuse(
                path,
                "its -wal file is missing while its -shm file remains, so committed changes \
                 may have been lost with it; restore the -wal file from a backup",
            ));
        }
    }
    Ok(Family::Shared)
}

/// Descriptors for main store files that this process never closes. Closing
/// any descriptor for a file releases every POSIX lock this process holds on
/// it, including the locks of SQLite connections, so the lock probe and the
/// header read share one descriptor per file for the process lifetime. An
/// open descriptor also keeps its inode, so a key is never reused.
static MAIN_FILES: Mutex<Vec<((u64, u64), File)>> = Mutex::new(Vec::new());

/// Run `use_file` on this process's retained descriptor for the main file
/// that `path` names now, after its (device, inode) identity matches.
fn with_main_file<T>(path: &Path, use_file: impl FnOnce(&File) -> Result<T>) -> Result<T> {
    use std::os::unix::fs::MetadataExt;

    let inspect = || refuse(path, "it could not be opened for inspection");
    let named = fs::symlink_metadata(path).map_err(|_| inspect())?;
    let key = (named.dev(), named.ino());
    let mut files = MAIN_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, file)) = files.iter().find(|(held, _)| *held == key) {
        return use_file(file);
    }
    let file = read_regular(path).ok_or_else(inspect)?;
    let opened = file.metadata().map_err(|_| inspect())?;
    let identity = (opened.dev(), opened.ino());
    // Keep a descriptor even when the name moved after the stat above.
    files.push((identity, file));
    if identity != key {
        return Err(StoreError::Busy);
    }
    use_file(&files.last().expect("descriptor was just retained").1)
}

/// Open `name` in `dir` (without following a symlink) as a main store file
/// through the descriptor this process keeps for it in [`MAIN_FILES`], and
/// return that descriptor's status. A caller that opened and closed its own
/// descriptor would release this process's SQLite locks on the file,
/// including the SHARED lock that keeps a closing connection elsewhere from
/// checkpointing under an open read transaction.
pub(crate) fn main_file_at(dir: &File, name: &str) -> std::io::Result<rustix::fs::Stat> {
    use rustix::fs::{AtFlags, Mode, OFlags, Stat, fstat, openat, statat};

    #[allow(clippy::unnecessary_cast)] // the field types vary by target
    let key = |stat: &Stat| (stat.st_dev as u64, stat.st_ino as u64);
    let named = key(&statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?);
    let mut files = MAIN_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, file)) = files.iter().find(|(held, _)| *held == named) {
        return Ok(fstat(file)?);
    }
    let file = File::from(openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let opened = fstat(&file)?;
    // Keep a descriptor even when the name moved after the stat above.
    files.push((key(&opened), file));
    Ok(opened)
}

/// Report whether any connection holds or awaits a lock in SQLite's lock
/// region of the main file: bytes [PENDING_BYTE, PENDING_BYTE + 512) for
/// pending, reserved and shared locks. A connection in WAL mode keeps its
/// shared lock until it closes. One F_OFD_GETLK query asks the kernel
/// atomically. An open-file-description probe conflicts with the POSIX
/// locks of every process, this one included, in any PID namespace.
#[cfg(target_os = "linux")]
fn sqlite_holds(path: &Path, file: &File) -> Result<bool> {
    use std::os::fd::AsRawFd;

    const PENDING_BYTE: libc::off_t = 0x4000_0000;
    // SAFETY: flock is a plain C struct of integers, valid when zeroed.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    lock.l_start = PENDING_BYTE;
    lock.l_len = 512;
    // SAFETY: the retained descriptor stays open for the call, and
    // F_OFD_GETLK only writes the flock passed by exclusive reference.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &raw mut lock) } != 0 {
        return Err(refuse(path, "its SQLite locks could not be inspected"));
    }
    Ok(i32::from(lock.l_type) != libc::F_UNLCK)
}

/// Without open-file-description locks, an open connection cannot be ruled
/// out, so a store without sidecars is refused.
#[cfg(not(target_os = "linux"))]
fn sqlite_holds(path: &Path, _: &File) -> Result<bool> {
    Err(refuse(
        path,
        "its -wal and -shm files are missing, and this platform cannot check for \
         another SQLite connection",
    ))
}

fn validate_wal_header(store: &Path, path: &Path) -> Result<()> {
    let invalid = || {
        refuse(
            store,
            "its -wal file does not start with a valid SQLite WAL header",
        )
    };
    let mut header = [0_u8; 32];
    read_regular(path)
        .ok_or_else(invalid)?
        .read_exact_at(&mut header, 0)
        .map_err(|_| invalid())?;
    let word = |index| u32::from_be_bytes(header[index..index + 4].try_into().expect("WAL word"));
    let magic = word(0);
    let page = word(8);
    if !matches!(magic, 0x377f0682 | 0x377f0683)
        || word(4) != 3_007_000
        || !page.is_power_of_two()
        || !(512..=65536).contains(&page)
    {
        return Err(invalid());
    }
    let checksum_word = |bytes: &[u8]| {
        let bytes = bytes.try_into().expect("four checksum bytes");
        if magic & 1 == 0 {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    let mut s0 = 0_u32;
    let mut s1 = 0_u32;
    for pair in header[..24].as_chunks::<8>().0 {
        s0 = s0.wrapping_add(checksum_word(&pair[..4])).wrapping_add(s1);
        s1 = s1.wrapping_add(checksum_word(&pair[4..])).wrapping_add(s0);
    }
    if (s0, s1) != (word(24), word(28)) {
        return Err(invalid());
    }
    Ok(())
}

/// Where a run's effects are established, by the command that accepted it.
enum Provenance<'a> {
    /// Verify records steps and a capture handle. Untrusted evidence
    /// establishes nothing, so its effects are unknown.
    ///
    /// `refused` is a durably recorded refusal before the run's first step
    /// intent (§7.5): nothing could have been sent, so the untrusted
    /// evidence is simply absent and the effects are what the steps derive.
    Steps { trusted: bool, refused: bool },
    /// `engagement check` records no steps and no capture handle by
    /// contract. Its effects are the settled `runs.effects`, and only once
    /// the check is finalized and every plant's cleanup obligation reached a
    /// terminal outcome; a running check, or one killed between a plant and
    /// its remove, is unknown.
    Check {
        state: RunState,
        obligations: &'a [super::CleanupObligation],
    },
}

/// The one per-command rule every reader applies (`list`, `show`, `run
/// show`, status and `next`) over effects already derived from the steps.
fn established_effects(provenance: Provenance<'_>, known: Effect) -> Effect {
    use crate::domain::CleanupObjectOutcome as Outcome;
    match provenance {
        Provenance::Steps { trusted: true, .. } | Provenance::Steps { refused: true, .. } => known,
        Provenance::Steps { trusted: false, .. } => Effect::Unknown,
        Provenance::Check { state, obligations } => {
            let pending = obligations.iter().any(|obligation| {
                matches!(
                    obligation.outcome,
                    Outcome::Owed | Outcome::InFlight | Outcome::Unknown
                )
            });
            if state != RunState::Finalized || pending {
                Effect::Unknown
            } else {
                known
            }
        }
    }
}

pub struct Snapshot<'a> {
    db: &'a Connection,
    schema_version: usize,
}

#[cfg(test)]
impl Snapshot<'_> {
    pub(super) fn db(&self) -> &Connection {
        self.db
    }
}

impl Snapshot<'_> {
    /// Every object the engagement's verify runs hold or held for a verified
    /// lead's reproduction (bn-23m6). Empty in a store from before the hold.
    pub fn held_reproductions(
        &self,
        engagement: &EngagementId,
    ) -> Result<Vec<super::HeldReproduction>> {
        super::held::held_rows(self.db, None, Some(engagement), self.schema_version)
    }
}

/// Select a durable acceptance by exact run ID or request key.
#[derive(Debug, Clone, Copy)]
pub enum RecoverySelector<'a> {
    Run(&'a RunId),
    RequestKey(&'a RequestKey),
}

/// Local recovery data for one accepted run in one snapshot.
#[derive(Debug, PartialEq, Eq)]
pub struct RunRecovery {
    pub acceptance: RunAcceptance,
    pub input: NormalizedInput,
    pub experiment_artifact_id: Option<ArtifactId>,
    /// The service-issued Investigation capture for this exact accepted run.
    /// Older runs legitimately have no retained handle.
    pub capture_handle: Option<CaptureHandle>,
    /// True only for post-v14 production capture/step provenance.
    pub trusted_evidence: bool,
    /// A refusal before the first step intent was durably recorded and no
    /// step exists since: the run provably sent nothing (§7.5).
    pub refused_before_dispatch: bool,
    /// Latest revision of the run metadata used for a run compare-and-set.
    pub run_revision: u64,
    /// Store revision visible to this read transaction.
    pub store_revision: u64,
    /// Run-subject audit events in revision order.
    pub audit: Vec<RunAuditEvent>,
    /// Every object the run may own, verify's and `engagement check`'s,
    /// with its ownership and cleanup outcome (INV-19).
    pub cleanup: Vec<super::CleanupObligation>,
    /// What `run reconcile` read from the instrument and did with the
    /// capture when it first reconciled this interrupted run (§7.5).
    pub recovery_query: Option<super::RecoveryQuery>,
    /// The records the run was published as, in part order: none before
    /// publication, one for a run of one record, one per part for a linked
    /// run (record-round-limit.md).
    pub records: Vec<RunRecord>,
    /// The operator's disposition of this run (plan §7.5), if recorded. It
    /// changes no derived effect: a disposed run's effects stay unknown.
    pub disposition: Option<super::RunDisposition>,
    /// Why the run's acquisition failed after it was accepted, if a verifier
    /// recorded it (bn-1hxx).
    pub acquisition_failure: Option<super::RunAcquisitionFailure>,
}

impl RunRecovery {
    pub fn established_effects(&self) -> Effect {
        // A check and a release record no verifier steps: their effects stand
        // once they are finalized with no pending obligation.
        let provenance = if matches!(
            self.input.command(),
            super::ENGAGEMENT_CHECK_COMMAND | super::RELEASE_COMMAND
        ) {
            Provenance::Check {
                state: self.acceptance.run.state,
                obligations: &self.cleanup,
            }
        } else {
            Provenance::Steps {
                trusted: self.trusted_evidence,
                refused: self.refused_before_dispatch,
            }
        };
        established_effects(provenance, self.acceptance.run.known_effects())
    }

    /// Whether this run's target effects are not established.
    pub fn unresolved(&self) -> bool {
        (!self.trusted_evidence && !self.refused_before_dispatch) || self.has_unresolved_dispatch()
    }

    /// An intent without a durable outcome leaves dispatch unresolved even
    /// when the parent run still records no effect.
    pub fn has_unresolved_dispatch(&self) -> bool {
        let run = &self.acceptance.run;
        run.effects == Effect::Unknown
            || run
                .steps
                .iter()
                .any(|step| matches!(step.effects, None | Some(Effect::Unknown)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct RunAuditEvent {
    pub revision: u64,
    pub operation: WireText,
    pub recorded_at: Timestamp,
}

impl<'a> Snapshot<'a> {
    /// Resolve the selector inside the engagement and workspace binding
    /// before decoding any stored request. An absent or ambiguous acceptance
    /// yields the same result as a foreign one.
    pub fn recover(
        &self,
        scope: &RequestScope,
        selector: RecoverySelector<'_>,
    ) -> Result<RunRecovery> {
        if self.schema_version < REQUEST_KEYS_SCHEMA_VERSION {
            return Err(StoreError::SelectorNotFound);
        }
        let (selector, value) = match selector {
            RecoverySelector::Run(id) => ("q.run_id", id.as_str()),
            RecoverySelector::RequestKey(key) => ("q.key", key.as_str()),
        };
        // The v3 schema can associate several request keys with one run, even
        // across bindings. Require the unique, reciprocal association.
        let key: String = self.db.query_row(&format!(
            "SELECT q.key FROM request_keys q
             JOIN runs r ON r.id=q.run_id AND r.engagement_id=q.engagement_id AND r.request_key=q.key
             WHERE q.engagement_id=?1 AND q.binding=?2 AND {selector}=?3
                AND NOT EXISTS (SELECT 1 FROM request_keys other WHERE other.run_id=q.run_id AND other.key<>q.key)"
        ), (scope.engagement.as_str(), scope.binding.as_str(), value), |row| row.get(0))
        .optional()?
        .ok_or(StoreError::SelectorNotFound)?;
        let key = key.parse().map_err(|_| StoreError::Integrity)?;
        let stored = stored_request(self.db, &key)?.ok_or(StoreError::Integrity)?;
        let input = stored.verify()?;
        let acceptance = acceptance(self.db, &key, &stored)?;
        let run_id = &acceptance.run.id;
        let (run_revision, _) =
            run_metadata_revision(self.db, run_id)?.ok_or(StoreError::Integrity)?;
        let store_revision = unsigned(self.db.query_row(
            "SELECT revision FROM store_revision WHERE singleton=1",
            [],
            |row| row.get(0),
        )?)?;
        let experiment_artifact_id = if self.schema_version < RUN_EXPERIMENT_SCHEMA_VERSION {
            None
        } else {
            self.db
                .query_row(
                    "SELECT experiment_artifact_id FROM runs WHERE id=?",
                    [run_id.as_str()],
                    |row| row.get::<_, Option<String>>(0),
                )?
                .map(|id| id.parse().map_err(|_| StoreError::Decode))
                .transpose()?
        };
        let (capture_handle, trusted_evidence) =
            if self.schema_version < RUN_RECOVERY_SCHEMA_VERSION {
                (None, false)
            } else {
                let (handle, trusted): (Option<String>, bool) = self.db.query_row(
                    "SELECT capture_handle, trusted_evidence FROM run_recovery
                     WHERE run_id=?1 AND request_key=?2",
                    params![run_id.as_str(), key.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let handle = if trusted {
                    handle
                        .map(|handle| handle.parse().map_err(|_| StoreError::Integrity))
                        .transpose()?
                } else {
                    None
                };
                (handle, trusted)
            };
        let mut audit = self.db.prepare(
            "SELECT revision, CASE operation WHEN ?3 THEN ?2 ELSE operation END, recorded_at
             FROM audit_events
             WHERE subject=?1 AND (operation IN (?2, ?3) OR operation GLOB 'run.*')
             ORDER BY revision",
        )?;
        let audit = audit
            .query_map(
                params![run_id.as_str(), REQUEST_ACCEPT, VERIFY_REQUEST_ACCEPT],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )?
            .map(|row| {
                let (revision, operation, recorded_at) = row?;
                Ok(RunAuditEvent {
                    revision: unsigned(revision)?,
                    operation: operation.parse().map_err(|_| StoreError::Decode)?,
                    recorded_at: recorded_at.parse().map_err(|_| StoreError::Decode)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let cleanup = super::obligations::run_obligations(self.db, run_id, self.schema_version)?;
        let recovery_query = if self.schema_version < RECOVERY_QUERY_SCHEMA_VERSION {
            None
        } else {
            super::recovery::recorded_query(self.db, run_id, self.schema_version)?
        };
        let refused_before_dispatch = acceptance.run.steps.is_empty()
            && audit
                .iter()
                .any(|event| event.operation.as_str() == super::RUN_PREFLIGHT_REFUSAL);
        let records = run_records_in(self.db, self.schema_version, &scope.engagement, run_id)?;
        let disposition = disposition_in(self.db, self.schema_version, run_id)?;
        let acquisition_failure =
            if self.schema_version < super::recovery::ACQUISITION_FAILURE_SCHEMA_VERSION {
                None
            } else {
                super::recovery::run_acquisition_failure(self.db, run_id)?
            };
        Ok(RunRecovery {
            acceptance,
            input,
            experiment_artifact_id,
            capture_handle,
            trusted_evidence,
            refused_before_dispatch,
            run_revision,
            store_revision,
            audit,
            cleanup,
            recovery_query,
            records,
            disposition,
            acquisition_failure,
        })
    }

    /// Capture the revision and chain checkpoint in this read transaction.
    pub fn checkpoint(&self, engagement: &EngagementId) -> Result<(u64, crate::wire::Checkpoint)> {
        super::checkpoint_in(self.db, engagement)
    }

    /// Read only enough engagement IDs to select the sole engagement or report
    /// ambiguous scope. The caller can bound how many choices it displays.
    pub fn engagements(&self, limit: u32) -> Result<Vec<EngagementId>> {
        let mut query = self
            .db
            .prepare("SELECT id FROM engagements ORDER BY id LIMIT ?")?;
        query
            .query_map([limit], |row| row.get::<_, String>(0))?
            .map(|row| row?.parse().map_err(|_| StoreError::Decode))
            .collect()
    }

    pub fn scope(&self, engagement: EngagementId) -> Result<Scope<'a>> {
        if !exists(
            self.db,
            "SELECT 1 FROM engagements WHERE id=?",
            [engagement.as_str()],
        )? {
            return Err(StoreError::SelectorNotFound);
        }
        Ok(Scope {
            db: self.db,
            engagement,
            schema_version: self.schema_version,
        })
    }
}

/// An immutable chain index obtained from one coordination-store read transaction.
/// Its fields are private so callers cannot assert that an unlinked record was published.
#[derive(Debug)]
pub struct LinkedChain {
    engagement: EngagementId,
    records: Vec<VerificationIndex>,
    manifests: Vec<ManifestIndex>,
    lead: LeadId,
    bindings: Vec<LeadBinding>,
    events: Vec<LeadEvent>,
    origin: LeadOrigin,
}

/// The binding-bearing fields of one immutable lead revision.
#[derive(Debug, Clone, PartialEq)]
pub struct LeadBinding {
    pub revision: u64,
    pub class: Option<WireText>,
    pub property: Option<WireText>,
    pub slots: std::collections::BTreeMap<WireText, serde_json::Value>,
}

#[derive(Debug)]
pub struct ManifestIndex {
    revision: u64,
    artifact: Artifact,
    pass_digest: Sha256Digest,
}

impl ManifestIndex {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }
    pub fn pass_digest(&self) -> &Sha256Digest {
        &self.pass_digest
    }
}

impl LinkedChain {
    pub fn engagement(&self) -> &EngagementId {
        &self.engagement
    }
    pub fn records(&self) -> &[VerificationIndex] {
        &self.records
    }
    pub fn manifests(&self) -> &[ManifestIndex] {
        &self.manifests
    }
    pub fn lead(&self) -> &LeadId {
        &self.lead
    }
    pub fn bindings(&self) -> &[LeadBinding] {
        &self.bindings
    }
    pub fn events(&self) -> &[LeadEvent] {
        &self.events
    }
    /// Where the lead came from. A Teapot origin is a lead's source, never
    /// evidence (INV-48).
    pub fn origin(&self) -> LeadOrigin {
        self.origin
    }
}

/// The entry snapshot over a writer's connection, through the same
/// [`Scope::entry_status`] derivation readers use.
#[cfg(test)]
pub(super) fn entry_snapshot(
    db: &Connection,
    engagement: &EngagementId,
) -> Result<super::entry::EntrySnapshot> {
    Scope {
        db,
        engagement: engagement.clone(),
        schema_version: schema_version(db)?,
    }
    .entry_status()
}

/// The run attention list over a writer's connection, derived as readers do.
pub(super) fn run_attention(
    db: &Connection,
    engagement: &EngagementId,
) -> Result<super::entry::RunAttention> {
    Scope {
        db,
        engagement: engagement.clone(),
        schema_version: schema_version(db)?,
    }
    .run_attention()
}

pub struct Scope<'a> {
    db: &'a Connection,
    engagement: EngagementId,
    schema_version: usize,
}

#[derive(Debug)]
pub struct LeadView {
    pub id: LeadId,
    pub revision: u64,
    pub has_records: bool,
    /// Objections in the lead's append-only history, and withdrawals of them.
    pub objections: u64,
    pub objection_withdrawals: u64,
}

pub struct LeadDetail {
    pub lead: LeadRevision,
    pub events: Vec<LeadEvent>,
}

pub struct RunView {
    pub run: RunSummary,
    pub effects: Effect,
    /// The operator's disposition of the run, if recorded (plan §7.5).
    pub disposition: Option<super::RunDisposition>,
}

pub struct RunDetail {
    pub view: RunView,
    pub request_key: RequestKey,
    pub experiment_digest: Sha256Digest,
    pub experiment_artifact_id: Option<ArtifactId>,
}

pub struct RecordView {
    pub id: VerificationId,
    pub sequence: u64,
    pub run: RunId,
    pub lead: LeadId,
    pub digest: Sha256Digest,
    pub oracle_id: Option<String>,
    pub oracle_version: Option<String>,
    pub oracle_digest: Option<Sha256Digest>,
    pub limitations: Option<Vec<String>>,
    /// The oracle's reason codes across the record's rounds, in order and
    /// without repeats. `None` for an index-only record.
    pub reason_codes: Option<Vec<String>>,
    /// The part of its run this record is, when the run was published as
    /// linked records (`None` for a run of one record).
    pub part: Option<crate::wire::RecordPart>,
    /// Every record of this record's run, in part order.
    pub run_records: Vec<RunRecord>,
}

/// One record a run was published as.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RunRecord {
    pub record_id: VerificationId,
    pub sequence: u64,
    pub part_index: u64,
    pub part_of: u64,
}

pub struct FlowView {
    pub run: RunId,
    pub number: u64,
    pub completeness: Completeness,
}

impl Scope<'_> {
    /// Read a complete, linked chain at this SQLite snapshot.
    pub fn linked_chain(&self, lead: &LeadId) -> Result<LinkedChain> {
        if self.schema_version < 12 || !super::chain_intact(self.db, &self.engagement)? {
            return Err(StoreError::Integrity);
        }
        let mut query = self.db.prepare(
            "SELECT sequence, record_id, run_id, lead_id, artifact_id, record_digest \
             FROM verifications WHERE engagement_id=? ORDER BY sequence",
        )?;
        let records = query
            .query_map([self.engagement.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .map(|row| {
                let (sequence, record, run, lead, artifact, digest) = row?;
                Ok(VerificationIndex {
                    engagement: self.engagement.clone(),
                    sequence: unsigned(sequence)?,
                    record_id: record.parse().map_err(|_| StoreError::Decode)?,
                    run_id: run.parse().map_err(|_| StoreError::Decode)?,
                    lead_id: lead.parse().map_err(|_| StoreError::Decode)?,
                    record: Artifact {
                        artifact_id: artifact.parse().map_err(|_| StoreError::Decode)?,
                        digest: digest.parse().map_err(|_| StoreError::Decode)?,
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut query = self.db.prepare(
            "SELECT revision, manifest_artifact_id, manifest_digest, pass_digest \
             FROM engagement_revisions WHERE engagement_id=? ORDER BY revision",
        )?;
        let manifests = query
            .query_map([self.engagement.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .map(|row| {
                let (revision, artifact, digest, pass) = row?;
                Ok(ManifestIndex {
                    revision: unsigned(revision)?,
                    artifact: Artifact {
                        artifact_id: artifact.parse().map_err(|_| StoreError::Decode)?,
                        digest: digest.parse().map_err(|_| StoreError::Decode)?,
                    },
                    pass_digest: pass.parse().map_err(|_| StoreError::Decode)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut query = self.db.prepare("SELECT r.revision, r.class, r.property, r.slots FROM lead_revisions r JOIN leads l ON l.id=r.lead_id WHERE l.engagement_id=? AND l.id=? ORDER BY r.revision")?;
        let bindings = query
            .query_map(params![self.engagement.as_str(), lead.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .map(|row| {
                let (revision, class, property, slots) = row?;
                Ok(LeadBinding {
                    revision: unsigned(revision)?,
                    class: class
                        .map(|x| x.parse())
                        .transpose()
                        .map_err(|_| StoreError::Decode)?,
                    property: property
                        .map(|x| x.parse())
                        .transpose()
                        .map_err(|_| StoreError::Decode)?,
                    slots: json_value(&slots)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if bindings.is_empty() {
            return Err(StoreError::SelectorNotFound);
        }
        let detail = self.lead_detail(lead)?;
        Ok(LinkedChain {
            engagement: self.engagement.clone(),
            records,
            manifests,
            lead: lead.clone(),
            bindings,
            events: detail.events,
            origin: detail.lead.origin,
        })
    }

    /// The latest indexed engagement revision, if any manifest is indexed.
    pub fn latest_manifest_revision(&self) -> Result<Option<u64>> {
        self.db
            .query_row(
                "SELECT MAX(revision) FROM engagement_revisions WHERE engagement_id=?",
                [self.engagement.as_str()],
                |row| row.get::<_, Option<i64>>(0),
            )?
            .map(unsigned)
            .transpose()
    }

    /// The engagement's first indexed manifest artifact, which anchors the
    /// evidence store's checkpoint for a read of this engagement.
    pub fn manifest_anchor(&self) -> Result<Option<Artifact>> {
        self.db
            .query_row(
                "SELECT manifest_artifact_id, manifest_digest FROM engagement_revisions \
                 WHERE engagement_id=? ORDER BY revision LIMIT 1",
                [self.engagement.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(artifact, digest)| {
                Ok(Artifact {
                    artifact_id: artifact.parse().map_err(|_| StoreError::Decode)?,
                    digest: digest.parse().map_err(|_| StoreError::Decode)?,
                })
            })
            .transpose()
    }

    pub fn entry_status(&self) -> Result<super::entry::EntrySnapshot> {
        super::entry::read(self.db, &self.engagement, self.run_attention()?)
    }

    /// Runs with unknown effects, then runs with owed cleanup, in ID order.
    /// Effects come from [`Self::runs`], the derivation `list` and `show`
    /// use; cleanup reads the run summary and every recorded obligation
    /// (`run_cleanup` and `run_check_cleanup`) this schema has.
    pub fn run_attention(&self) -> Result<super::entry::RunAttention> {
        let mut attention = super::entry::RunAttention::default();
        for view in self.runs(None, u32::MAX, 0)? {
            let id = view.run.id;
            if view.effects == Effect::Unknown {
                if view.disposition.is_some() {
                    attention.disposed.push(id.clone());
                }
                attention.unknown_effects.push(id);
            } else if matches!(
                view.run.cleanup,
                Cleanup::Partial | Cleanup::Failed | Cleanup::Unknown
            ) || super::obligations::run_obligations(self.db, &id, self.schema_version)?
                .iter()
                .any(super::obligations::CleanupObligation::unresolved)
            {
                attention.owed_cleanup.push(id);
            }
        }
        Ok(attention)
    }

    pub fn entry_record_ids(&self, limit: u32, offset: u32) -> Result<Vec<VerificationId>> {
        super::entry::record_ids(self.db, &self.engagement, limit, offset)
    }

    pub fn teapot_entry_observation(
        &self,
        route: &Sha256Digest,
    ) -> Result<Option<super::entry::TeapotObservation>> {
        if self.schema_version < super::entry::SCHEMA_VERSION {
            return Ok(None);
        }
        super::entry::teapot_observation(self.db, &self.engagement, route)
    }

    pub fn engagement(&self) -> &EngagementId {
        &self.engagement
    }

    /// Older coordination stores can support normal reads without the
    /// recorded-checks schema. Never migrate them from a reader.
    pub fn recorded_checks(&self) -> Result<Option<Vec<CheckView>>> {
        if self.schema_version < checks::SCHEMA_VERSION {
            return Ok(None);
        }
        checks::load(self.db, &self.engagement).map(Some)
    }

    pub fn lead(&self, id: &LeadId) -> Result<LeadView> {
        let row = self.db.query_row(
            "SELECT l.id, (SELECT MAX(revision) FROM lead_revisions WHERE lead_id=l.id),
                    EXISTS(SELECT 1 FROM verifications WHERE engagement_id=l.engagement_id AND lead_id=l.id),
                    (SELECT count(*) FROM lead_events
                     WHERE lead_id=l.id AND json_type(kind, '$.objection')='object'),
                    (SELECT count(*) FROM lead_events
                     WHERE lead_id=l.id AND kind='\"objection_withdrawn\"')
             FROM leads l WHERE l.engagement_id=?1 AND l.id=?2",
            params![self.engagement.as_str(), id.as_str()],
            lead_row,
        ).optional()?.ok_or(StoreError::SelectorNotFound)?;
        decode_lead(row)
    }

    pub fn leads(&self, limit: u32, offset: u32) -> Result<Vec<LeadView>> {
        let mut query = self.db.prepare(
            "SELECT l.id, (SELECT MAX(revision) FROM lead_revisions WHERE lead_id=l.id),
                    EXISTS(SELECT 1 FROM verifications WHERE engagement_id=l.engagement_id AND lead_id=l.id),
                    (SELECT count(*) FROM lead_events
                     WHERE lead_id=l.id AND json_type(kind, '$.objection')='object'),
                    (SELECT count(*) FROM lead_events
                     WHERE lead_id=l.id AND kind='\"objection_withdrawn\"')
             FROM leads l WHERE l.engagement_id=? ORDER BY l.id LIMIT ? OFFSET ?",
        )?;
        query
            .query_map(params![self.engagement.as_str(), limit, offset], lead_row)?
            .map(|row| decode_lead(row?))
            .collect()
    }

    /// Load the current immutable revision and its complete attributed event
    /// history from this engagement only.
    pub fn lead_detail(&self, id: &LeadId) -> Result<LeadDetail> {
        if self.schema_version < 8 {
            return Err(StoreError::Schema);
        }
        // A store older than migration 033 has no fetch column (bn-24uj).
        let fetch = if self.schema_version >= super::LEAD_FETCH_SCHEMA_VERSION {
            "r.fetch"
        } else {
            "NULL"
        };
        let row = self
            .db
            .query_row(
                &format!(
                    "SELECT r.revision, r.text, r.class, r.property, r.slots,
                        r.proposed_policy, r.origin, r.source_ref, r.endpoint,
                        r.flow_ids, r.producer_confidence, {fetch}
                 FROM leads l JOIN lead_revisions r ON r.lead_id=l.id
                 WHERE l.engagement_id=?1 AND l.id=?2
                   AND r.revision=(SELECT MAX(revision) FROM lead_revisions WHERE lead_id=l.id)"
                ),
                params![self.engagement.as_str(), id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, Option<String>>(10)?,
                        row.get::<_, Option<String>>(11)?,
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::SelectorNotFound)?;
        let lead = LeadRevision {
            lead_id: id.clone(),
            revision: unsigned(row.0)?,
            text: row.1.parse().map_err(|_| StoreError::Decode)?,
            class: row
                .2
                .map(|value| value.parse())
                .transpose()
                .map_err(|_| StoreError::Decode)?,
            property: row
                .3
                .map(|value| value.parse())
                .transpose()
                .map_err(|_| StoreError::Decode)?,
            slots: json_value(&row.4)?,
            proposed_policy: row.5.map(|value| json_value(&value)).transpose()?,
            origin: tag_value::<LeadOrigin>(&row.6)?,
            source_ref: row
                .7
                .map(|value| value.parse())
                .transpose()
                .map_err(|_| StoreError::Decode)?,
            endpoint: row
                .8
                .map(|value| value.parse())
                .transpose()
                .map_err(|_| StoreError::Decode)?,
            flow_ids: json_value(&row.9)?,
            producer_confidence: row
                .10
                .map(|value| value.parse())
                .transpose()
                .map_err(|_| StoreError::Decode)?,
            fetch: row
                .11
                .map(|value| value.parse())
                .transpose()
                .map_err(|_| StoreError::Decode)?,
        };
        let mut query = self.db.prepare(
            "SELECT lead_revision, kind, actor, reason, evidence_refs, recorded_at
             FROM lead_events WHERE lead_id=? ORDER BY id",
        )?;
        let events = query
            .query_map([id.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .map(|row| {
                let row = row?;
                Ok(LeadEvent {
                    lead_id: id.clone(),
                    lead_revision: unsigned(row.0)?,
                    kind: json_value::<LeadEventKind>(&row.1)?,
                    actor: row.2.parse().map_err(|_| StoreError::Decode)?,
                    reason: row.3.parse().map_err(|_| StoreError::Decode)?,
                    evidence: json_value(&row.4)?,
                    recorded_at: row.5.parse::<Timestamp>().map_err(|_| StoreError::Decode)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(LeadDetail { lead, events })
    }

    pub fn run(&self, id: &RunId) -> Result<RunDetail> {
        if self.schema_version < RUN_EXPERIMENT_SCHEMA_VERSION {
            let (run, key, digest) = self
                .db
                .query_row(
                    "SELECT id, state, flags, effects, oracle_result, reproduction, cleanup,
                        request_key, experiment_digest
                 FROM runs WHERE engagement_id=? AND id=?",
                    params![self.engagement.as_str(), id.as_str()],
                    |row| {
                        Ok((
                            run_row(row)?,
                            row.get::<_, String>(7)?,
                            row.get::<_, String>(8)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(StoreError::SelectorNotFound)?;
            return Ok(RunDetail {
                view: self.derived_run(run)?,
                request_key: key.parse().map_err(|_| StoreError::Decode)?,
                experiment_digest: digest.parse().map_err(|_| StoreError::Decode)?,
                experiment_artifact_id: None,
            });
        }
        let (run, key, digest, artifact) = self.db.query_row(
            "SELECT id, state, flags, effects, oracle_result, reproduction, cleanup, request_key,
                    experiment_digest, experiment_artifact_id
             FROM runs WHERE engagement_id=? AND id=?",
            params![self.engagement.as_str(), id.as_str()],
            |row| Ok((run_row(row)?, row.get::<_, String>(7)?, row.get::<_, String>(8)?, row.get::<_, Option<String>>(9)?)),
        ).optional()?.ok_or(StoreError::SelectorNotFound)?;
        Ok(RunDetail {
            view: self.derived_run(run)?,
            request_key: key.parse().map_err(|_| StoreError::Decode)?,
            experiment_digest: digest.parse().map_err(|_| StoreError::Decode)?,
            experiment_artifact_id: artifact
                .map(|value| value.parse().map_err(|_| StoreError::Decode))
                .transpose()?,
        })
    }

    pub fn runs(&self, state: Option<RunState>, limit: u32, offset: u32) -> Result<Vec<RunView>> {
        let mut query = self.db.prepare(
            "SELECT id, state, flags, effects, oracle_result, reproduction, cleanup
             FROM runs WHERE engagement_id=?1 AND (?2 IS NULL OR state=?2)
             ORDER BY id LIMIT ?3 OFFSET ?4",
        )?;
        query
            .query_map(
                params![
                    self.engagement.as_str(),
                    state.map(tag).transpose()?,
                    limit,
                    offset
                ],
                run_row,
            )?
            .map(|row| self.derived_run(row?))
            .collect()
    }

    /// Decode a run row and derive its effects exactly as run show does
    /// (`RunRecovery::established_effects`), not from the stored column
    /// alone: a step intent with no outcome leaves the stored column stale.
    fn derived_run(&self, row: RunRow) -> Result<RunView> {
        let mut view = decode_run(row)?;
        let mut steps = self.db.prepare(
            "SELECT effects FROM run_steps WHERE run_id=? ORDER BY CAST(number AS INTEGER)",
        )?;
        let steps = steps
            .query_map([view.run.id.as_str()], |row| {
                row.get::<_, Option<String>>(0)
            })?
            .map(|row| row?.as_deref().map(tag_value).transpose())
            .collect::<Result<Vec<Option<Effect>>>>()?;
        let check = self.schema_version >= REQUEST_KEYS_SCHEMA_VERSION
            && exists(
                self.db,
                "SELECT 1 FROM request_keys WHERE run_id=?1 AND command IN (?2, ?3)",
                params![
                    view.run.id.as_str(),
                    super::ENGAGEMENT_CHECK_COMMAND,
                    super::RELEASE_COMMAND
                ],
            )?;
        let obligations;
        let provenance = if check {
            obligations =
                super::obligations::run_obligations(self.db, &view.run.id, self.schema_version)?;
            Provenance::Check {
                state: view.run.state,
                obligations: &obligations,
            }
        } else {
            Provenance::Steps {
                trusted: if self.schema_version < RUN_RECOVERY_SCHEMA_VERSION {
                    false
                } else {
                    self.db
                        .query_row(
                            "SELECT trusted_evidence FROM run_recovery WHERE run_id=?",
                            [view.run.id.as_str()],
                            |row| row.get::<_, bool>(0),
                        )
                        .optional()?
                        .unwrap_or(true)
                },
                refused: steps.is_empty()
                    && exists(
                        self.db,
                        "SELECT 1 FROM audit_events WHERE subject=?1 AND operation=?2",
                        params![view.run.id.as_str(), super::RUN_PREFLIGHT_REFUSAL],
                    )?,
            }
        };
        view.effects = established_effects(provenance, derive_effects(view.effects, steps));
        view.disposition = disposition_in(self.db, self.schema_version, &view.run.id)?;
        Ok(view)
    }

    pub fn record(&self, id: &VerificationId) -> Result<RecordView> {
        let (sequence, run, lead, digest, intent): (i64, String, String, String, String) = self
            .db
            .query_row(
                "SELECT sequence, run_id, lead_id, record_digest, intent_id
             FROM verifications WHERE engagement_id=? AND record_id=?",
                params![self.engagement.as_str(), id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::SelectorNotFound)?;
        let digest: Sha256Digest = digest.parse().map_err(|_| StoreError::Integrity)?;
        let sequence = unsigned(sequence)?;
        let run: RunId = run.parse().map_err(|_| StoreError::Decode)?;
        let lead: LeadId = lead.parse().map_err(|_| StoreError::Decode)?;

        // Legacy fallback is valid only when the header, physical schema and
        // audit history agree that this database predates staged candidates.
        // PRAGMA user_version and candidate_required are mutable SQLite state;
        // neither alone proves that a missing candidate is historical.
        let candidate_table: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema
             WHERE type='table' AND name='publication_candidates')",
            [],
            |row| row.get(0),
        )?;
        let candidate_flag: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('publication_intents')
             WHERE name='candidate_required')",
            [],
            |row| row.get(0),
        )?;
        // One migration transaction records the final schema it reached, so a
        // v11 database opened by a v13 build has a durable `13` receipt rather
        // than an intermediate `12` receipt. The first canonical schema receipt
        // at or beyond v12 is the boundary where staged candidates began.
        let mut migration_query = self.db.prepare(
            "SELECT revision, subject FROM audit_events
             WHERE operation='schema.migrate' ORDER BY revision",
        )?;
        let migrations = migration_query
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut migration_revision = None;
        for (revision, subject) in migrations {
            let version = subject.parse::<u64>().map_err(|_| StoreError::Integrity)?;
            if version.to_string() != subject {
                return Err(StoreError::Integrity);
            }
            if version >= 12 && migration_revision.is_none() {
                migration_revision = Some(revision);
            }
        }

        if candidate_table != candidate_flag {
            return Err(StoreError::Integrity);
        }
        if self.schema_version < 12 {
            // A real pre-v12 database has neither v12 object and no receipt
            // showing that v12 migration ever completed.
            if candidate_table || migration_revision.is_some() {
                return Err(StoreError::Integrity);
            }
            return Ok(index_record(id, sequence, run, lead, digest));
        }
        if !candidate_table || !candidate_flag {
            return Err(StoreError::Integrity);
        }

        let candidate_required: bool = self
            .db
            .query_row(
                "SELECT candidate_required FROM publication_intents WHERE id=?",
                [&intent],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::Integrity)?;
        if !candidate_required {
            // A completed pre-v12 publication is a legitimate index-only
            // record. A staged candidate beside an intent that does not
            // require one is inconsistent and must not be treated as legacy.
            let has_candidate: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM publication_candidates WHERE intent_id=?)",
                [&intent],
                |row| row.get(0),
            )?;
            if has_candidate {
                return Err(StoreError::Integrity);
            }
            // Migration 12 intentionally leaves old intents without staged
            // bytes. Accept that state only when this intent's durable audit
            // receipt predates the migration receipt.
            let intent_revision: Option<i64> = self
                .db
                .query_row(
                    "SELECT revision FROM audit_events
                     WHERE operation='publication.intent' AND subject=?",
                    [&intent],
                    |row| row.get(0),
                )
                .optional()?;
            let (Some(intent_revision), Some(migration_revision)) =
                (intent_revision, migration_revision)
            else {
                return Err(StoreError::Integrity);
            };
            if intent_revision >= migration_revision {
                return Err(StoreError::Integrity);
            }
            return Ok(index_record(id, sequence, run, lead, digest));
        }

        let record_bytes: Vec<u8> = self
            .db
            .query_row(
                "SELECT record_bytes FROM publication_candidates WHERE intent_id=?",
                [&intent],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::Integrity)?;
        let record: crate::wire::VerificationV1 =
            crate::canonical::from_digest(&record_bytes, &digest)
                .map_err(|_| StoreError::Integrity)?;
        if record.record_id != *id
            || record.sequence != sequence
            || record.run_id != run
            || record.lead_id != lead
        {
            return Err(StoreError::Integrity);
        }
        let Some(oracle) = crate::verification::CompiledOracle::of(
            record.oracle.id.as_str(),
            record.oracle.version.as_str(),
            &record.oracle.digest,
        ) else {
            return Err(StoreError::Integrity);
        };
        let expected_limitations = oracle.known_misses();
        if record.limitations.len() != expected_limitations.len()
            || !expected_limitations.iter().all(|expected| {
                record
                    .limitations
                    .iter()
                    .filter(|actual| actual.as_str() == *expected)
                    .count()
                    == 1
            })
        {
            // The staged record's own digest authenticates its bytes, but it
            // does not establish that those bytes came from this frozen oracle
            // contract. The v1 writer emits the complete registered set for
            // every record; this schema carries no authenticated derivation
            // evidence for accepting a smaller applicable subset.
            return Err(StoreError::Integrity);
        }
        let reason_codes = distinct_reason_codes(&record);
        // A part is read with its run: the index must name this record where
        // its bytes do, and the run must have every part in order.
        let run_records = self.run_records(&run)?;
        let indexed = run_records
            .iter()
            .find(|candidate| &candidate.record_id == id)
            .ok_or(StoreError::Integrity)?;
        let declared = record
            .part
            .as_ref()
            .map_or((1, 1), |part| (part.index, part.of));
        if (indexed.part_index, indexed.part_of) != declared {
            return Err(StoreError::Integrity);
        }
        Ok(RecordView {
            id: id.clone(),
            sequence,
            run,
            lead,
            digest,
            oracle_id: Some(record.oracle.id.as_str().to_owned()),
            oracle_version: Some(record.oracle.version.as_str().to_owned()),
            oracle_digest: Some(record.oracle.digest),
            limitations: Some(
                expected_limitations
                    .iter()
                    .map(|limitation| (*limitation).to_owned())
                    .collect(),
            ),
            reason_codes: Some(reason_codes),
            part: record.part,
            run_records,
        })
    }

    /// The oracle's reason codes for the run's published records, across
    /// every part in order and without repeats, when the records'
    /// authenticated bytes are retained locally.
    pub fn run_reason_codes(&self, run: &RunId) -> Result<Option<Vec<String>>> {
        let records = self.run_records(run)?;
        if records.is_empty() {
            return Ok(None);
        }
        let mut codes: Vec<String> = Vec::new();
        for record in records {
            let Some(found) = self.record(&record.record_id)?.reason_codes else {
                return Ok(None);
            };
            for code in found {
                if !codes.contains(&code) {
                    codes.push(code);
                }
            }
        }
        Ok(Some(codes))
    }

    /// The verify runs admitted for `lead`, in admission order (the request
    /// key's receipt revision), each with what `next` needs to tell progress
    /// from a stall (bn-bko): the lead revision it ran, its state and oracle
    /// result, why its acquisition failed, and its record's reason codes.
    /// Empty before request keys were recorded (migration 3). Reads only
    /// coordination metadata.
    pub fn lead_attempts(&self, lead: &LeadId) -> Result<Vec<crate::ranking::Attempt>> {
        if self.schema_version < REQUEST_KEYS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let rows = self
            .db
            .prepare(
                "SELECT q.run_id, q.lead_revision FROM request_keys q
                 WHERE q.engagement_id=?1 AND q.lead_id=?2 AND q.command='verify'
                 ORDER BY q.receipt_revision",
            )?
            .query_map(params![self.engagement.as_str(), lead.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut attempts = Vec::with_capacity(rows.len());
        for (run, lead_revision) in rows {
            let run: RunId = run.parse().map_err(|_| StoreError::Decode)?;
            let view = self.run(&run)?.view;
            let failure =
                if self.schema_version < super::recovery::ACQUISITION_FAILURE_SCHEMA_VERSION {
                    None
                } else {
                    super::recovery::run_acquisition_failure(self.db, &run)?
                };
            let reason_codes = match self.run_reason_codes(&run) {
                Ok(codes) => codes.unwrap_or_default(),
                // A record that does not read decides nothing here.
                Err(StoreError::Integrity) => Vec::new(),
                Err(error) => return Err(error),
            };
            attempts.push(crate::ranking::Attempt {
                lead_revision: lead_revision
                    .map(|revision| u64::try_from(revision).map_err(|_| StoreError::Decode))
                    .transpose()?,
                state: view.run.state,
                oracle_result: view.run.oracle_result,
                failure: failure.map(|failure| (failure.code.as_str().to_owned(), failure.cause)),
                reason_codes,
                run,
            });
        }
        Ok(attempts)
    }

    /// Every lead of the engagement with its events and linked runs, and
    /// every discovery-added coverage cell, for one coverage derivation
    /// ([`crate::coverage::derive`]). Run effects are derived as `run show`
    /// derives them. A run counts only when every part 1..of is linked
    /// ([`Self::run_records`]); its record's own bytes, when retained
    /// locally, say what it tested. Reads only coordination metadata.
    pub fn coverage_inputs(
        &self,
    ) -> Result<(
        Vec<crate::coverage::LeadInput>,
        Vec<crate::coverage::DiscoveredCell>,
    )> {
        use crate::coverage::{Publication, RecordFacts};
        let mut leads = Vec::new();
        for view in self.leads(u32::MAX, 0)? {
            let detail = self.lead_detail(&view.id)?;
            let mut runs = Vec::new();
            for linked in super::coverage::linked_runs(
                self.db,
                &self.engagement,
                &view.id,
                self.schema_version >= REQUEST_KEYS_SCHEMA_VERSION,
            )? {
                let run = self.run(&linked.id)?.view;
                let (publication, record) = match self.run_records(&linked.id) {
                    Ok(records) => match records.last() {
                        Some(last) => (Publication::Complete, Some(last.record_id.clone())),
                        None => (Publication::Unpublished, None),
                    },
                    // A part missing, repeated or out of order: the run is
                    // not wholly published and answers nothing.
                    Err(StoreError::Integrity) => (Publication::Incomplete, None),
                    Err(error) => return Err(error),
                };
                let facts = match &record {
                    Some(record) => match self.record_document(record) {
                        Ok(document) => document.map(|document| RecordFacts {
                            kind: document.kind,
                            custody: document.custody,
                            property: document.property.id.map(|id| id.as_str().to_owned()),
                            oracle: document.oracle.id.as_str().to_owned(),
                            slots: document
                                .slots
                                .into_iter()
                                .map(|slot| (slot.name.as_str().to_owned(), slot.digest))
                                .collect(),
                        }),
                        // An unreadable record decides nothing; the run is
                        // shown with no known pair.
                        Err(StoreError::Integrity) => None,
                        Err(error) => return Err(error),
                    },
                    None => None,
                };
                runs.push(crate::coverage::RunInput {
                    id: linked.id,
                    command: linked.command,
                    state: run.run.state,
                    oracle_result: run.run.oracle_result,
                    cleanup: run.run.cleanup,
                    effects: run.effects,
                    publication,
                    record,
                    facts,
                    standing: crate::coverage::Standing::Unchecked,
                });
            }
            leads.push(crate::coverage::LeadInput {
                lead: detail.lead,
                events: detail.events,
                runs,
            });
        }
        let discovered =
            super::coverage::discovered(self.db, &self.engagement, self.schema_version)?;
        Ok((leads, discovered))
    }

    /// The engagement's work links, newest first and bounded, with the
    /// total count (M3.6c). Nothing else in Scourge reads them.
    pub fn work_links(&self) -> Result<(Vec<super::work_links::WorkLink>, usize)> {
        super::work_links::links(self.db, &self.engagement, self.schema_version)
    }

    /// A published record's own document, read and checked as [`Self::record`]
    /// reads it. `None` for an index-only record whose bytes predate staged
    /// candidates.
    pub fn record_document(
        &self,
        id: &VerificationId,
    ) -> Result<Option<crate::wire::VerificationV1>> {
        let view = self.record(id)?;
        if view.reason_codes.is_none() {
            return Ok(None);
        }
        let bytes: Vec<u8> = self
            .db
            .query_row(
                "SELECT c.record_bytes FROM verifications v
                 JOIN publication_candidates c ON c.intent_id=v.intent_id
                 WHERE v.engagement_id=? AND v.record_id=?",
                params![self.engagement.as_str(), id.as_str()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::Integrity)?;
        crate::canonical::from_digest(&bytes, &view.digest)
            .map(Some)
            .map_err(|_| StoreError::Integrity)
    }

    /// The records a run was published as, in part order. A run of one
    /// record has one, part 1 of 1. The parts of a linked run must be parts 1
    /// to `of`, each once, on consecutive chain sequences; anything else is
    /// an integrity failure, never a shorter run.
    pub fn run_records(&self, run: &RunId) -> Result<Vec<RunRecord>> {
        run_records_in(self.db, self.schema_version, &self.engagement, run)
    }

    /// Return only a locally recorded flow reference. In particular, its
    /// original artifact's locator is neither opened nor returned.
    pub fn flow(&self, id: u64) -> Result<FlowView> {
        let (run, number, completeness): (String, String, String) = self
            .db
            .query_row(
                "SELECT r.id, s.number, j.value ->> '$.completeness'
             FROM runs r JOIN run_steps s ON s.run_id=r.id, json_each(s.flow_refs) j
             WHERE r.engagement_id=? AND j.value -> '$.flow_id'=?
             ORDER BY r.id, length(s.number), s.number, j.key LIMIT 1",
                params![self.engagement.as_str(), id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(StoreError::SelectorNotFound)?;
        Ok(FlowView {
            run: run.parse().map_err(|_| StoreError::Decode)?,
            number: number.parse().map_err(|_| StoreError::Decode)?,
            completeness: tag_value(&completeness)?,
        })
    }
}

type LeadRow = (String, i64, bool, i64, i64);

fn lead_row(row: &Row<'_>) -> rusqlite::Result<LeadRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn distinct_reason_codes(record: &crate::wire::VerificationV1) -> Vec<String> {
    let mut codes: Vec<String> = Vec::new();
    for code in record.rounds.iter().flat_map(|round| &round.reason_codes) {
        if !codes.iter().any(|seen| seen == code.as_str()) {
            codes.push(code.as_str().to_owned());
        }
    }
    codes
}

fn index_record(
    id: &VerificationId,
    sequence: u64,
    run: RunId,
    lead: LeadId,
    digest: Sha256Digest,
) -> RecordView {
    RecordView {
        id: id.clone(),
        sequence,
        run,
        lead,
        digest,
        oracle_id: None,
        oracle_version: None,
        oracle_digest: None,
        part: None,
        run_records: Vec::new(),
        limitations: None,
        reason_codes: None,
    }
}

fn decode_lead((id, revision, has_records, objections, withdrawals): LeadRow) -> Result<LeadView> {
    Ok(LeadView {
        id: id.parse().map_err(|_| StoreError::Decode)?,
        revision: unsigned(revision)?,
        has_records,
        objections: unsigned(objections)?,
        objection_withdrawals: unsigned(withdrawals)?,
    })
}

struct RunRow {
    id: String,
    state: String,
    flags: String,
    effects: String,
    oracle_result: Option<String>,
    reproduction: String,
    cleanup: String,
}

fn run_row(row: &Row<'_>) -> rusqlite::Result<RunRow> {
    Ok(RunRow {
        id: row.get(0)?,
        state: row.get(1)?,
        flags: row.get(2)?,
        effects: row.get(3)?,
        oracle_result: row.get(4)?,
        reproduction: row.get(5)?,
        cleanup: row.get(6)?,
    })
}

fn decode_run(row: RunRow) -> Result<RunView> {
    Ok(RunView {
        run: RunSummary {
            id: row.id.parse().map_err(|_| StoreError::Decode)?,
            state: tag_value(&row.state)?,
            flags: json_value(&row.flags)?,
            oracle_result: row.oracle_result.as_deref().map(tag_value).transpose()?,
            reproduction: tag_value(&row.reproduction)?,
            cleanup: tag_value(&row.cleanup)?,
        },
        effects: tag_value(&row.effects)?,
        disposition: None,
    })
}

/// The run's disposition where the schema records dispositions.
fn disposition_in(
    db: &Connection,
    schema_version: usize,
    run: &RunId,
) -> Result<Option<super::RunDisposition>> {
    if schema_version < super::recovery::DISPOSITION_SCHEMA_VERSION {
        return Ok(None);
    }
    super::recovery::run_disposition(db, run)
}

/// The records a run was published as, in part order (see
/// [`Scope::run_records`]).
fn run_records_in(
    db: &Connection,
    schema_version: usize,
    engagement: &EngagementId,
    run: &RunId,
) -> Result<Vec<RunRecord>> {
    let sql = if schema_version < LINKED_RECORDS_SCHEMA_VERSION {
        "SELECT record_id, sequence, 1, 1 FROM verifications
         WHERE engagement_id=? AND run_id=? ORDER BY sequence"
    } else {
        "SELECT record_id, sequence, part_index, part_of FROM verifications
         WHERE engagement_id=? AND run_id=? ORDER BY sequence"
    };
    let mut query = db.prepare(sql)?;
    let records = query
        .query_map(params![engagement.as_str(), run.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .map(|row| {
            let (record, sequence, part_index, part_of) = row?;
            Ok(RunRecord {
                record_id: record.parse().map_err(|_| StoreError::Decode)?,
                sequence: unsigned(sequence)?,
                part_index: unsigned(part_index)?,
                part_of: unsigned(part_of)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let of = records.len() as u64;
    for (position, record) in records.iter().enumerate() {
        if record.part_index != position as u64 + 1
            || record.part_of != of
            || (position > 0 && record.sequence != records[position - 1].sequence + 1)
        {
            return Err(StoreError::Integrity);
        }
    }
    Ok(records)
}

#[cfg(test)]
mod provenance_tests {
    use super::{Provenance, established_effects};
    use crate::{
        domain::{CleanupObjectOutcome as Outcome, CleanupOwnership},
        store::CleanupObligation,
        wire::{Effect, RunState},
    };

    fn plant(outcome: Outcome) -> CleanupObligation {
        CleanupObligation {
            run_id: "R-check".parse().unwrap(),
            object: "property.orders".into(),
            object_id: Some("o-1".into()),
            delete_key: None,
            ownership: CleanupOwnership::Established,
            outcome,
            held: false,
        }
    }

    /// A check's settled effects stand only once it is finalized and every
    /// plant's cleanup reached a terminal outcome; a failed removal is
    /// terminal (cleanup is owed, the effect is known).
    #[test]
    fn check_effects_need_a_settled_run_and_terminal_obligations() {
        let check = |state, outcomes: &[Outcome]| {
            let obligations = outcomes.iter().copied().map(plant).collect::<Vec<_>>();
            established_effects(
                Provenance::Check {
                    state,
                    obligations: &obligations,
                },
                Effect::Observed,
            )
        };
        assert_eq!(check(RunState::Finalized, &[]), Effect::Observed);
        for terminal in [Outcome::Complete, Outcome::Failed, Outcome::NotRequired] {
            assert_eq!(check(RunState::Finalized, &[terminal]), Effect::Observed);
        }
        for pending in [Outcome::Owed, Outcome::InFlight, Outcome::Unknown] {
            assert_eq!(
                check(RunState::Finalized, &[Outcome::Complete, pending]),
                Effect::Unknown
            );
        }
        for unsettled in [RunState::Declared, RunState::Running] {
            assert_eq!(check(unsettled, &[]), Effect::Unknown);
        }
        // Verify's rule is unchanged: untrusted evidence establishes nothing.
        assert_eq!(
            established_effects(
                Provenance::Steps {
                    trusted: false,
                    refused: false
                },
                Effect::None
            ),
            Effect::Unknown
        );
        assert_eq!(
            established_effects(
                Provenance::Steps {
                    trusted: true,
                    refused: false
                },
                Effect::None
            ),
            Effect::None
        );
    }
}
