//! Kernel `flock` ownership that ends when its holder drops it.
//!
//! A `flock` belongs to an open file description, not to one descriptor.
//! While a sibling thread forks or spawns a child, the child holds a copy of
//! every descriptor, `O_CLOEXEC` ones included, until it calls `exec`. If the
//! holder only closes its descriptor, that child keeps the lock alive, and an
//! immediate `LOCK_NB` attempt fails with `EWOULDBLOCK` although no Scourge
//! process owns the lock. Under heavy load that window lasts long enough to
//! fail a prompt retry. `LOCK_UN` releases the description through any of its
//! descriptors, so [`Flock`] unlocks explicitly before the descriptor closes.

use std::{fs::File, ops::Deref};

use rustix::fs::{FlockOperation, flock};

/// One held `flock`. Dropping it releases the lock even while a concurrently
/// spawned child still holds an inherited copy of the descriptor.
#[derive(Debug)]
pub struct Flock(File);

impl Flock {
    /// Apply `operation` to `file` and own the resulting lock.
    pub(crate) fn acquire(file: File, operation: FlockOperation) -> rustix::io::Result<Self> {
        flock(&file, operation)?;
        Ok(Self(file))
    }

    /// Own a lock that `file` already holds, such as one taken by a caller's
    /// own bounded retry loop.
    pub(crate) fn adopt(file: File) -> Self {
        Self(file)
    }
}

impl Deref for Flock {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for Flock {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: &std::path::Path) -> File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    /// A duplicate descriptor of the same open file description stands in for
    /// the copy a concurrently spawned child holds until `exec`.
    #[test]
    fn drop_releases_the_lock_while_an_inherited_descriptor_survives() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("claim.lock");
        let held = Flock::acquire(open(&path), FlockOperation::NonBlockingLockExclusive).unwrap();
        let inherited = held.try_clone().unwrap();
        assert_eq!(
            Flock::acquire(open(&path), FlockOperation::NonBlockingLockExclusive).unwrap_err(),
            rustix::io::Errno::WOULDBLOCK,
            "a live holder must stay visible as contention"
        );
        drop(held);
        let next = Flock::acquire(open(&path), FlockOperation::NonBlockingLockExclusive);
        assert!(next.is_ok(), "inherited descriptor kept the lock: {next:?}");
        drop(inherited);
    }

    /// The failure this guard prevents: closing without `LOCK_UN` leaves the
    /// lock with any surviving copy of the descriptor.
    #[test]
    fn close_without_unlock_leaves_the_lock_with_an_inherited_descriptor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("claim.lock");
        let file = open(&path);
        flock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
        let inherited = file.try_clone().unwrap();
        drop(file);
        assert_eq!(
            flock(open(&path), FlockOperation::NonBlockingLockExclusive).unwrap_err(),
            rustix::io::Errno::WOULDBLOCK
        );
        // Only `LOCK_UN` through a surviving descriptor is a reliable release
        // here: closing it would race this test binary's other spawns, which
        // can inherit it in turn.
        flock(&inherited, FlockOperation::Unlock).unwrap();
        assert!(flock(open(&path), FlockOperation::NonBlockingLockExclusive).is_ok());
    }
}
