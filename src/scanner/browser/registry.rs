//! The registry of live browsers, and how a browser's process ends.
//!
//! # Process
//!
//! Chrome runs in its own process group with stdin, stdout and stderr on
//! `/dev/null`, with the profile's `tmp` (or, where its path is too long,
//! a private directory in `/tmp`) as its temporary directory (see
//! `ChromeDirs`). Its pid and directories are entered in a
//! [`BrowserRegistry`] in the same locked step that spawns it, so
//! [`BrowserRegistry::kill_all`] (the CLI's signal path) can always find
//! it. Every kill follows one rule, under the registry mutex: deregister,
//! kill the group (SIGKILL), reap the leader. Whichever of `Drop` and
//! `kill_all` comes second finds no entry and does nothing, and nothing
//! else ever reaps the leader, so a group id is never signalled after its
//! leader was reaped (its id could then belong to another process). The
//! directories are removed once the group is dead.

use super::Browser;
use super::profile::ChromeDirs;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use std::collections::HashMap;
use std::process::Child;
use std::sync::{Arc, Mutex, MutexGuard};

/// The live browsers of one scan or run: each one's process group and
/// directories, so that [`kill_all`](Self::kill_all) can end them
/// from any thread (a signal handler's, say). Cloning shares it. Callers
/// that need no such cleanup pass `&BrowserRegistry::default()`: every
/// browser is killed and removed when dropped anyway.
#[derive(Clone, Default)]
pub struct BrowserRegistry {
    inner: Arc<Mutex<Registry>>,
}

#[derive(Default)]
pub(super) struct Registry {
    /// Set by `kill_all`: no browser may start afterwards.
    pub(super) closed: bool,
    pub(super) next: u64,
    pub(super) live: HashMap<u64, Entry>,
}

pub(super) struct Entry {
    /// Chrome, the leader of its process group (pgid = pid).
    pub(super) child: Child,
    pub(super) dirs: ChromeDirs,
}

impl std::fmt::Debug for BrowserRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserRegistry")
            .field("live", &self.live())
            .finish_non_exhaustive()
    }
}

impl BrowserRegistry {
    pub(super) fn lock(&self) -> MutexGuard<'_, Registry> {
        // A panic elsewhere must not stop the cleanup.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Kills every registered browser's process group, reaps it and removes
    /// its directories. Afterwards the registry is closed: launches
    /// fail. Safe to call from any thread, the CLI's signal thread
    /// included, and more than once.
    pub fn kill_all(&self) {
        let ended: Vec<ChromeDirs> = {
            let mut reg = self.lock();
            reg.closed = true;
            let entries: Vec<Entry> = reg.live.drain().map(|(_, e)| e).collect();
            entries.into_iter().map(end).collect()
        };
        for dirs in ended {
            dirs.remove();
        }
    }

    /// How many browsers are registered.
    pub fn live(&self) -> usize {
        self.lock().live.len()
    }

    /// Deregisters, kills and reaps browser `id` (the race rule); `None` if
    /// `kill_all` came first. Returns the directories to remove.
    pub(super) fn end(&self, id: u64) -> Option<ChromeDirs> {
        let mut reg = self.lock();
        let entry = reg.live.remove(&id)?;
        Some(end(entry))
    }
}

/// Kills the group of a deregistered entry and reaps its leader (the
/// caller holds the registry lock). `ECHILD` and `ESRCH` are tolerated.
fn end(mut entry: Entry) -> ChromeDirs {
    let pgid = Pid::from_raw(entry.child.id() as i32);
    let _ = killpg(pgid, Signal::SIGKILL);
    // Should the group kill fail, the leader still dies, so the reap below
    // cannot block (std never signals a child it has reaped).
    let _ = entry.child.kill();
    let _ = entry.child.wait();
    entry.dirs
}

impl Drop for Browser {
    fn drop(&mut self) {
        if let Some(dirs) = self.registry.end(self.id) {
            dirs.remove();
        }
    }
}
