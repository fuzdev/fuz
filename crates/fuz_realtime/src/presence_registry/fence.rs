//! The publish fences: one in-process read-write lock per set while anyone
//! holds or awaits it (the module doc, "The publish fence").

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::{OwnedRwLockWriteGuard, RwLock};

use super::types::PresenceSetId;

/// A set's lock and how many [`FenceEntry`] handles on it are alive.
#[derive(Debug)]
struct Slot {
    lock: Arc<RwLock<()>>,
    users: usize,
}

/// Every set's fence that anyone holds or awaits; a set nobody fences has no
/// entry, so the map holds only the sets a fence is held or awaited on, and a
/// publish to any other set reads one empty slot and waits on nothing.
///
/// An entry lives exactly while a [`FenceEntry`] on it does: each handle
/// counts itself in and out under the map's mutex, so the last one out, on
/// whichever worker, removes it. A write guard is only ever held beside its
/// handle and dropped before it, so a count of zero means no holder and no
/// waiter.
#[derive(Debug, Default)]
pub(super) struct Fences {
    map: Mutex<HashMap<PresenceSetId, Slot>>,
}

impl Fences {
    /// A handle on `set_id`'s fence, made when nobody holds or awaits it.
    fn entry(self: &Arc<Self>, set_id: &PresenceSetId) -> FenceEntry {
        let lock = {
            let mut map = self.map.lock();
            let slot = map.entry(set_id.clone()).or_insert_with(|| Slot {
                lock: Arc::default(),
                users: 0,
            });
            slot.users += 1;
            Arc::clone(&slot.lock)
        };
        FenceEntry {
            fences: Arc::clone(self),
            set_id: set_id.clone(),
            lock,
        }
    }

    /// A handle on `set_id`'s fence when anyone holds or awaits it; `None`
    /// when nobody does, so a publish has nothing to wait for.
    fn existing(self: &Arc<Self>, set_id: &PresenceSetId) -> Option<FenceEntry> {
        let lock = {
            let mut map = self.map.lock();
            let slot = map.get_mut(set_id)?;
            slot.users += 1;
            Arc::clone(&slot.lock)
        };
        Some(FenceEntry {
            fences: Arc::clone(self),
            set_id: set_id.clone(),
            lock,
        })
    }

    /// Acquire `set_id`'s fence for writing, waiting out the fences held or
    /// awaited ahead of it and the publishes holding it for reading.
    pub(super) async fn write(self: &Arc<Self>, set_id: &PresenceSetId) -> PresenceFence {
        let entry = self.entry(set_id);
        let guard = Arc::clone(&entry.lock).write_owned().await;
        PresenceFence { guard, entry }
    }

    /// Run `publish` once no fence of `set_id` is held: at once when none is
    /// held or awaited, else under its read side, after every fence held or
    /// awaited ahead of it.
    pub(super) async fn read<T>(
        self: &Arc<Self>,
        set_id: &PresenceSetId,
        publish: impl FnOnce() -> T,
    ) -> T {
        match self.existing(set_id) {
            None => publish(),
            Some(entry) => {
                let _read = entry.lock.read().await;
                publish()
            }
        }
    }

    /// How many sets have a fence held or awaited.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.map.lock().len()
    }
}

/// One handle on a set's fence, counted in its [`Slot`] while alive; the last
/// to drop removes the set's entry. Dropped on cancellation too, so a future
/// dropped while waiting leaves nothing behind.
#[derive(Debug)]
struct FenceEntry {
    fences: Arc<Fences>,
    set_id: PresenceSetId,
    lock: Arc<RwLock<()>>,
}

impl Drop for FenceEntry {
    fn drop(&mut self) {
        let mut map = self.fences.map.lock();
        let emptied = map.get_mut(&self.set_id).is_some_and(|slot| {
            slot.users -= 1;
            slot.users == 0
        });
        if emptied {
            map.remove(&self.set_id);
        }
    }
}

/// A set's publish fence held for writing: every publish to the set waits
/// until it drops (the module doc, "The publish fence").
///
/// `fuz_actions::presence::queue_presence_evict` acquires and drops it, and
/// is the consumer's way to fence a removal; [`super::PresenceRegistry::fence`]
/// hands one out directly for test seams.
#[must_use = "a fence fences nothing once dropped"]
#[derive(Debug)]
pub struct PresenceFence {
    // released before `entry` counts itself out: fields drop in declaration
    // order
    #[expect(dead_code, reason = "held for its drop")]
    guard: OwnedRwLockWriteGuard<()>,
    entry: FenceEntry,
}

impl PresenceFence {
    /// The set this fence holds.
    #[must_use]
    pub const fn set_id(&self) -> &PresenceSetId {
        &self.entry.set_id
    }
}
