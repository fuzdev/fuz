//! Watchers: who follows a key without holding a place there, one per
//! connection, and the bound on how many keys a connection watches.
//!
//! A watch is the connection's, whichever actor last asked for it: watching
//! a key again takes the new actor and scope. The bound holds for a batch as
//! a whole, at its reserve ([`watch_batch_fits`]) and again at its admit
//! ([`WatchBudget`]): the connection's watches plus the keys the batch adds,
//! each counted once and a key it already watches not at all, so a batch
//! that would pass it refuses whole, where one-by-one admits would stop
//! partway; a batch holding more entries than the bound, repeats included,
//! refuses at its reserve, so a repeat can't swell the watches in flight.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use serde::Serialize;
use uuid::Uuid;

use super::fanout::Fanout;
use super::target::EvictTarget;
use crate::connection::ConnectionId;
use crate::room_registry::RealtimeScope;

/// One connection's watch of a key.
#[derive(Debug)]
pub struct Watcher {
    pub connection_id: ConnectionId,
    /// The actor that last asked for it.
    pub actor_id: Uuid,
    /// The authority it was admitted under, for eviction.
    pub scope: Option<RealtimeScope>,
}

/// A key's watchers, one per connection, in the order they first watched.
#[derive(Debug, Default)]
pub struct Watchers(Vec<Watcher>);

impl Watchers {
    /// Record the connection's watch, or take the new actor and scope for
    /// the watch it already holds.
    pub fn admit(
        &mut self,
        connection_id: ConnectionId,
        actor_id: Uuid,
        scope: Option<RealtimeScope>,
    ) {
        if let Some(watcher) = self
            .0
            .iter_mut()
            .find(|watcher| watcher.connection_id == connection_id)
        {
            watcher.actor_id = actor_id;
            watcher.scope = scope;
        } else {
            self.0.push(Watcher {
                connection_id,
                actor_id,
                scope,
            });
        }
    }

    /// Remove the watches of `connection_ids`, returning them.
    pub fn remove(&mut self, connection_ids: &[ConnectionId]) -> Vec<Watcher> {
        let (removed, kept): (Vec<Watcher>, Vec<Watcher>) = std::mem::take(&mut self.0)
            .into_iter()
            .partition(|watcher| connection_ids.contains(&watcher.connection_id));
        self.0 = kept;
        removed
    }

    /// Whether no connection watches the key.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every watcher's connection.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.0.iter().map(|watcher| watcher.connection_id)
    }

    /// The connections of the watches admitted as one of `actor_ids`.
    pub fn of_actors<'a>(
        &'a self,
        actor_ids: &'a HashSet<Uuid>,
    ) -> impl Iterator<Item = ConnectionId> + 'a {
        self.0
            .iter()
            .filter(|watcher| actor_ids.contains(&watcher.actor_id))
            .map(|watcher| watcher.connection_id)
    }

    /// The connections of the watches at `key` that `target` names.
    pub fn matching<K: PartialEq>(
        &self,
        target: &EvictTarget<'_, K>,
        key: &K,
    ) -> Vec<ConnectionId> {
        self.0
            .iter()
            .filter(|watcher| target.matches(watcher.actor_id, watcher.scope.as_ref(), key))
            .map(|watcher| watcher.connection_id)
            .collect()
    }
}

/// Tell each of `removed` its watch ended: `method` with `params`, to each
/// watcher's connection alone.
pub fn tell_watches_ended<P: Serialize>(
    fanout: Fanout<'_>,
    removed: &[Watcher],
    method: &str,
    params: &P,
) {
    for watcher in removed {
        fanout.send(&[watcher.connection_id], method, params);
    }
}

/// Whether a batch reserving watches of `keys` fits a connection already
/// watching `watching` under the bound `max` (module doc).
pub fn watch_batch_fits<K: Eq + Hash>(watching: &HashSet<K>, keys: &[K], max: usize) -> bool {
    let added: HashSet<&K> = keys.iter().filter(|key| !watching.contains(*key)).collect();
    keys.len() <= max && watching.len() + added.len() <= max
}

/// The keys a batch's admitted watches add to each connection, checked
/// against the bound once the batch is read (module doc).
#[derive(Debug)]
pub struct WatchBudget<K> {
    added: HashMap<ConnectionId, HashSet<K>>,
}

impl<K> Default for WatchBudget<K> {
    fn default() -> Self {
        Self {
            added: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> WatchBudget<K> {
    /// Count a watch of `key` on a connection already watching `watching`.
    pub fn add(&mut self, connection_id: ConnectionId, watching: &HashSet<K>, key: &K) {
        if !watching.contains(key) {
            self.added
                .entry(connection_id)
                .or_default()
                .insert(key.clone());
        }
    }

    /// Whether every connection's watches, `watching` of each, plus what the
    /// batch adds stay within `max`.
    pub fn fits(&self, max: usize, watching: impl Fn(ConnectionId) -> usize) -> bool {
        self.added
            .iter()
            .all(|(connection_id, keys)| watching(*connection_id) + keys.len() <= max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admit_takes_the_newest_actor_and_scope_per_connection() {
        let mut watchers = Watchers::default();
        let conn = ConnectionId::new(1);
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        let scope = RealtimeScope::new("group");
        watchers.admit(conn, first, None);
        watchers.admit(ConnectionId::new(2), first, None);
        watchers.admit(conn, second, Some(scope.clone()));
        assert_eq!(
            watchers.connections().collect::<Vec<_>>(),
            [1, 2].map(ConnectionId::new)
        );
        let target = EvictTarget::<&str>::Scope(&scope);
        assert_eq!(watchers.matching(&target, &"a"), [conn]);
        let actors = HashSet::from([second]);
        assert_eq!(watchers.of_actors(&actors).collect::<Vec<_>>(), [conn]);
        let removed = watchers.remove(&[conn]);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].actor_id, second);
        assert!(!watchers.is_empty());
        watchers.remove(&[ConnectionId::new(2)]);
        assert!(watchers.is_empty());
    }

    #[test]
    fn a_reserve_counts_each_added_key_once_and_every_entry() {
        let watching = HashSet::from(["a"]);
        assert!(watch_batch_fits(&watching, &["a", "b"], 2));
        assert!(!watch_batch_fits(&watching, &["b", "c"], 2));
        // a repeat adds nothing but still counts against the batch's length
        assert!(watch_batch_fits(&HashSet::new(), &["b", "b"], 2));
        assert!(!watch_batch_fits(&HashSet::new(), &["b", "b", "b"], 2));
    }

    #[test]
    fn an_admit_counts_what_each_connection_adds() {
        let (one, two) = (ConnectionId::new(1), ConnectionId::new(2));
        let watching = HashSet::from(["a"]);
        let mut budget = WatchBudget::default();
        budget.add(one, &watching, &"a");
        budget.add(one, &watching, &"b");
        budget.add(one, &watching, &"b");
        budget.add(two, &HashSet::new(), &"b");
        let counts = |id: ConnectionId| usize::from(id == one);
        assert!(budget.fits(2, counts));
        budget.add(one, &watching, &"c");
        assert!(!budget.fits(2, counts));
    }
}
