//! Watchers: who follows a key without holding a place there, one per
//! connection.
//!
//! A watch is the connection's, whichever actor last asked for it: watching
//! a key again takes the new actor and scope. The bound on a connection's
//! watches is a batch's ([`super::batch`]).

use std::collections::HashSet;

use serde::Serialize;
use uuid::Uuid;

use super::fanout::Fanout;
use super::target::EvictTarget;
use crate::connection::ConnectionId;
use crate::realtime_scope::RealtimeScope;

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
}
