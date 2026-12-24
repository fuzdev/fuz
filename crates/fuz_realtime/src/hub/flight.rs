//! Work in flight: an admission's two phases around a consumer's authorizer.
//!
//! A reserve puts an entry in flight ([`Flight::insert`]) before the
//! authorizer reads anything, and hands its caller a [`FlightTicket`]; the
//! admit takes the entry back out ([`Flight::take`]) and doesn't admit it if
//! something refused it meanwhile. While in flight an entry is reachable: an
//! eviction by its actor, its key, or its actor at its key refuses it, one by a
//! scope, or by its actor in a scope, marks it ([`FlightEntry::poisoned_by`]),
//! since its scope is the verdict's and not known yet; past the registry's
//! bound on marks it is refused outright. A closed connection refuses every
//! entry it has in flight that nothing refused yet
//! ([`Flight::release_connection`]).
//!
//! The ticket's drop removes an entry its owner let go of — any refusal, a
//! cancelled request, a socket closed mid-authorizer — so nothing is left
//! behind. A ticket handed to another registry's admit is removed by the
//! registry that issued it, on the ticket's drop.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use uuid::Uuid;

use super::target::EvictTarget;
use crate::connection::ConnectionId;
use crate::realtime_scope::RealtimeScope;

/// Why an entry in flight will be refused at its admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightRefusal {
    /// An eviction, a withdrawal, a clear, or too many scope marks reached
    /// it.
    Revoked,
    /// Its connection's own later call overtook it, such as a leave.
    Superseded,
    /// Its connection closed.
    ConnectionClosed,
}

/// One entry in flight: who reserved it, on which connection, at which key,
/// and the registry's own `kind` of it.
#[derive(Debug)]
pub struct FlightEntry<K, T> {
    pub connection_id: ConnectionId,
    pub actor_id: Uuid,
    pub key: K,
    pub kind: T,
    /// Why it will be refused at admission, once something refused it.
    pub refused: Option<FlightRefusal>,
    /// Scopes evicted while it was in flight.
    poisoned: Vec<RealtimeScope>,
}

impl<K, T> FlightEntry<K, T> {
    /// Whether `scope`, its verdict's, was evicted while it was in flight.
    pub fn poisoned_by(&self, scope: Option<&RealtimeScope>) -> bool {
        scope.is_some_and(|scope| self.poisoned.contains(scope))
    }

    /// Mark it with an evicted scope, refusing it once it holds `max` marks.
    fn poison(&mut self, scope: &RealtimeScope, max: usize) {
        if self.poisoned.contains(scope) {
            return;
        }
        if self.poisoned.len() >= max {
            self.refused = Some(FlightRefusal::Revoked);
        } else {
            self.poisoned.push(scope.clone());
        }
    }
}

/// The entries in flight, by ticket, and each connection's tickets.
#[derive(Debug)]
pub struct Flight<K, T> {
    entries: HashMap<u64, FlightEntry<K, T>>,
    by_connection: HashMap<ConnectionId, HashSet<u64>>,
    last_ticket: u64,
    /// The most scope marks an entry records before it is refused outright.
    max_poisoned: usize,
}

impl<K: PartialEq, T> Flight<K, T> {
    /// No entries, each recording at most `max_poisoned` scope marks.
    pub fn new(max_poisoned: usize) -> Self {
        Self {
            entries: HashMap::new(),
            by_connection: HashMap::new(),
            last_ticket: 0,
            max_poisoned,
        }
    }

    /// Put an entry in flight, returning its ticket.
    pub fn insert(&mut self, connection_id: ConnectionId, actor_id: Uuid, key: K, kind: T) -> u64 {
        self.last_ticket += 1;
        let ticket = self.last_ticket;
        self.by_connection
            .entry(connection_id)
            .or_default()
            .insert(ticket);
        self.entries.insert(
            ticket,
            FlightEntry {
                connection_id,
                actor_id,
                key,
                kind,
                refused: None,
                poisoned: Vec::new(),
            },
        );
        ticket
    }

    /// Take the entry out of flight, for its admit or because its owner let
    /// it go.
    pub fn take(&mut self, ticket: u64) -> Option<FlightEntry<K, T>> {
        let entry = self.entries.remove(&ticket)?;
        if let Some(tickets) = self.by_connection.get_mut(&entry.connection_id) {
            tickets.remove(&ticket);
            if tickets.is_empty() {
                self.by_connection.remove(&entry.connection_id);
            }
        }
        Some(entry)
    }

    /// Refuse each entry not yet refused that `pick` names, with `refusal`.
    /// Returns how many it refused.
    pub fn refuse_where(
        &mut self,
        refusal: FlightRefusal,
        mut pick: impl FnMut(&FlightEntry<K, T>) -> bool,
    ) -> usize {
        let mut refused = 0;
        for entry in self.entries.values_mut() {
            if entry.refused.is_none() && pick(entry) {
                entry.refused = Some(refusal);
                refused += 1;
            }
        }
        refused
    }

    /// [`Self::refuse_where`] over one connection's entries.
    pub fn refuse_on_connection(
        &mut self,
        connection_id: ConnectionId,
        refusal: FlightRefusal,
        mut pick: impl FnMut(&FlightEntry<K, T>) -> bool,
    ) -> usize {
        let Some(tickets) = self.by_connection.get(&connection_id) else {
            return 0;
        };
        let mut refused = 0;
        for ticket in tickets {
            if let Some(entry) = self.entries.get_mut(ticket)
                && entry.refused.is_none()
                && pick(entry)
            {
                entry.refused = Some(refusal);
                refused += 1;
            }
        }
        refused
    }

    /// The connection closed: refuse every entry it has in flight that nothing
    /// refused yet ([`FlightRefusal::ConnectionClosed`]) and forget its index.
    /// Each entry stays until its ticket is taken.
    pub fn release_connection(&mut self, connection_id: ConnectionId) {
        let Some(tickets) = self.by_connection.remove(&connection_id) else {
            return;
        };
        for ticket in &tickets {
            if let Some(entry) = self.entries.get_mut(ticket)
                && entry.refused.is_none()
            {
                entry.refused = Some(FlightRefusal::ConnectionClosed);
            }
        }
    }

    /// Refuse the entries of an actor, a key, or an actor at a key. An entry's
    /// scope isn't known yet, so a scope target marks every entry not yet
    /// refused with the scope, and an actor-in-scope one every such entry of
    /// the actor. Returns how many it reached.
    pub fn evict(&mut self, target: &EvictTarget<'_, K>) -> usize {
        let max = self.max_poisoned;
        let mut reached = 0;
        for entry in self.entries.values_mut() {
            if entry.refused.is_some() {
                continue;
            }
            match *target {
                EvictTarget::Actor(actor_id) if entry.actor_id == actor_id => {
                    entry.refused = Some(FlightRefusal::Revoked);
                }
                EvictTarget::ActorInKey { actor_id, key }
                    if entry.actor_id == actor_id && entry.key == *key =>
                {
                    entry.refused = Some(FlightRefusal::Revoked);
                }
                EvictTarget::Key(key) if entry.key == *key => {
                    entry.refused = Some(FlightRefusal::Revoked);
                }
                EvictTarget::ActorInScope { actor_id, scope } if entry.actor_id == actor_id => {
                    entry.poison(scope, max);
                }
                EvictTarget::Scope(scope) => entry.poison(scope, max),
                _ => continue,
            }
            reached += 1;
        }
        reached
    }

    /// Entries in flight.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is in flight.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Connections with entries in the per-connection index.
    #[cfg(test)]
    pub fn indexed_connections(&self) -> usize {
        self.by_connection.len()
    }

    /// Entries in flight on one connection.
    #[cfg(test)]
    pub fn on_connection(&self, connection_id: ConnectionId) -> usize {
        self.by_connection
            .get(&connection_id)
            .map_or(0, HashSet::len)
    }
}

/// A registry that removes an entry in flight when its ticket is dropped.
pub trait ForgetTicket: Send + Sync {
    /// Take the entry out of flight, if it is still there.
    fn forget_ticket(&self, ticket: u64);
}

/// The ticket of an entry in flight, held for its admit: dropped unadmitted,
/// it removes its entry from the registry that issued it.
pub struct FlightTicket<R: ForgetTicket> {
    registry: Arc<R>,
    ticket: u64,
    armed: bool,
}

impl<R: ForgetTicket> FlightTicket<R> {
    /// The ticket `ticket` of `registry`, armed: dropped, it removes the
    /// entry.
    pub fn new(registry: &Arc<R>, ticket: u64) -> Self {
        Self {
            registry: Arc::clone(registry),
            ticket,
            armed: true,
        }
    }

    /// Hand the ticket to `registry`'s admit, which removes the entry itself
    /// — or `None` when another registry issued it, which then removes its
    /// own entry on the drop.
    pub fn take(mut self, registry: &R) -> Option<u64> {
        if !std::ptr::eq(Arc::as_ptr(&self.registry), registry) {
            return None;
        }
        self.armed = false;
        Some(self.ticket)
    }
}

impl<R: ForgetTicket> Drop for FlightTicket<R> {
    fn drop(&mut self) {
        if self.armed {
            self.registry.forget_ticket(self.ticket);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use parking_lot::Mutex;

    use super::*;

    /// A connection id no other call answers.
    fn connection() -> ConnectionId {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        ConnectionId::new(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    #[test]
    fn take_leaves_nothing_behind() {
        let mut flight: Flight<&str, ()> = Flight::new(2);
        let conn = connection();
        let a = flight.insert(conn, Uuid::new_v4(), "a", ());
        let b = flight.insert(conn, Uuid::new_v4(), "b", ());
        assert_eq!(flight.on_connection(conn), 2);
        assert_eq!(flight.take(a).map(|entry| entry.key), Some("a"));
        assert!(flight.take(a).is_none());
        assert_eq!(flight.on_connection(conn), 1);
        assert!(flight.take(b).is_some());
        assert!(flight.is_empty());
        assert_eq!(flight.on_connection(conn), 0);
        assert_eq!(flight.indexed_connections(), 0);
    }

    #[test]
    fn refusals_keep_the_first() {
        let mut flight: Flight<&str, ()> = Flight::new(2);
        let conn = connection();
        let actor = Uuid::new_v4();
        let ticket = flight.insert(conn, actor, "a", ());
        let other = flight.insert(connection(), actor, "a", ());
        assert_eq!(
            flight.refuse_on_connection(conn, FlightRefusal::Superseded, |_| true),
            1
        );
        // already refused: neither counted nor overwritten
        assert_eq!(flight.refuse_where(FlightRefusal::Revoked, |_| true), 1);
        flight.release_connection(conn);
        assert_eq!(
            flight.take(ticket).and_then(|entry| entry.refused),
            Some(FlightRefusal::Superseded)
        );
        assert_eq!(
            flight.take(other).and_then(|entry| entry.refused),
            Some(FlightRefusal::Revoked)
        );
    }

    #[test]
    fn release_refuses_the_connections_entries() {
        let mut flight: Flight<&str, ()> = Flight::new(2);
        let conn = connection();
        let ticket = flight.insert(conn, Uuid::new_v4(), "a", ());
        let kept = flight.insert(connection(), Uuid::new_v4(), "a", ());
        flight.release_connection(conn);
        assert_eq!(flight.on_connection(conn), 0);
        assert_eq!(
            flight.take(ticket).and_then(|entry| entry.refused),
            Some(FlightRefusal::ConnectionClosed)
        );
        assert_eq!(flight.take(kept).and_then(|entry| entry.refused), None);
    }

    #[test]
    fn evict_refuses_by_actor_and_key_and_marks_by_scope() {
        let mut flight: Flight<&str, ()> = Flight::new(2);
        let actor = Uuid::new_v4();
        let scopes: Vec<RealtimeScope> = (0..3)
            .map(|i| RealtimeScope::new(format!("s{i}")))
            .collect();
        let ticket = flight.insert(connection(), actor, "a", ());
        assert_eq!(flight.evict(&EvictTarget::Key(&"b")), 0);
        assert_eq!(flight.evict(&EvictTarget::Scope(&scopes[0])), 1);
        // a repeated scope marks once and still counts as reached
        assert_eq!(flight.evict(&EvictTarget::Scope(&scopes[0])), 1);
        assert_eq!(
            flight.evict(&EvictTarget::ActorInScope {
                actor_id: actor,
                scope: &scopes[1],
            }),
            1
        );
        let entry = flight.take(ticket);
        assert!(
            entry
                .as_ref()
                .is_some_and(|e| e.poisoned_by(Some(&scopes[1])))
        );
        assert!(
            entry
                .as_ref()
                .is_some_and(|e| !e.poisoned_by(Some(&scopes[2])))
        );
        assert!(entry.as_ref().is_some_and(|e| !e.poisoned_by(None)));
        assert_eq!(entry.and_then(|e| e.refused), None);

        // past the bound on marks it is refused outright
        let ticket = flight.insert(connection(), actor, "a", ());
        for scope in &scopes {
            flight.evict(&EvictTarget::Scope(scope));
        }
        assert_eq!(
            flight.take(ticket).and_then(|e| e.refused),
            Some(FlightRefusal::Revoked)
        );

        let ticket = flight.insert(connection(), actor, "a", ());
        assert_eq!(
            flight.evict(&EvictTarget::ActorInKey {
                actor_id: actor,
                key: &"a",
            }),
            1
        );
        // a refused entry is reached no more
        assert_eq!(flight.evict(&EvictTarget::Actor(actor)), 0);
        assert_eq!(
            flight.take(ticket).and_then(|e| e.refused),
            Some(FlightRefusal::Revoked)
        );
    }

    #[derive(Default)]
    struct Forgets(Mutex<Vec<u64>>);

    impl ForgetTicket for Forgets {
        fn forget_ticket(&self, ticket: u64) {
            self.0.lock().push(ticket);
        }
    }

    fn forgotten(registry: &Forgets) -> Vec<u64> {
        registry.0.lock().clone()
    }

    #[test]
    fn ticket_drop_forgets_unless_taken_by_its_registry() {
        let registry = Arc::new(Forgets::default());
        let other = Arc::new(Forgets::default());
        drop(FlightTicket::new(&registry, 1));
        assert_eq!(forgotten(&registry), [1]);
        assert_eq!(FlightTicket::new(&registry, 2).take(&registry), Some(2));
        assert_eq!(forgotten(&registry), [1]);
        // another registry's admit leaves it to the issuer's drop
        assert_eq!(FlightTicket::new(&registry, 3).take(&other), None);
        assert_eq!(forgotten(&registry), [1, 3]);
        assert!(forgotten(&other).is_empty());
    }
}
