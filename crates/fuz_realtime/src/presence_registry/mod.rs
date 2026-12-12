//! Presence sets over the WebSocket registry: a set's watchers hear the
//! set's publishes and who is present.
//!
//! A set is a key ([`PresenceSetId`]) the consumer chooses — e.g. a group
//! keyed by its id — holding **holds** and **watches**. A hold is one actor's
//! place in the set on one connection, keyed by connection and actor (a
//! connection whose requests act as different actors of one account, the
//! dispatcher's `acting` selector, holds once per actor). An actor is
//! **present** while it has any hold, so a person with three tabs open is
//! present once: a second connection of the same actor adds a hold, and the
//! actor stays present until its last hold ends. That is where presence
//! differs from a room, whose newer join takes over the seat, since a seat
//! is one addressable endpoint in a call; a presence set has no endpoints,
//! only who is there. A watch is one per connection and set, whichever actor
//! last asked for it, and it is the set's audience: watchers hear who
//! becomes present and who stops being present, and what the consumer
//! publishes to the set. A hold alone hears nothing of the set.
//!
//! The verbs over it — `presence_watch`, `presence_hold`, and their
//! partners, with the consumer's authorizer — are `fuz_actions`' `presence`
//! module; this crate holds the state and the fan-out, and no `ActionSpec`
//! knowledge. The registry is composed of the crate's building blocks for a
//! registry over the connection registry (`crate::hub`), as the room registry
//! is. Sets live in memory and die with the process.
//!
//! ## One lock, one order
//!
//! Sets, holds, watches, work in flight, and the per-connection indexes sit
//! under one `parking_lot::Mutex`. Every notification is queued under it,
//! through [`ConnectionRegistry`]'s non-blocking sends, so each set's events
//! carry a `seq` that orders them: one counter per set, bumped by
//! `presence_joined` and `presence_left` alone — a further hold, a hold's
//! end that leaves its actor present, a watch, and a publish move nothing.
//! A watch answers the set's current `seq`, and a client drops the events
//! at or below it. A set with no one present and no watches is deleted; a
//! new one starts its `seq` again at zero. Order across sets is unspecified.
//!
//! ## Two phases
//!
//! A hold and a watch run in batches, each as a reserve
//! ([`PresenceRegistry::reserve_holds`], [`PresenceRegistry::reserve_watches`]),
//! the consumer's authorizer reading once for the batch, then an admit
//! ([`PresenceRegistry::admit_holds`], [`PresenceRegistry::admit_watches`]),
//! as a room's watches run (the room registry's module doc, "Two-phase
//! join", holds the argument): an eviction committing while the authorizer
//! reads still reaches the batch's entries in flight. Each bound —
//! [`PresenceRegistryOptions::max_watches_per_connection`] and
//! [`PresenceRegistryOptions::max_holds_per_connection`] — holds for a batch
//! as a whole, refusing it whole ([`PresenceError::WatchLimit`],
//! [`PresenceError::HoldLimit`]); an entry an eviction or the connection's
//! own release reached in flight is answered absent and the rest admitted. A
//! closed socket refuses the batch.
//!
//! A hold of a set the connection already holds as that actor answers held
//! and changes nothing, its scope kept. The cap,
//! [`PresenceRegistryOptions::max_present_per_set`], counts actors present:
//! a further hold of an actor already present is never refused as full, and
//! a verdict's `max_present` lowers the cap only for a new actor (a `0`
//! admits no one new). A hold refused as full is answered absent.
//!
//! ## Departures
//!
//! An actor's first hold in a set tells the watchers `presence_joined`;
//! later holds are silent. A hold ending tells them `presence_left` only
//! when it was the actor's last, and a call ending several of an actor's
//! holds in a set (a withdrawal, an eviction) tells them once. So the set
//! learns who is present and never how many holds anyone has.
//!
//! - [`PresenceRegistry::leave`] ends the connection's own hold as an actor,
//!   and refuses that hold in flight.
//! - [`PresenceRegistry::withdraw`] ends an actor's holds in a set on every
//!   connection and its holds in flight there, keeping its watches: for a
//!   hold the actor chose (appearing online), taken back when it does.
//! - [`PresenceRegistry::evict`] is the consumer's call when its own
//!   authority changes, made after the change commits: by actor, actor within
//!   a scope, actor within a set, set, or scope ([`PresenceEvictTarget`]),
//!   over holds, watches, and work in flight alike. A scope matches each hold
//!   by the scope it was admitted under, so an eviction reaching only some of
//!   an actor's holds is silent to the set while the actor stays present.
//! - A disconnect releases the connection's holds, watches, and work in
//!   flight: the first thing a connection reserves arms one waiter on its
//!   socket token for the connection's life.
//!
//! ## Who hears why
//!
//! The set hears only `presence_joined` and `presence_left`, never a reason.
//! Why goes only to the connection that lost something: `presence_hold_lost`
//! (`{set_id, actor_id, reason}`, [`PresenceHoldLostReason`]) once per
//! connection and actor whose hold the server ended, by an eviction or a
//! withdrawal, whether or not the actor stays present through another hold —
//! otherwise a tab whose hold ended while another tab keeps its person
//! present would never learn it; the `actor_id` says which of a connection's
//! actors lost it, since a connection holds a set once per actor —
//! and `presence_watch_ended` ([`PresenceWatchEndedReason`]) to each watch an
//! eviction ended. A connection's own release, unwatch, and disconnect tell
//! it nothing.
//!
//! ## Publish
//!
//! [`PresenceRegistry::publish`] is the consumer's own notification to a
//! set's watchers, once per connection, with no `seq`;
//! [`PresenceRegistry::publish_to_actors`] narrows it to the watches admitted
//! as one of the named actors. Both run under the same lock as
//! [`PresenceRegistry::evict`], so a publish made after the evict call never
//! reaches the evicted watch; one made before it may.
//!
//! The lock orders the calls, not the commits behind them: a write that
//! commits after the evicting one, but publishes before that request's
//! evict runs, still reaches the evicted watch, a window bounded by the
//! evicting request's effect drain. A consumer that needs such a write never
//! to reach the evicted orders its own publishes against its evictions (a
//! lock per group, say, that an eviction holds until it has run). A
//! connection may also hear a publish before its own watch's answer arrives;
//! a published notification that needs ordering carries its own. Likewise a
//! `presence_hold_lost` or `presence_watch_ended` may arrive before the
//! answer that admitted the hold or watch it ends: a client applies each when
//! it arrives and never takes a set back from a later answer.
//!
//! A consumer's method must not start with any of
//! [`PRESENCE_RESERVED_METHOD_PREFIXES`] — the presence registry's own
//! notifications' and the room registry's — so nothing published on a socket
//! passes for a presence or room event.
//!
//! ## Bounds
//!
//! Actors present per set, watches and holds per connection, work in flight
//! by the connection's in-flight request cap, and waiters at one per
//! connection.

mod types;

#[cfg(test)]
mod tests;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::Serialize;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::connection::ConnectionId;
use crate::connection_registry::ConnectionRegistry;
use crate::hub::batch::{self, BatchBudget};
use crate::hub::fanout::{self, Fanout, FrameError};
use crate::hub::flight::{Flight, FlightEntry, FlightRefusal, FlightTicket, ForgetTicket};
use crate::hub::target::EvictTarget;
use crate::hub::waiter::{ReleaseConnection, Waiters};
use crate::hub::watchers::{self, Watchers};
use crate::realtime_scope::{EvictReason, MAX_POISONED_SCOPES, RealtimeScope};

pub use types::{
    DEFAULT_PRESENCE_MAX_HOLDS_PER_CONNECTION, DEFAULT_PRESENCE_MAX_PRESENT_PER_SET,
    DEFAULT_PRESENCE_MAX_WATCHES_PER_CONNECTION, PRESENCE_HOLD_LOST_METHOD, PRESENCE_JOINED_METHOD,
    PRESENCE_LEFT_METHOD, PRESENCE_RESERVED_METHOD_PREFIXES, PRESENCE_SET_ID_MAX_LENGTH,
    PRESENCE_WATCH_ENDED_METHOD, PresenceError, PresenceEvictTarget, PresenceEvicted, PresenceHeld,
    PresenceHoldLostReason, PresenceMember, PresencePublishError, PresenceRegistryOptions,
    PresenceSetId, PresenceSetIdError, PresenceSnapshot, PresenceWatchEndedReason,
    PresenceWithdrawn,
};

/// What the authorizer's verdict adds to a hold at admission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresenceHoldAdmit {
    /// The authority the hold is admitted under, for eviction.
    pub scope: Option<RealtimeScope>,
    /// The cap on actors present for this hold, below the registry's,
    /// applied only when the hold would make its actor present; `None` keeps
    /// the registry's.
    pub max_present: Option<usize>,
}

/// The presence registry: see the module doc.
///
/// Build one over the connection registry its WebSocket endpoint uses
/// (`Arc::new(PresenceRegistry::new(Arc::clone(&connections), options))`);
/// a connection id from any other registry names no socket here. Its
/// reserves spawn a task, so they run inside a tokio runtime.
#[derive(Debug)]
pub struct PresenceRegistry {
    connections: Arc<ConnectionRegistry>,
    options: PresenceRegistryOptions,
    state: Mutex<State>,
    /// Disconnect waiters — one per connection that ever reserved.
    waiters: Waiters,
}

impl PresenceRegistry {
    /// An empty registry over `connections`.
    #[must_use]
    pub fn new(connections: Arc<ConnectionRegistry>, options: PresenceRegistryOptions) -> Self {
        Self {
            connections,
            options,
            state: Mutex::new(State::new()),
            waiters: Waiters::default(),
        }
    }

    /// The registry's options.
    #[must_use]
    pub const fn options(&self) -> &PresenceRegistryOptions {
        &self.options
    }

    /// Phase one of a batch of holds by `actor_id` on one connection, all or
    /// none (module doc, "Two phases"): each of `set_ids` in flight, in
    /// order, under one lock.
    ///
    /// # Errors
    ///
    /// [`PresenceError::ConnectionClosed`]; [`PresenceError::HoldLimit`] when
    /// `set_ids` holds more entries than the bound, repeats included, or the
    /// connection's holds and the sets the batch adds for the actor (each
    /// counted once, a set it holds already not at all) would pass the
    /// bound. Nothing is reserved then.
    pub fn reserve_holds(
        self: &Arc<Self>,
        connection_id: ConnectionId,
        actor_id: Uuid,
        set_ids: Vec<PresenceSetId>,
    ) -> Result<Vec<PendingHold>, PresenceError> {
        let max = self.options.max_holds_per_connection;
        let tickets: Vec<u64> = {
            let mut guard = self.state.lock();
            let state = &mut *guard;
            let conn = self.connection_entry(state, connection_id)?;
            let holds = &conn.holds;
            if !batch::batch_fits(
                holds.len(),
                |set_id: &PresenceSetId| holds.contains(&(set_id.clone(), actor_id)),
                &set_ids,
                max,
            ) {
                return Err(PresenceError::HoldLimit);
            }
            set_ids
                .iter()
                .map(|set_id| {
                    state
                        .flight
                        .insert(connection_id, actor_id, set_id.clone(), PendingKind::Hold)
                })
                .collect()
        };
        Ok(tickets
            .into_iter()
            .zip(set_ids)
            .map(|(ticket, set_id)| PendingHold {
                ticket: FlightTicket::new(self, ticket),
                set_id,
            })
            .collect())
    }

    /// Phase two of a batch of holds, each with its verdict: all admitted or
    /// none against the bound, under one lock (module doc, "Two phases").
    /// Answers each hold in the order given, `None` for one an eviction or
    /// the connection's own release reached in flight (or another
    /// registry's), or one refused as full; the rest are admitted. A hold the
    /// connection already has as that actor answers held, unchanged. Every
    /// hold leaves flight, whatever the answer.
    ///
    /// # Errors
    ///
    /// [`PresenceError::ConnectionClosed`] when a hold's socket closed;
    /// [`PresenceError::HoldLimit`] when a connection's holds and the batch's
    /// admitted holds would pass the bound. Nothing is admitted then.
    pub fn admit_holds(
        &self,
        holds: Vec<(PendingHold, PresenceHoldAdmit)>,
    ) -> Result<Vec<Option<PresenceHeld>>, PresenceError> {
        // another registry's ticket releases itself there on its drop
        let tickets: Vec<(Option<u64>, PresenceHoldAdmit)> = holds
            .into_iter()
            .map(|(pending, admit)| (pending.ticket.take(self), admit))
            .collect();
        let max = self.options.max_holds_per_connection;
        let cap = self.options.max_present_per_set.get();
        let out = Fanout(&self.connections);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        // every hold leaves flight whatever the answer
        let entries: Vec<Option<(Pending, PresenceHoldAdmit)>> = tickets
            .into_iter()
            .map(|(ticket, admit)| {
                ticket
                    .and_then(|ticket| state.flight.take(ticket))
                    .map(|entry| (entry, admit))
            })
            .collect();
        let mut budget: BatchBudget<(PresenceSetId, Uuid)> = BatchBudget::default();
        let admitted = batch::admissible(
            entries,
            |admit: &PresenceHoldAdmit| admit.scope.as_ref(),
            |kind| matches!(kind, PendingKind::Hold),
            |entry| match state.connections.get(&entry.connection_id) {
                Some(conn) if !conn.signal.is_cancelled() => {
                    let key = (entry.key.clone(), entry.actor_id);
                    budget.add(entry.connection_id, conn.holds.contains(&key), &key);
                    true
                }
                _ => false,
            },
        )
        .map_err(refusal_error)?;
        let holding = |connection_id: ConnectionId| {
            state
                .connections
                .get(&connection_id)
                .map_or(0, |conn| conn.holds.len())
        };
        if !budget.fits(max, holding) {
            return Err(PresenceError::HoldLimit);
        }
        Ok(admitted
            .into_iter()
            .map(|entry| entry.and_then(|(entry, admit)| state.hold(out, entry, admit, cap)))
            .collect())
    }

    /// End `actor_id`'s hold of the set on the connection, and refuse that
    /// actor's holds of the set still in flight on it. The set hears
    /// `presence_left` only when that was the actor's last hold; the
    /// connection hears nothing. Another actor's hold on the same connection
    /// is untouched. Idempotent; `true` when it ended or refused anything.
    pub fn leave(
        &self,
        connection_id: ConnectionId,
        actor_id: Uuid,
        set_id: &PresenceSetId,
    ) -> bool {
        let out = Fanout(&self.connections);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let Some(conn) = state.connections.get(&connection_id) else {
            return false;
        };
        let held = conn.holds.contains(&(set_id.clone(), actor_id));
        let superseded = state.flight.refuse_on_connection(
            connection_id,
            FlightRefusal::Superseded,
            |pending| pending.is_hold(actor_id, set_id),
        );
        if held {
            state.remove(
                out,
                set_id,
                |actor, hold| actor == actor_id && hold.connection_id == connection_id,
                &[],
                Departure::Left,
            );
        }
        superseded > 0 || held
    }

    /// Whether the connection holds the set as `actor_id` — a consumer's
    /// check before it reads, so a repeated hold reads nothing.
    #[must_use]
    pub fn holds(
        &self,
        connection_id: ConnectionId,
        actor_id: Uuid,
        set_id: &PresenceSetId,
    ) -> bool {
        self.state
            .lock()
            .connections
            .get(&connection_id)
            .is_some_and(|conn| conn.holds.contains(&(set_id.clone(), actor_id)))
    }

    /// Phase one of a batch of watches on one connection, all or none
    /// (module doc, "Two phases"): each of `set_ids` in flight, in order,
    /// under one lock.
    ///
    /// # Errors
    ///
    /// [`PresenceError::ConnectionClosed`]; [`PresenceError::WatchLimit`]
    /// when `set_ids` holds more entries than the bound, repeats included, or
    /// the connection's watches and the sets the batch adds would pass the
    /// bound. Nothing is reserved then.
    pub fn reserve_watches(
        self: &Arc<Self>,
        connection_id: ConnectionId,
        actor_id: Uuid,
        set_ids: Vec<PresenceSetId>,
    ) -> Result<Vec<PendingPresenceWatch>, PresenceError> {
        let max = self.options.max_watches_per_connection;
        let tickets: Vec<u64> = {
            let mut guard = self.state.lock();
            let state = &mut *guard;
            let conn = self.connection_entry(state, connection_id)?;
            let watching = &conn.watches;
            if !batch::batch_fits(
                watching.len(),
                |set_id| watching.contains(set_id),
                &set_ids,
                max,
            ) {
                return Err(PresenceError::WatchLimit);
            }
            set_ids
                .iter()
                .map(|set_id| {
                    state
                        .flight
                        .insert(connection_id, actor_id, set_id.clone(), PendingKind::Watch)
                })
                .collect()
        };
        Ok(tickets
            .into_iter()
            .zip(set_ids)
            .map(|(ticket, set_id)| PendingPresenceWatch {
                ticket: FlightTicket::new(self, ticket),
                set_id,
            })
            .collect())
    }

    /// Phase two of a batch of watches, each with its verdict's scope: all
    /// admitted or none, under one lock. From now on each admitted watch's
    /// connection hears its set's events and publishes. Answers each watch's
    /// snapshot in the order given, `None` for one an eviction reached in
    /// flight (or another registry's); watching a set already watched
    /// answers its snapshot again and takes the new actor and scope. Every
    /// watch leaves flight, whatever the answer.
    ///
    /// # Errors
    ///
    /// [`PresenceError::ConnectionClosed`] when a watch's socket closed;
    /// [`PresenceError::WatchLimit`] when a connection's watches and the
    /// batch's admitted watches would pass the bound. Nothing is admitted
    /// then.
    pub fn admit_watches(
        &self,
        watches: Vec<(PendingPresenceWatch, Option<RealtimeScope>)>,
    ) -> Result<Vec<Option<PresenceSnapshot>>, PresenceError> {
        let tickets: Vec<(Option<u64>, Option<RealtimeScope>)> = watches
            .into_iter()
            .map(|(pending, scope)| (pending.ticket.take(self), scope))
            .collect();
        let max = self.options.max_watches_per_connection;
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let entries: Vec<Option<(Pending, Option<RealtimeScope>)>> = tickets
            .into_iter()
            .map(|(ticket, scope)| {
                ticket
                    .and_then(|ticket| state.flight.take(ticket))
                    .map(|entry| (entry, scope))
            })
            .collect();
        let mut budget: BatchBudget<PresenceSetId> = BatchBudget::default();
        let admitted = batch::admissible(
            entries,
            Option::as_ref,
            |kind| matches!(kind, PendingKind::Watch),
            |entry| match state.connections.get(&entry.connection_id) {
                Some(conn) if !conn.signal.is_cancelled() => {
                    budget.add(
                        entry.connection_id,
                        conn.watches.contains(&entry.key),
                        &entry.key,
                    );
                    true
                }
                _ => false,
            },
        )
        .map_err(refusal_error)?;
        let watching = |connection_id: ConnectionId| {
            state
                .connections
                .get(&connection_id)
                .map_or(0, |conn| conn.watches.len())
        };
        if !budget.fits(max, watching) {
            return Err(PresenceError::WatchLimit);
        }
        Ok(admitted
            .into_iter()
            .map(|entry| entry.map(|(entry, scope)| state.watch(entry, scope)))
            .collect())
    }

    /// Stop the connection's watch of the set, telling it nothing.
    /// Idempotent; `true` when it was watching. A watch still in flight is
    /// untouched — a client stops one by cancelling its request.
    pub fn unwatch(&self, connection_id: ConnectionId, set_id: &PresenceSetId) -> bool {
        let out = Fanout(&self.connections);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let watching = state
            .connections
            .get(&connection_id)
            .is_some_and(|conn| conn.watches.contains(set_id));
        if watching {
            state.remove(out, set_id, |_, _| false, &[connection_id], Departure::Left);
        }
        watching
    }

    /// End `actor_id`'s holds of `set_id` on every connection, whatever
    /// their scope, and refuse its holds of the set in flight, keeping its
    /// watches there and its watches in flight (module doc, "Departures").
    /// Each connection that lost a hold hears `presence_hold_lost` naming
    /// the actor, with reason `withdrawn`; the set hears one `presence_left`.
    ///
    /// For a hold the actor holds by its own choice, which the consumer takes
    /// back when the actor does (a member hiding from a roster), made after
    /// that change commits, as an eviction is.
    pub fn withdraw(&self, actor_id: Uuid, set_id: &PresenceSetId) -> PresenceWithdrawn {
        let out = Fanout(&self.connections);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let pending = state
            .flight
            .refuse_where(FlightRefusal::Revoked, |pending| {
                pending.is_hold(actor_id, set_id)
            });
        let holds = state.remove(
            out,
            set_id,
            |actor, _| actor == actor_id,
            &[],
            Departure::Withdrawn,
        );
        PresenceWithdrawn { holds, pending }
    }

    /// Remove the holds and watches `target` names, and refuse its holds and
    /// watches in flight (module doc, "Departures"). Each connection and
    /// actor that lost a hold hears `presence_hold_lost`, and each removed watch
    /// `presence_watch_ended`, with `reason`; the set hears `presence_left`
    /// for each actor left with no hold, with no reason.
    ///
    /// Work in flight has no scope until its verdict, so a scope target marks
    /// it instead, and its admit leaves it out when its verdict's scope is
    /// that one.
    pub fn evict(&self, target: &PresenceEvictTarget, reason: EvictReason) -> PresenceEvicted {
        let out = Fanout(&self.connections);
        let target = EvictTarget::from(target);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let mut evicted = PresenceEvicted {
            pending: state.flight.evict(&target),
            ..PresenceEvicted::default()
        };
        let set_ids: Vec<PresenceSetId> = match target.key() {
            Some(set_id) => vec![set_id.clone()],
            None => state.sets.keys().cloned().collect(),
        };
        for set_id in set_ids {
            let Some(set) = state.sets.get(&set_id) else {
                continue;
            };
            let watchers = set.watchers.matching(&target, &set_id);
            let any_hold = set.present.iter().any(|present| {
                present
                    .holds
                    .iter()
                    .any(|hold| target.matches(present.actor_id, hold.scope.as_ref(), &set_id))
            });
            if !any_hold && watchers.is_empty() {
                continue;
            }
            evicted.watches += watchers.len();
            evicted.holds += state.remove(
                out,
                &set_id,
                |actor, hold| target.matches(actor, hold.scope.as_ref(), &set_id),
                &watchers,
                Departure::Evicted(reason),
            );
        }
        evicted
    }

    /// Send the server's own notification, `method` with `params` as given,
    /// to every watcher of the set, once per connection (module doc,
    /// "Publish"). Returns how many connections took the frame; a missing
    /// set sends nothing and answers `0`.
    ///
    /// # Errors
    ///
    /// [`PresencePublishError::ReservedMethod`] when `method` starts with one
    /// of [`PRESENCE_RESERVED_METHOD_PREFIXES`], or
    /// [`PresencePublishError::Serialize`] when `params` fail to serialize;
    /// either way nothing is sent.
    pub fn publish(
        &self,
        set_id: &PresenceSetId,
        method: &str,
        params: &impl Serialize,
    ) -> Result<usize, PresencePublishError> {
        // serialized before the lock: the frame is the caller's, not the set's
        let frame = publish_frame(method, params)?;
        let state = self.state.lock();
        let Some(set) = state.sets.get(set_id) else {
            return Ok(0);
        };
        Ok(Fanout(&self.connections)
            .send_frame(&fanout::recipients(set.watchers.connections()), frame))
    }

    /// [`Self::publish`] to the set's watches admitted as one of
    /// `actor_ids`, once per connection (module doc, "Publish"). Returns how
    /// many connections took the frame; a missing set, or an empty
    /// `actor_ids`, sends nothing and answers `0`.
    ///
    /// # Errors
    ///
    /// As [`Self::publish`], checked before the set is read, so an empty set
    /// of actors still refuses a reserved method.
    pub fn publish_to_actors(
        &self,
        set_id: &PresenceSetId,
        actor_ids: &HashSet<Uuid>,
        method: &str,
        params: &impl Serialize,
    ) -> Result<usize, PresencePublishError> {
        let frame = publish_frame(method, params)?;
        if actor_ids.is_empty() {
            return Ok(0);
        }
        let state = self.state.lock();
        let Some(set) = state.sets.get(set_id) else {
            return Ok(0);
        };
        Ok(Fanout(&self.connections).send_frame(
            &fanout::recipients(set.watchers.of_actors(actor_ids)),
            frame,
        ))
    }

    /// The actors present in the set as of its current `seq`, or `None` when
    /// no set by that id exists (no one present and no watches).
    #[must_use]
    pub fn snapshot(&self, set_id: &PresenceSetId) -> Option<PresenceSnapshot> {
        let state = self.state.lock();
        state.sets.get(set_id).map(|set| set.snapshot(set_id))
    }

    /// Drop every set, hold, and watch, telling no one, and refuse every
    /// hold and watch in flight. For a test server's reset between cases;
    /// the connections' disconnect waiters stay armed.
    pub fn clear(&self) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        state.sets.clear();
        state.flight.refuse_where(FlightRefusal::Revoked, |_| true);
        for conn in state.connections.values_mut() {
            conn.holds.clear();
            conn.watches.clear();
        }
    }

    /// The connection's entry, created — with its disconnect waiter armed —
    /// on its first reserve.
    fn connection_entry<'s>(
        self: &Arc<Self>,
        state: &'s mut State,
        connection_id: ConnectionId,
    ) -> Result<&'s mut ConnectionPresence, PresenceError> {
        match state.connections.entry(connection_id) {
            Entry::Occupied(entry) => {
                let conn = entry.into_mut();
                if conn.signal.is_cancelled() {
                    Err(PresenceError::ConnectionClosed)
                } else {
                    Ok(conn)
                }
            }
            Entry::Vacant(entry) => {
                let signal = self
                    .waiters
                    .arm(self, &self.connections, connection_id)
                    .ok_or(PresenceError::ConnectionClosed)?;
                Ok(entry.insert(ConnectionPresence {
                    signal,
                    holds: HashSet::new(),
                    watches: HashSet::new(),
                }))
            }
        }
    }

    /// Disconnect waiters alive.
    #[cfg(test)]
    fn live_waiters(&self) -> usize {
        self.waiters.live()
    }

    /// Holds and watches in flight.
    #[cfg(test)]
    fn in_flight(&self) -> usize {
        self.state.lock().flight.len()
    }
}

impl ReleaseConnection for PresenceRegistry {
    /// Release everything a closed connection holds: its holds (the set
    /// hears `presence_left` for each actor it held last), watches, and work
    /// in flight.
    fn release_connection(&self, connection_id: ConnectionId) {
        let out = Fanout(&self.connections);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let Some(conn) = state.connections.remove(&connection_id) else {
            return;
        };
        state.flight.release_connection(connection_id);
        for set_id in &conn.watches {
            state.remove(
                out,
                set_id,
                |_, _| false,
                &[connection_id],
                Departure::Disconnected,
            );
        }
        let held: HashSet<&PresenceSetId> = conn.holds.iter().map(|(set_id, _)| set_id).collect();
        for set_id in held {
            state.remove(
                out,
                set_id,
                |_, hold| hold.connection_id == connection_id,
                &[],
                Departure::Disconnected,
            );
        }
    }
}

impl ForgetTicket for PresenceRegistry {
    /// Remove a hold or watch in flight that its owner let go of.
    fn forget_ticket(&self, ticket: u64) {
        self.state.lock().flight.take(ticket);
    }
}

/// A hold in flight, between [`PresenceRegistry::reserve_holds`] and
/// [`PresenceRegistry::admit_holds`]. Dropping it — any refusal, a cancelled
/// request, a socket closed mid-authorizer — removes it.
#[must_use = "admit it with `PresenceRegistry::admit_holds`; dropping it withdraws the hold"]
pub struct PendingHold {
    ticket: FlightTicket<PresenceRegistry>,
    set_id: PresenceSetId,
}

impl PendingHold {
    /// The set the hold is for.
    #[must_use]
    pub const fn set_id(&self) -> &PresenceSetId {
        &self.set_id
    }
}

impl std::fmt::Debug for PendingHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingHold")
            .field("set_id", &self.set_id)
            .finish_non_exhaustive()
    }
}

/// A watch in flight, between [`PresenceRegistry::reserve_watches`] and
/// [`PresenceRegistry::admit_watches`]. Dropping it removes it.
#[must_use = "admit it with `PresenceRegistry::admit_watches`; dropping it withdraws the watch"]
pub struct PendingPresenceWatch {
    ticket: FlightTicket<PresenceRegistry>,
    set_id: PresenceSetId,
}

impl PendingPresenceWatch {
    /// The set the watch is for.
    #[must_use]
    pub const fn set_id(&self) -> &PresenceSetId {
        &self.set_id
    }
}

impl std::fmt::Debug for PendingPresenceWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPresenceWatch")
            .field("set_id", &self.set_id)
            .finish_non_exhaustive()
    }
}

/// A publish's frame, `method` with `params`, or why it can't be sent.
fn publish_frame(method: &str, params: &impl Serialize) -> Result<String, PresencePublishError> {
    fanout::publish_frame(PRESENCE_RESERVED_METHOD_PREFIXES, method, params).map_err(|e| match e {
        FrameError::ReservedMethod => PresencePublishError::ReservedMethod {
            method: method.to_owned(),
        },
        FrameError::Serialize(e) => PresencePublishError::Serialize(e),
    })
}

/// The batch's refusal for an entry whose connection closed, the one
/// refusal a batch answers whole.
const fn refusal_error(_refusal: FlightRefusal) -> PresenceError {
    PresenceError::ConnectionClosed
}

impl<'a> From<&'a PresenceEvictTarget> for EvictTarget<'a, PresenceSetId> {
    fn from(target: &'a PresenceEvictTarget) -> Self {
        match target {
            PresenceEvictTarget::Actor(actor_id) => Self::Actor(*actor_id),
            PresenceEvictTarget::ActorInScope { actor_id, scope } => Self::ActorInScope {
                actor_id: *actor_id,
                scope,
            },
            PresenceEvictTarget::ActorInSet { actor_id, set_id } => Self::ActorInKey {
                actor_id: *actor_id,
                key: set_id,
            },
            PresenceEvictTarget::Set(set_id) => Self::Key(set_id),
            PresenceEvictTarget::Scope(scope) => Self::Scope(scope),
        }
    }
}

// -- notification params ------------------------------------------------------

#[derive(Serialize)]
struct JoinedParams<'a> {
    set_id: &'a PresenceSetId,
    seq: u64,
    member: PresenceMember,
}

#[derive(Serialize)]
struct LeftParams<'a> {
    set_id: &'a PresenceSetId,
    seq: u64,
    actor_id: Uuid,
}

#[derive(Serialize)]
struct HoldLostParams<'a> {
    set_id: &'a PresenceSetId,
    actor_id: Uuid,
    reason: PresenceHoldLostReason,
}

#[derive(Serialize)]
struct WatchEndedParams<'a> {
    set_id: &'a PresenceSetId,
    reason: PresenceWatchEndedReason,
}

// -- state --------------------------------------------------------------------

#[derive(Debug)]
struct State {
    sets: HashMap<PresenceSetId, Set>,
    connections: HashMap<ConnectionId, ConnectionPresence>,
    /// Holds and watches in flight.
    flight: Flight<PresenceSetId, PendingKind>,
}

#[derive(Debug, Default)]
struct Set {
    seq: u64,
    /// Each actor present, in the order it became present.
    present: Vec<Present>,
    watchers: Watchers,
}

/// An actor present in a set, and the holds that keep it there.
#[derive(Debug)]
struct Present {
    actor_id: Uuid,
    /// Never empty while the actor is present.
    holds: Vec<Hold>,
}

/// One connection's hold of a set as an actor.
#[derive(Debug)]
struct Hold {
    connection_id: ConnectionId,
    /// The authority it was admitted under, for eviction.
    scope: Option<RealtimeScope>,
}

/// What one connection holds.
#[derive(Debug)]
struct ConnectionPresence {
    /// The socket token its waiter waits on.
    signal: CancellationToken,
    /// Each set it holds, with the actor it holds it as.
    holds: HashSet<(PresenceSetId, Uuid)>,
    watches: HashSet<PresenceSetId>,
}

/// A hold or watch in flight.
type Pending = FlightEntry<PresenceSetId, PendingKind>;

/// What a set's entry in flight is.
#[derive(Debug)]
enum PendingKind {
    Hold,
    Watch,
}

impl Pending {
    /// Whether it is `actor_id`'s hold of `set_id`.
    fn is_hold(&self, actor_id: Uuid, set_id: &PresenceSetId) -> bool {
        self.key == *set_id && self.actor_id == actor_id && matches!(self.kind, PendingKind::Hold)
    }
}

/// Why holds and watches leave a set: what [`State::remove`] tells the
/// connections that lost them. The set hears each actor left with no hold as
/// `presence_left`, with no reason, whatever the departure.
#[derive(Debug, Clone, Copy)]
enum Departure {
    /// The connection released its hold or stopped watching: no one hears
    /// why.
    Left,
    /// The socket closed: no one hears why.
    Disconnected,
    /// The consumer evicted: holds and watches hear why.
    Evicted(EvictReason),
    /// The consumer withdrew the actor's holds: the holds hear it.
    Withdrawn,
}

impl Departure {
    /// What `presence_hold_lost` tells a connection that lost a hold, if it
    /// hears.
    fn hold_lost(self) -> Option<PresenceHoldLostReason> {
        match self {
            Self::Left | Self::Disconnected => None,
            Self::Evicted(reason) => Some(reason.into()),
            Self::Withdrawn => Some(PresenceHoldLostReason::Withdrawn),
        }
    }

    /// What `presence_watch_ended` tells a removed watcher, if it hears.
    fn watch_ended(self) -> Option<PresenceWatchEndedReason> {
        match self {
            Self::Evicted(reason) => Some(reason.into()),
            Self::Left | Self::Disconnected | Self::Withdrawn => None,
        }
    }
}

impl Set {
    const fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    const fn is_empty(&self) -> bool {
        self.present.is_empty() && self.watchers.is_empty()
    }

    fn snapshot(&self, set_id: &PresenceSetId) -> PresenceSnapshot {
        PresenceSnapshot {
            set_id: set_id.clone(),
            seq: self.seq,
            members: self
                .present
                .iter()
                .map(|present| PresenceMember {
                    actor_id: present.actor_id,
                })
                .collect(),
        }
    }

    /// The connections a set's event goes to: every watcher's.
    fn recipients(&self) -> Vec<ConnectionId> {
        fanout::recipients(self.watchers.connections())
    }
}

impl State {
    fn new() -> Self {
        Self {
            sets: HashMap::new(),
            connections: HashMap::new(),
            flight: Flight::new(MAX_POISONED_SCOPES),
        }
    }

    /// Admit the hold `entry` asked for under `admit`, on a live connection
    /// the caller checked, against the registry's cap `cap`: a hold the
    /// connection has already as that actor answers held, unchanged; a new
    /// actor past the cap answers `None`.
    fn hold(
        &mut self,
        out: Fanout<'_>,
        entry: Pending,
        admit: PresenceHoldAdmit,
        cap: usize,
    ) -> Option<PresenceHeld> {
        let Pending {
            connection_id,
            actor_id,
            key: set_id,
            ..
        } = entry;
        let key = (set_id.clone(), actor_id);
        if self
            .connections
            .get(&connection_id)
            .is_some_and(|conn| conn.holds.contains(&key))
        {
            return Some(PresenceHeld {
                set_id,
                joined: false,
            });
        }
        let hold = Hold {
            connection_id,
            scope: admit.scope,
        };
        let present = self.sets.get(&set_id).and_then(|set| {
            set.present
                .iter()
                .position(|present| present.actor_id == actor_id)
        });
        let joined = if let Some(index) = present {
            // present already: a further hold is silent, whatever the cap
            if let Some(set) = self.sets.get_mut(&set_id) {
                set.present[index].holds.push(hold);
            }
            false
        } else {
            let cap = admit.max_present.map_or(cap, |max| max.min(cap));
            let count = self.sets.get(&set_id).map_or(0, |set| set.present.len());
            if count >= cap {
                return None;
            }
            let set = self.sets.entry(set_id.clone()).or_default();
            set.present.push(Present {
                actor_id,
                holds: vec![hold],
            });
            let seq = set.next_seq();
            out.send(
                &set.recipients(),
                PRESENCE_JOINED_METHOD,
                &JoinedParams {
                    set_id: &set_id,
                    seq,
                    member: PresenceMember { actor_id },
                },
            );
            true
        };
        if let Some(conn) = self.connections.get_mut(&connection_id) {
            conn.holds.insert(key);
        }
        Some(PresenceHeld { set_id, joined })
    }

    /// Record the watch `entry` asked for under `scope`, on a live
    /// connection the caller checked, and answer the set's snapshot.
    fn watch(&mut self, entry: Pending, scope: Option<RealtimeScope>) -> PresenceSnapshot {
        let Pending {
            connection_id,
            actor_id,
            key: set_id,
            ..
        } = entry;
        if let Some(conn) = self.connections.get_mut(&connection_id) {
            conn.watches.insert(set_id.clone());
        }
        let set = self.sets.entry(set_id.clone()).or_default();
        set.watchers.admit(connection_id, actor_id, scope);
        set.snapshot(&set_id)
    }

    /// Remove the holds `pick` names (by actor and hold) and the watches of
    /// `watchers` from one set, then tell everyone what `why` says
    /// ([`Departure`]): the remaining watchers hear `presence_left` once per
    /// actor left with no hold, each connection and actor that lost a hold
    /// hears `presence_hold_lost` once, and each removed watch
    /// `presence_watch_ended`.
    /// Deletes the set if it is left empty. Returns how many holds it
    /// removed.
    fn remove(
        &mut self,
        out: Fanout<'_>,
        set_id: &PresenceSetId,
        pick: impl Fn(Uuid, &Hold) -> bool,
        watchers: &[ConnectionId],
        why: Departure,
    ) -> usize {
        let Some(set) = self.sets.get_mut(set_id) else {
            return 0;
        };
        let removed_watchers = set.watchers.remove(watchers);
        let mut removed_holds: Vec<(ConnectionId, Uuid)> = Vec::new();
        let mut left: Vec<Uuid> = Vec::new();
        for present in &mut set.present {
            let actor_id = present.actor_id;
            let before = present.holds.len();
            present.holds.retain(|hold| {
                let picked = pick(actor_id, hold);
                if picked {
                    removed_holds.push((hold.connection_id, actor_id));
                }
                !picked
            });
            if before > 0 && present.holds.is_empty() {
                left.push(actor_id);
            }
        }
        set.present.retain(|present| !present.holds.is_empty());

        // the remaining watchers hear each actor no longer present, once
        let recipients = set.recipients();
        for actor_id in left {
            let seq = set.next_seq();
            out.send(
                &recipients,
                PRESENCE_LEFT_METHOD,
                &LeftParams {
                    set_id,
                    seq,
                    actor_id,
                },
            );
        }
        if let Some(reason) = why.hold_lost() {
            // once per connection and actor: a connection holds a set once
            // as each actor, so each removed hold is one of these
            let mut lost = removed_holds.clone();
            lost.sort_unstable();
            lost.dedup();
            for (connection_id, actor_id) in lost {
                out.send(
                    &[connection_id],
                    PRESENCE_HOLD_LOST_METHOD,
                    &HoldLostParams {
                        set_id,
                        actor_id,
                        reason,
                    },
                );
            }
        }
        if let Some(reason) = why.watch_ended() {
            watchers::tell_watches_ended(
                out,
                &removed_watchers,
                PRESENCE_WATCH_ENDED_METHOD,
                &WatchEndedParams { set_id, reason },
            );
        }
        if set.is_empty() {
            self.sets.remove(set_id);
        }

        for (connection_id, actor_id) in &removed_holds {
            if let Some(conn) = self.connections.get_mut(connection_id) {
                conn.holds.remove(&(set_id.clone(), *actor_id));
            }
        }
        for watcher in &removed_watchers {
            if let Some(conn) = self.connections.get_mut(&watcher.connection_id) {
                conn.watches.remove(set_id);
            }
        }
        removed_holds.len()
    }
}
