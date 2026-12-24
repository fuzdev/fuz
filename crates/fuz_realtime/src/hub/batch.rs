//! A batch's two phases: the bound on what a connection holds (its watches,
//! or its holds) as a batch reserves and admits, and which of a batch's
//! entries taken out of flight its admit may still admit.
//!
//! The bound holds for a batch as a whole, at its reserve ([`batch_fits`])
//! and again at its admit ([`BatchBudget`]): what the connection holds plus
//! the keys the batch adds, each counted once and a key it already holds not
//! at all, so a batch that would pass it refuses whole, where one-by-one
//! admits would stop partway; a batch holding more entries than the bound,
//! repeats included, refuses at its reserve, so a repeat can't swell what is
//! in flight.
//!
//! An entry an eviction or the connection's own later call refused in flight,
//! or marked with the scope its verdict names, is left out of the admit
//! ([`admissible`]), as a denied one is: that is about the entry's own
//! authority, not the batch's. A closed connection refuses the batch, though
//! an entry something else refused before the close is only left out.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use super::flight::{FlightEntry, FlightRefusal};
use crate::connection::ConnectionId;
use crate::realtime_scope::RealtimeScope;

/// Whether a batch reserving `keys` fits a connection holding `held` of what
/// the bound counts, `holds` naming the keys it holds already, under the
/// bound `max` (module doc).
pub fn batch_fits<K: Eq + Hash>(
    held: usize,
    holds: impl Fn(&K) -> bool,
    keys: &[K],
    max: usize,
) -> bool {
    let added: HashSet<&K> = keys.iter().filter(|key| !holds(key)).collect();
    keys.len() <= max && held + added.len() <= max
}

/// The keys a batch's admitted entries add to each connection, checked
/// against the bound once the batch is read (module doc).
#[derive(Debug)]
pub struct BatchBudget<K> {
    added: HashMap<ConnectionId, HashSet<K>>,
}

impl<K> Default for BatchBudget<K> {
    fn default() -> Self {
        Self {
            added: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> BatchBudget<K> {
    /// Count `key` on a connection, unless it holds it already.
    pub fn add(&mut self, connection_id: ConnectionId, held: bool, key: &K) {
        if !held {
            self.added
                .entry(connection_id)
                .or_default()
                .insert(key.clone());
        }
    }

    /// Whether every connection's holdings, `held` of each, plus what the
    /// batch adds stay within `max`.
    pub fn fits(&self, max: usize, held: impl Fn(ConnectionId) -> usize) -> bool {
        self.added
            .iter()
            .all(|(connection_id, keys)| held(*connection_id) + keys.len() <= max)
    }
}

/// A batch's entries, each taken out of flight with its verdict `A`, or
/// `None` at its place.
pub type BatchEntries<K, T, A> = Vec<Option<(FlightEntry<K, T>, A)>>;

/// The entries of a batch, taken out of flight with their verdicts, that its
/// admit may still admit, each at its place: `None` where the entry was
/// already gone, is not of the kind `is_kind` admits, was refused in flight
/// by anything but its connection's close, or was marked with its verdict's
/// scope (module doc). `live` answers whether an entry's connection is still
/// open, and may count the entry against the batch's bound as it does.
///
/// # Errors
///
/// [`FlightRefusal::ConnectionClosed`] when an entry's connection closed,
/// refusing the batch.
pub fn admissible<K, T, A>(
    entries: BatchEntries<K, T, A>,
    scope_of: impl Fn(&A) -> Option<&RealtimeScope>,
    is_kind: impl Fn(&T) -> bool,
    mut live: impl FnMut(&FlightEntry<K, T>) -> bool,
) -> Result<BatchEntries<K, T, A>, FlightRefusal> {
    let mut admitted = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some((entry, verdict)) = entry else {
            admitted.push(None);
            continue;
        };
        if !is_kind(&entry.kind) {
            admitted.push(None);
            continue;
        }
        match entry.refused {
            Some(FlightRefusal::ConnectionClosed) => return Err(FlightRefusal::ConnectionClosed),
            Some(_) => {
                admitted.push(None);
                continue;
            }
            None => {}
        }
        if entry.poisoned_by(scope_of(&verdict)) {
            admitted.push(None);
            continue;
        }
        if !live(&entry) {
            return Err(FlightRefusal::ConnectionClosed);
        }
        admitted.push(Some((entry, verdict)));
    }
    Ok(admitted)
}

/// Why a batch of watches' admit refused the whole batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchBatchRefusal {
    /// A watch's connection closed.
    ConnectionClosed,
    /// A connection's watches and those the batch adds would pass the bound.
    WatchLimit,
}

/// A batch of watches' admit, after its entries are taken out of flight: the
/// entries [`admissible`] keeps, each connection's watches counted against
/// `max` ([`BatchBudget`]), the room and presence registries' one rule.
/// `watches_of` answers the keys a connection watches, `None` once it
/// closed.
///
/// # Errors
///
/// [`WatchBatchRefusal`] when the batch is refused whole: nothing is
/// admitted then.
pub fn admissible_watches<'c, K, T, A>(
    entries: BatchEntries<K, T, A>,
    scope_of: impl Fn(&A) -> Option<&RealtimeScope>,
    is_watch: impl Fn(&T) -> bool,
    watches_of: impl Fn(ConnectionId) -> Option<&'c HashSet<K>>,
    max: usize,
) -> Result<BatchEntries<K, T, A>, WatchBatchRefusal>
where
    K: Eq + Hash + Clone + 'c,
{
    let mut budget: BatchBudget<K> = BatchBudget::default();
    let admitted = admissible(entries, scope_of, is_watch, |entry| {
        watches_of(entry.connection_id).is_some_and(|watches| {
            budget.add(
                entry.connection_id,
                watches.contains(&entry.key),
                &entry.key,
            );
            true
        })
    })
    .map_err(|_| WatchBatchRefusal::ConnectionClosed)?;
    if !budget.fits(max, |connection_id| {
        watches_of(connection_id).map_or(0, HashSet::len)
    }) {
        return Err(WatchBatchRefusal::WatchLimit);
    }
    Ok(admitted)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::super::flight::Flight;
    use super::super::target::EvictTarget;
    use super::*;

    #[test]
    fn a_reserve_counts_each_added_key_once_and_every_entry() {
        let held = HashSet::from(["a"]);
        let holds = |key: &&str| held.contains(key);
        assert!(batch_fits(held.len(), holds, &["a", "b"], 2));
        assert!(!batch_fits(held.len(), holds, &["b", "c"], 2));
        // a repeat adds nothing but still counts against the batch's length
        assert!(batch_fits(0, |_: &&str| false, &["b", "b"], 2));
        assert!(!batch_fits(0, |_: &&str| false, &["b", "b", "b"], 2));
        // what the bound counts may be more than the keys `holds` names
        assert!(!batch_fits(2, |_: &&str| false, &["b"], 2));
    }

    #[test]
    fn an_admit_counts_what_each_connection_adds() {
        let (one, two) = (ConnectionId::new(1), ConnectionId::new(2));
        let mut budget = BatchBudget::default();
        budget.add(one, true, &"a");
        budget.add(one, false, &"b");
        budget.add(one, false, &"b");
        budget.add(two, false, &"b");
        let counts = |id: ConnectionId| usize::from(id == one);
        assert!(budget.fits(2, counts));
        budget.add(one, false, &"c");
        assert!(!budget.fits(2, counts));
    }

    /// One batch through [`admissible`]: entries in flight, some refused or
    /// marked, each with a verdict's scope.
    #[test]
    fn admissible_leaves_out_what_flight_refused_and_refuses_a_closed_connection() {
        let mut flight: Flight<&str, bool> = Flight::new(4);
        let conn = ConnectionId::new(1);
        let actor = Uuid::new_v4();
        let scope = RealtimeScope::new("s");
        let tickets: Vec<u64> = ["ok", "revoked", "marked", "other_kind", "superseded"]
            .iter()
            .map(|key| flight.insert(conn, actor, *key, *key != "other_kind"))
            .collect();
        flight.evict(&EvictTarget::Key(&"revoked"));
        flight.evict(&EvictTarget::Scope(&scope));
        flight.refuse_where(FlightRefusal::Superseded, |e| e.key == "superseded");
        // only "marked" names the evicted scope as its verdict's
        let scopes = [None, None, Some(&scope), None, None];
        let entries: Vec<_> = tickets
            .iter()
            .zip(scopes)
            .map(|(ticket, scope)| flight.take(*ticket).map(|e| (e, scope.cloned())))
            .collect();
        let mut checked = 0;
        let admitted = admissible(
            entries,
            Option::as_ref,
            |is_kind| *is_kind,
            |_| {
                checked += 1;
                true
            },
        )
        .unwrap();
        let keys: Vec<Option<&str>> = admitted
            .iter()
            .map(|e| e.as_ref().map(|(e, _)| e.key))
            .collect();
        assert_eq!(keys, [Some("ok"), None, None, None, None]);
        assert_eq!(checked, 1, "only an admissible entry's connection is read");

        // a gone entry answers absent; a closed connection refuses the batch
        let ticket = flight.insert(conn, actor, "ok", true);
        let entries = vec![None, flight.take(ticket).map(|e| (e, None))];
        assert_eq!(
            admissible(entries, Option::as_ref, |_| true, |_| false).err(),
            Some(FlightRefusal::ConnectionClosed)
        );
        let ticket = flight.insert(conn, actor, "ok", true);
        flight.release_connection(conn);
        let entries = vec![flight.take(ticket).map(|e| (e, None))];
        assert_eq!(
            admissible(entries, Option::as_ref, |_| true, |_| true).err(),
            Some(FlightRefusal::ConnectionClosed)
        );
    }
}
