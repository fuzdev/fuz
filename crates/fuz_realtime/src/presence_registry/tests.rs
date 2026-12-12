//! Unit tests of the presence registry, over a real connection registry with
//! in-memory connections.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    EvictReason, PendingPresenceHold, PresenceError, PresenceEvictTarget, PresenceEvicted,
    PresenceHeld, PresenceHoldAdmit, PresencePublishError, PresenceRegistry,
    PresenceRegistryOptions, PresenceSetId, PresenceSetIdError, PresenceSnapshot,
    PresenceWithdrawn, RealtimeScope,
};
use crate::{
    ConnectionId, ConnectionIdentity, ConnectionReceiver, ConnectionRegistry, connection_channel,
};

struct Harness {
    connections: Arc<ConnectionRegistry>,
    presence: Arc<PresenceRegistry>,
}

struct Client {
    id: ConnectionId,
    actor: Uuid,
    rx: ConnectionReceiver,
    signal: CancellationToken,
}

impl Default for Harness {
    fn default() -> Self {
        Self::new(PresenceRegistryOptions::default())
    }
}

impl Harness {
    fn new(options: PresenceRegistryOptions) -> Self {
        let connections = Arc::new(ConnectionRegistry::new());
        let presence = Arc::new(PresenceRegistry::new(Arc::clone(&connections), options));
        Self {
            connections,
            presence,
        }
    }

    /// A connection for a new actor.
    fn connect(&self) -> Client {
        self.connect_as(Uuid::new_v4())
    }

    /// Another connection (a tab) for `actor`.
    fn connect_as(&self, actor: Uuid) -> Client {
        let (sender, rx) = connection_channel(1 << 20);
        let signal = CancellationToken::new();
        let conn =
            self.connections
                .add_connection(sender, ConnectionIdentity::default(), signal.clone());
        Client {
            id: conn.id,
            actor,
            rx,
            signal,
        }
    }

    fn reserve(
        &self,
        client: &Client,
        actor: Uuid,
        set_ids: &[&PresenceSetId],
    ) -> Vec<PendingPresenceHold> {
        self.presence
            .reserve_holds(
                client.id,
                actor,
                set_ids.iter().map(|s| (*s).clone()).collect(),
            )
            .unwrap()
    }

    /// Hold `set` as `client`'s actor, under `admit`.
    fn hold_with(
        &self,
        client: &Client,
        set: &PresenceSetId,
        admit: &PresenceHoldAdmit,
    ) -> Option<PresenceHeld> {
        self.hold_as(client, client.actor, set, admit)
    }

    /// Hold `set` as `actor` on `client`'s connection.
    fn hold_as(
        &self,
        client: &Client,
        actor: Uuid,
        set: &PresenceSetId,
        admit: &PresenceHoldAdmit,
    ) -> Option<PresenceHeld> {
        let pending = self.reserve(client, actor, &[set]);
        let admits = pending.into_iter().map(|p| (p, admit.clone())).collect();
        self.presence.admit_holds(admits).unwrap().pop().flatten()
    }

    fn hold(&self, client: &Client, set: &PresenceSetId) -> Option<PresenceHeld> {
        self.hold_with(client, set, &PresenceHoldAdmit::default())
    }

    fn watch(&self, client: &Client, set: &PresenceSetId) -> PresenceSnapshot {
        self.watch_scoped(client, set, None)
    }

    fn watch_scoped(
        &self,
        client: &Client,
        set: &PresenceSetId,
        scope: Option<&RealtimeScope>,
    ) -> PresenceSnapshot {
        let pending = self
            .presence
            .reserve_watches(client.id, client.actor, vec![set.clone()])
            .unwrap();
        let admits = pending.into_iter().map(|p| (p, scope.cloned())).collect();
        self.presence
            .admit_watches(admits)
            .unwrap()
            .pop()
            .flatten()
            .unwrap()
    }

    /// Close `client`'s socket the way its loop does, and wait for its
    /// disconnect waiter to release it.
    async fn disconnect(&self, client: &Client) {
        client.signal.cancel();
        self.connections.remove_connection(client.id);
        let presence = Arc::clone(&self.presence);
        let id = client.id;
        until(move || !presence.state.lock().connections.contains_key(&id)).await;
    }

    fn set_exists(&self, set: &PresenceSetId) -> bool {
        self.presence.state.lock().sets.contains_key(set)
    }

    fn present(&self, set: &PresenceSetId) -> Vec<Uuid> {
        self.presence
            .snapshot(set)
            .map_or_else(Vec::new, |s| s.members.iter().map(|m| m.actor_id).collect())
    }
}

/// Yield until `done` holds — the spawned waiters run on the test runtime.
async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..10_000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the condition never held");
}

fn set(id: &str) -> PresenceSetId {
    PresenceSetId::parse(id).unwrap()
}

fn scoped(scope: &str) -> PresenceHoldAdmit {
    PresenceHoldAdmit {
        scope: Some(RealtimeScope::new(scope)),
        max_present: None,
    }
}

/// Every frame queued for `client`, parsed.
fn frames(client: &mut Client) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(frame) = client.rx.try_recv() {
        out.push(serde_json::from_str(frame.as_str()).unwrap());
    }
    out
}

/// `(method, params)` of every frame queued for `client`.
fn heard(client: &mut Client) -> Vec<(String, Value)> {
    frames(client)
        .into_iter()
        .map(|f| {
            (
                f["method"].as_str().unwrap().to_owned(),
                f["params"].clone(),
            )
        })
        .collect()
}

fn joined(set: &PresenceSetId, seq: u64, actor: Uuid) -> (String, Value) {
    (
        "presence_joined".to_owned(),
        json!({"set_id": set, "seq": seq, "member": {"actor_id": actor}}),
    )
}

fn left(set: &PresenceSetId, seq: u64, actor: Uuid) -> (String, Value) {
    (
        "presence_left".to_owned(),
        json!({"set_id": set, "seq": seq, "actor_id": actor}),
    )
}

fn hold_lost(set: &PresenceSetId, actor: Uuid, reason: &str) -> (String, Value) {
    (
        "presence_hold_lost".to_owned(),
        json!({"set_id": set, "actor_id": actor, "reason": reason}),
    )
}

fn watch_ended(set: &PresenceSetId, reason: &str) -> (String, Value) {
    (
        "presence_watch_ended".to_owned(),
        json!({"set_id": set, "reason": reason}),
    )
}

#[test]
fn set_ids_are_bounded_as_room_ids_are() {
    assert!(PresenceSetId::parse("cord:1").is_ok());
    assert_eq!(PresenceSetId::parse(""), Err(PresenceSetIdError::Length));
    assert_eq!(
        PresenceSetId::parse(&"a".repeat(129)),
        Err(PresenceSetIdError::Length)
    );
    assert!(PresenceSetId::parse(&"a".repeat(128)).is_ok());
    assert_eq!(
        PresenceSetId::parse("a b"),
        Err(PresenceSetIdError::Character)
    );
    assert!(serde_json::from_value::<PresenceSetId>(json!("a b")).is_err());
    let id = Uuid::new_v4();
    assert_eq!(PresenceSetId::from_uuid(id).to_uuid(), Some(id));
    assert_eq!(set(&id.simple().to_string()).to_uuid(), None);
}

#[tokio::test]
async fn the_first_hold_joins_a_later_one_is_silent_and_the_last_leaves() {
    let h = Harness::default();
    let s = set("open:a");
    let mut watcher = h.connect();
    assert_eq!(
        h.watch(&watcher, &s),
        PresenceSnapshot {
            set_id: s.clone(),
            seq: 0,
            members: vec![]
        }
    );
    let actor = Uuid::new_v4();
    let tab1 = h.connect_as(actor);
    let tab2 = h.connect_as(actor);
    assert_eq!(
        h.hold(&tab1, &s),
        Some(PresenceHeld {
            set_id: s.clone(),
            joined: true
        })
    );
    assert_eq!(
        h.hold(&tab2, &s),
        Some(PresenceHeld {
            set_id: s.clone(),
            joined: false
        })
    );
    // one member for two holds: the snapshot never counts tabs
    assert_eq!(h.present(&s), [actor]);
    assert_eq!(heard(&mut watcher), [joined(&s, 1, actor)]);

    assert!(h.presence.release(tab1.id, actor, &s));
    assert!(
        heard(&mut watcher).is_empty(),
        "a hold that isn't the last is silent"
    );
    assert_eq!(h.present(&s), [actor]);
    assert!(h.presence.release(tab2.id, actor, &s));
    assert_eq!(heard(&mut watcher), [left(&s, 2, actor)]);
    assert!(!h.presence.release(tab2.id, actor, &s), "idempotent");
    assert!(h.present(&s).is_empty());
}

#[tokio::test]
async fn seq_moves_only_on_joined_and_left() {
    let h = Harness::default();
    let s = set("open:a");
    let actor = Uuid::new_v4();
    let tab1 = h.connect_as(actor);
    let tab2 = h.connect_as(actor);
    h.hold(&tab1, &s);
    // silent events: a further hold, a watch, a publish, a hold's end that
    // leaves its actor present, an unwatch
    h.hold(&tab2, &s);
    let watcher = h.connect();
    assert_eq!(h.watch(&watcher, &s).seq, 1);
    h.presence
        .publish(&s, "app_event", &json!({}))
        .await
        .unwrap();
    assert!(h.presence.release(tab2.id, actor, &s));
    let other = h.connect();
    h.watch(&other, &s);
    assert!(h.presence.unwatch(other.id, &s));
    assert_eq!(h.presence.snapshot(&s).unwrap().seq, 1);
    let newcomer = h.connect();
    h.hold(&newcomer, &s);
    assert_eq!(h.presence.snapshot(&s).unwrap().seq, 2);
    assert!(h.presence.release(tab1.id, actor, &s));
    let snapshot = h.presence.snapshot(&s).unwrap();
    assert_eq!(snapshot.seq, 3);
    assert_eq!(
        h.watch(&watcher, &s),
        snapshot,
        "a watch answers the current seq"
    );
}

#[tokio::test]
async fn an_empty_set_is_deleted_and_starts_its_seq_again() {
    let h = Harness::default();
    let s = set("open:a");
    let client = h.connect();
    h.hold(&client, &s);
    assert!(h.presence.release(client.id, client.actor, &s));
    assert!(!h.set_exists(&s));
    assert!(h.presence.snapshot(&s).is_none());
    let watcher = h.connect();
    assert_eq!(h.watch(&watcher, &s).seq, 0);
}

#[tokio::test]
async fn the_cap_counts_actors_and_a_verdict_lowers_it_for_a_new_actor_only() {
    let h = Harness::new(PresenceRegistryOptions {
        max_present_per_set: NonZeroUsize::new(2).unwrap(),
        ..PresenceRegistryOptions::default()
    });
    let s = set("open:a");
    let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
    assert!(h.hold(&h.connect_as(alice), &s).is_some());
    assert!(h.hold(&h.connect_as(bob), &s).is_some());
    // full: a third actor is refused, answered absent
    assert_eq!(h.hold(&h.connect(), &s), None);
    // a further tab of a present actor is never refused as full
    assert!(h.hold(&h.connect_as(alice), &s).is_some());
    assert_eq!(h.present(&s), [alice, bob]);

    // a verdict's cap of 0 admits no one new, and only a new actor
    let zero = PresenceHoldAdmit {
        scope: None,
        max_present: Some(0),
    };
    let lowered = set("open:t");
    assert_eq!(h.hold_with(&h.connect(), &lowered, &zero), None);
    assert!(
        !h.set_exists(&lowered),
        "a refused hold leaves no set behind"
    );
    assert!(h.hold_with(&h.connect_as(alice), &s, &zero).is_some());
    let one = PresenceHoldAdmit {
        scope: None,
        max_present: Some(1),
    };
    assert!(h.hold_with(&h.connect_as(alice), &lowered, &one).is_some());
    assert_eq!(h.hold_with(&h.connect_as(bob), &lowered, &one), None);
    // a verdict never raises the registry's cap
    let raise = PresenceHoldAdmit {
        scope: None,
        max_present: Some(10),
    };
    assert_eq!(h.hold_with(&h.connect(), &s, &raise), None);
}

#[tokio::test]
async fn a_rehold_on_the_same_connection_is_answered_held_and_changes_nothing() {
    let h = Harness::default();
    let s = set("open:a");
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    let mut client = h.connect();
    h.hold_with(&client, &s, &scoped("g1"));
    heard(&mut watcher);
    assert_eq!(
        h.hold_with(&client, &s, &scoped("g2")),
        Some(PresenceHeld {
            set_id: s.clone(),
            joined: false
        })
    );
    assert!(heard(&mut watcher).is_empty());
    assert!(heard(&mut client).is_empty());
    assert_eq!(h.presence.snapshot(&s).unwrap().seq, 1);
    // the hold keeps its first scope
    let evicted = h.presence.evict(
        &PresenceEvictTarget::Scope(RealtimeScope::new("g2")),
        EvictReason::Removed,
    );
    assert_eq!(evicted, PresenceEvicted::default());
    assert!(h.presence.holds(client.id, client.actor, &s));
    // one hold on the connection, so one leave ends it
    assert!(h.presence.release(client.id, client.actor, &s));
    assert!(!h.presence.holds(client.id, client.actor, &s));
}

#[tokio::test]
async fn actors_on_one_connection_hold_apart() {
    let h = Harness::default();
    let s = set("open:a");
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    let client = h.connect();
    let other_actor = Uuid::new_v4();
    h.hold(&client, &s);
    h.hold_as(&client, other_actor, &s, &PresenceHoldAdmit::default());
    assert_eq!(h.present(&s), [client.actor, other_actor]);
    assert!(h.presence.holds(client.id, other_actor, &s));
    assert_eq!(
        heard(&mut watcher),
        [joined(&s, 1, client.actor), joined(&s, 2, other_actor)]
    );
    // a leave touches the acting actor's own hold alone
    assert!(h.presence.release(client.id, other_actor, &s));
    assert_eq!(heard(&mut watcher), [left(&s, 3, other_actor)]);
    assert_eq!(h.present(&s), [client.actor]);
    // a disconnect releases each actor's hold
    h.hold_as(&client, other_actor, &s, &PresenceHoldAdmit::default());
    heard(&mut watcher);
    h.disconnect(&client).await;
    let mut events = heard(&mut watcher);
    events.sort_by_key(|(_, p)| p["seq"].as_u64());
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|(m, _)| m == "presence_left"));
    assert!(h.present(&s).is_empty());
}

#[tokio::test]
async fn a_connection_holding_as_two_actors_hears_which_one_lost_its_hold() {
    let h = Harness::default();
    let s = set("open:a");
    let mut client = h.connect();
    let other_actor = Uuid::new_v4();
    h.hold(&client, &s);
    h.hold_as(&client, other_actor, &s, &PresenceHoldAdmit::default());
    heard(&mut client);

    // a withdrawal of one actor: one hold_lost, naming it
    assert_eq!(
        h.presence.withdraw(other_actor, &s),
        PresenceWithdrawn {
            holds: 1,
            pending: 0
        }
    );
    assert_eq!(
        heard(&mut client),
        [hold_lost(&s, other_actor, "withdrawn")]
    );
    assert!(h.presence.holds(client.id, client.actor, &s));

    // an eviction of the other: one hold_lost, naming it
    h.hold_as(&client, other_actor, &s, &PresenceHoldAdmit::default());
    heard(&mut client);
    let evicted = h.presence.evict(
        &PresenceEvictTarget::ActorInSet {
            actor_id: client.actor,
            set_id: s.clone(),
        },
        EvictReason::Removed,
    );
    assert_eq!(evicted.holds, 1);
    assert_eq!(heard(&mut client), [hold_lost(&s, client.actor, "removed")]);
    assert!(h.presence.holds(client.id, other_actor, &s));

    // a set eviction ending both: one hold_lost per actor
    h.hold(&client, &s);
    heard(&mut client);
    h.presence
        .evict(&PresenceEvictTarget::Set(s.clone()), EvictReason::Closed);
    let mut lost = heard(&mut client);
    lost.sort_by_key(|a| a.1.to_string());
    let mut expected = vec![
        hold_lost(&s, client.actor, "closed"),
        hold_lost(&s, other_actor, "closed"),
    ];
    expected.sort_by_key(|a| a.1.to_string());
    assert_eq!(lost, expected);
}

#[tokio::test]
async fn a_withdrawal_ends_the_actors_holds_once_and_keeps_its_watches() {
    let h = Harness::default();
    let s = set("open:a");
    let actor = Uuid::new_v4();
    let mut tab1 = h.connect_as(actor);
    let mut tab2 = h.connect_as(actor);
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    h.watch(&tab1, &s);
    h.hold(&tab1, &s);
    h.hold(&tab2, &s);
    let mut other = h.connect();
    h.hold(&other, &s);
    // a hold in flight is refused too
    let tab3 = h.connect_as(actor);
    let pending = h.reserve(&tab3, actor, &[&s]);
    for c in [&mut tab1, &mut tab2, &mut watcher, &mut other] {
        heard(c);
    }

    assert_eq!(
        h.presence.withdraw(actor, &s),
        PresenceWithdrawn {
            holds: 2,
            pending: 1
        }
    );
    // one left for two holds; the watcher learns no reason
    assert_eq!(heard(&mut watcher), [left(&s, 3, actor)]);
    // each tab that lost a hold hears why, once; tab1's watch stays and hears
    // its own actor leave
    assert_eq!(
        heard(&mut tab1),
        [left(&s, 3, actor), hold_lost(&s, actor, "withdrawn")]
    );
    assert_eq!(heard(&mut tab2), [hold_lost(&s, actor, "withdrawn")]);
    assert!(heard(&mut other).is_empty());
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert_eq!(h.presence.admit_holds(admits).unwrap(), [None]);
    assert_eq!(h.present(&s), [other.actor]);
    assert!(h.presence.unwatch(tab1.id, &s), "the watch stayed");
    // a withdrawal that finds nothing tells no one
    assert_eq!(h.presence.withdraw(actor, &s), PresenceWithdrawn::default());
    assert!(heard(&mut watcher).is_empty());
}

#[tokio::test]
async fn hold_lost_reaches_only_the_connection_that_lost_the_hold() {
    let h = Harness::default();
    let s = set("open:a");
    let actor = Uuid::new_v4();
    let mut tab1 = h.connect_as(actor);
    let mut tab2 = h.connect_as(actor);
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    h.hold_with(&tab1, &s, &scoped("g1"));
    h.hold_with(&tab2, &s, &scoped("g2"));
    for c in [&mut tab1, &mut tab2, &mut watcher] {
        heard(c);
    }
    // a scope eviction reaching one of the actor's holds: silent to the set,
    // told to that tab alone, though its person stays present
    let evicted = h.presence.evict(
        &PresenceEvictTarget::ActorInScope {
            actor_id: actor,
            scope: RealtimeScope::new("g1"),
        },
        EvictReason::AccessEnded,
    );
    assert_eq!(
        evicted,
        PresenceEvicted {
            holds: 1,
            watches: 0,
            pending: 0
        }
    );
    assert_eq!(heard(&mut tab1), [hold_lost(&s, actor, "access_ended")]);
    assert!(heard(&mut tab2).is_empty());
    assert!(heard(&mut watcher).is_empty());
    assert_eq!(h.present(&s), [actor]);
    assert!(!h.presence.holds(tab1.id, actor, &s));
    assert!(h.presence.holds(tab2.id, actor, &s));
}

#[tokio::test]
async fn an_eviction_ends_holds_and_watches_and_tells_each_why() {
    let h = Harness::default();
    let s = set("open:a");
    let t = set("open:b");
    let mut evictee = h.connect();
    let mut stayer = h.connect();
    for set_id in [&s, &t] {
        h.watch_scoped(&evictee, set_id, Some(&RealtimeScope::new("g")));
        h.hold_with(&evictee, set_id, &scoped("g"));
        h.watch(&stayer, set_id);
    }
    heard(&mut evictee);
    heard(&mut stayer);

    // an actor-in-set target: that set alone
    let evicted = h.presence.evict(
        &PresenceEvictTarget::ActorInSet {
            actor_id: evictee.actor,
            set_id: s.clone(),
        },
        EvictReason::AccessEnded,
    );
    assert_eq!(
        evicted,
        PresenceEvicted {
            holds: 1,
            watches: 1,
            pending: 0
        }
    );
    assert_eq!(
        heard(&mut evictee),
        [
            hold_lost(&s, evictee.actor, "access_ended"),
            watch_ended(&s, "access_ended")
        ]
    );
    assert_eq!(heard(&mut stayer), [left(&s, 2, evictee.actor)]);
    assert!(h.presence.holds(evictee.id, evictee.actor, &t));

    // a set target closes it: every hold and watch, told `closed`
    h.hold(&stayer, &t);
    heard(&mut evictee);
    heard(&mut stayer);
    let evicted = h
        .presence
        .evict(&PresenceEvictTarget::Set(t.clone()), EvictReason::Closed);
    assert_eq!(
        evicted,
        PresenceEvicted {
            holds: 2,
            watches: 2,
            pending: 0
        }
    );
    assert_eq!(
        heard(&mut evictee),
        [
            hold_lost(&t, evictee.actor, "closed"),
            watch_ended(&t, "closed")
        ]
    );
    assert_eq!(
        heard(&mut stayer),
        [
            hold_lost(&t, stayer.actor, "closed"),
            watch_ended(&t, "closed")
        ]
    );
    assert!(!h.set_exists(&t));

    // an actor target, by now naming nothing, removes nothing
    let evicted = h.presence.evict(
        &PresenceEvictTarget::Actor(evictee.actor),
        EvictReason::Removed,
    );
    assert_eq!(evicted, PresenceEvicted::default());
}

#[tokio::test]
async fn a_scope_eviction_reaches_holds_and_watches_in_flight() {
    let h = Harness::default();
    let s = set("open:a");
    let client = h.connect();
    let pending = h.reserve(&client, client.actor, &[&s]);
    let watch = h
        .presence
        .reserve_watches(client.id, client.actor, vec![s.clone()])
        .unwrap();
    let evicted = h.presence.evict(
        &PresenceEvictTarget::Scope(RealtimeScope::new("g1")),
        EvictReason::Removed,
    );
    assert_eq!(evicted.pending, 2);
    // a verdict under the evicted scope is left out; another scope's admits
    let admits = pending.into_iter().map(|p| (p, scoped("g1"))).collect();
    assert_eq!(h.presence.admit_holds(admits).unwrap(), [None]);
    let admits = watch
        .into_iter()
        .map(|p| (p, Some(RealtimeScope::new("g1"))))
        .collect();
    assert_eq!(h.presence.admit_watches(admits).unwrap(), [None]);
    let pending = h.reserve(&client, client.actor, &[&s]);
    h.presence.evict(
        &PresenceEvictTarget::Scope(RealtimeScope::new("g1")),
        EvictReason::Removed,
    );
    let admits = pending.into_iter().map(|p| (p, scoped("g2"))).collect();
    assert!(h.presence.admit_holds(admits).unwrap()[0].is_some());
    assert_eq!(h.presence.in_flight(), 0);
}

#[tokio::test]
async fn an_actor_or_set_eviction_refuses_work_in_flight() {
    let h = Harness::default();
    let s = set("open:a");
    let client = h.connect();
    let pending = h.reserve(&client, client.actor, &[&s]);
    let evicted = h
        .presence
        .evict(&PresenceEvictTarget::Set(s.clone()), EvictReason::Closed);
    assert_eq!(evicted.pending, 1);
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert_eq!(h.presence.admit_holds(admits).unwrap(), [None]);
    assert!(!h.set_exists(&s));
}

#[tokio::test]
async fn a_batch_admits_in_order_leaving_out_what_flight_refused() {
    let h = Harness::default();
    let (a, b, c) = (set("open:a"), set("open:b"), set("open:c"));
    let client = h.connect();
    let pending = h.reserve(&client, client.actor, &[&a, &b, &c]);
    h.presence.evict(
        &PresenceEvictTarget::ActorInSet {
            actor_id: client.actor,
            set_id: b,
        },
        EvictReason::AccessEnded,
    );
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    let held: Vec<Option<PresenceSetId>> = h
        .presence
        .admit_holds(admits)
        .unwrap()
        .into_iter()
        .map(|held| held.map(|held| held.set_id))
        .collect();
    assert_eq!(held, [Some(a), None, Some(c)]);
}

#[tokio::test]
async fn a_batch_past_a_bound_admits_none() {
    let h = Harness::new(PresenceRegistryOptions {
        max_holds_per_connection: 2,
        max_watches_per_connection: 2,
        ..PresenceRegistryOptions::default()
    });
    let (a, b, c) = (set("open:a"), set("open:b"), set("open:c"));
    let client = h.connect();
    h.hold(&client, &a);
    // a set already held counts nothing; a new one counts once
    assert_eq!(h.reserve(&client, client.actor, &[&a, &b]).len(), 2);
    assert_eq!(
        h.presence
            .reserve_holds(client.id, client.actor, vec![b.clone(), c.clone()])
            .unwrap_err(),
        PresenceError::HoldLimit
    );
    // a hold as another actor counts on the connection too
    let other = Uuid::new_v4();
    assert_eq!(
        h.presence
            .reserve_holds(client.id, other, vec![a.clone(), b.clone()])
            .unwrap_err(),
        PresenceError::HoldLimit
    );
    // two batches each fitting alone: the second admit refuses whole
    let first = h.reserve(&client, client.actor, &[&b]);
    let second = h.reserve(&client, client.actor, &[&c]);
    let admit = |pending: Vec<PendingPresenceHold>| {
        h.presence.admit_holds(
            pending
                .into_iter()
                .map(|p| (p, PresenceHoldAdmit::default()))
                .collect(),
        )
    };
    assert!(admit(first).is_ok());
    assert_eq!(admit(second).unwrap_err(), PresenceError::HoldLimit);
    assert!(!h.presence.holds(client.id, client.actor, &c));

    h.watch(&client, &a);
    assert_eq!(
        h.presence
            .reserve_watches(client.id, client.actor, vec![b, c])
            .unwrap_err(),
        PresenceError::WatchLimit
    );
    assert_eq!(h.presence.in_flight(), 0);
}

#[tokio::test]
async fn a_release_supersedes_the_connections_hold_in_flight() {
    let h = Harness::default();
    let s = set("open:a");
    let client = h.connect();
    let pending = h.reserve(&client, client.actor, &[&s]);
    assert!(h.presence.release(client.id, client.actor, &s));
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert_eq!(h.presence.admit_holds(admits).unwrap(), [None]);
    assert!(!h.set_exists(&s));
}

#[tokio::test]
async fn a_closed_socket_refuses_a_batch_at_either_phase() {
    let h = Harness::default();
    let s = set("open:a");
    let client = h.connect();
    let pending = h.reserve(&client, client.actor, &[&s]);
    client.signal.cancel();
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert_eq!(
        h.presence.admit_holds(admits).unwrap_err(),
        PresenceError::ConnectionClosed
    );
    assert_eq!(
        h.presence
            .reserve_holds(client.id, client.actor, vec![s.clone()])
            .unwrap_err(),
        PresenceError::ConnectionClosed
    );
    assert!(!h.set_exists(&s));
}

#[tokio::test]
async fn a_disconnect_releases_holds_watches_and_work_in_flight() {
    let h = Harness::default();
    let s = set("open:a");
    let actor = Uuid::new_v4();
    let tab1 = h.connect_as(actor);
    let mut tab2 = h.connect_as(actor);
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    h.hold(&tab1, &s);
    h.watch(&tab1, &s);
    h.hold(&tab2, &s);
    let pending = h.reserve(&tab1, actor, &[&set("open:b")]);
    heard(&mut watcher);
    heard(&mut tab2);

    h.disconnect(&tab1).await;
    // its actor stays present through the other tab: nobody hears a thing
    assert!(heard(&mut watcher).is_empty());
    assert!(heard(&mut tab2).is_empty());
    assert_eq!(h.present(&s), [actor]);
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert!(h.presence.admit_holds(admits).is_err());
    assert_eq!(h.presence.in_flight(), 0);
    h.disconnect(&tab2).await;
    assert_eq!(heard(&mut watcher), [left(&s, 2, actor)]);
    h.disconnect(&watcher).await;
    assert!(!h.set_exists(&s));
}

#[tokio::test]
async fn one_waiter_per_connection() {
    let h = Harness::default();
    let client = h.connect();
    for i in 0..5 {
        let s = set(&format!("open:{i}"));
        h.hold(&client, &s);
        h.watch(&client, &s);
        h.presence.release(client.id, client.actor, &s);
    }
    assert_eq!(h.presence.live_waiters(), 1);
    h.disconnect(&client).await;
    until(|| h.presence.live_waiters() == 0).await;
}

#[tokio::test]
async fn a_publish_reaches_each_watcher_once_and_no_hold() {
    let h = Harness::default();
    let s = set("open:a");
    let mut watcher = h.connect();
    let mut holder = h.connect();
    let mut both = h.connect();
    h.watch(&watcher, &s);
    h.hold(&holder, &s);
    h.watch(&both, &s);
    h.hold(&both, &s);
    // watching again is the same watch: one per connection
    h.watch_scoped(&both, &s, None);
    for c in [&mut watcher, &mut holder, &mut both] {
        heard(c);
    }
    assert_eq!(
        h.presence
            .publish(&s, "app_event", &json!({"n": 1}))
            .await
            .unwrap(),
        2
    );
    let event = ("app_event".to_owned(), json!({"n": 1}));
    assert_eq!(heard(&mut watcher), std::slice::from_ref(&event));
    assert_eq!(heard(&mut both), [event]);
    assert!(
        heard(&mut holder).is_empty(),
        "a hold alone hears no publish"
    );
    assert_eq!(
        h.presence
            .publish(&set("open:none"), "app_event", &json!({}))
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        h.presence.publish(&s, "presence_joined", &json!({})).await,
        Err(PresencePublishError::ReservedMethod { .. })
    ));
}

/// A room's notification prefix is reserved too: nothing published on a
/// socket passes for a room event, through either publish.
#[tokio::test]
async fn a_publish_refuses_a_room_method() {
    let h = Harness::default();
    let s = set("open:a");
    let mut a = h.connect();
    h.watch(&a, &s);
    heard(&mut a);
    assert!(matches!(
        h.presence.publish(&s, "room_x", &json!({})).await,
        Err(PresencePublishError::ReservedMethod { .. })
    ));
    assert!(matches!(
        h.presence
            .publish_to_actors(&s, &HashSet::from([a.actor]), "room_x", &json!({}))
            .await,
        Err(PresencePublishError::ReservedMethod { .. })
    ));
    assert!(heard(&mut a).is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_publish_to_actors_reaches_only_their_watches_and_none_evicted() {
    let h = Harness::default();
    let s = set("open:a");
    let mut a = h.connect();
    let mut b = h.connect();
    h.watch(&a, &s);
    h.watch(&b, &s);
    let named = HashSet::from([a.actor]);
    assert_eq!(
        h.presence
            .publish_to_actors(&s, &named, "app_event", &json!({}))
            .await
            .unwrap(),
        1
    );
    assert_eq!(heard(&mut a).len(), 1);
    assert!(heard(&mut b).is_empty());
    assert_eq!(
        h.presence
            .publish_to_actors(&s, &HashSet::new(), "app_event", &json!({}))
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        h.presence
            .publish_to_actors(&s, &HashSet::new(), "presence_left", &json!({}))
            .await,
        Err(PresencePublishError::ReservedMethod { .. })
    ));
    h.presence
        .evict(&PresenceEvictTarget::Actor(a.actor), EvictReason::Removed);
    assert_eq!(heard(&mut a), [watch_ended(&s, "removed")]);
    assert_eq!(
        h.presence
            .publish_to_actors(&s, &named, "app_event", &json!({}))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        h.presence
            .publish(&s, "app_event", &json!({}))
            .await
            .unwrap(),
        1
    );
    assert!(heard(&mut a).is_empty());
    assert_eq!(heard(&mut b).len(), 1);
}

#[tokio::test]
async fn no_event_or_answer_counts_an_actors_holds() {
    let h = Harness::default();
    let s = set("open:a");
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    let actor = Uuid::new_v4();
    let tabs: Vec<Client> = (0..3).map(|_| h.connect_as(actor)).collect();
    let answers: Vec<bool> = tabs
        .iter()
        .map(|tab| h.hold(tab, &s).unwrap().joined)
        .collect();
    // only the holder's own answers say which hold made it present
    assert_eq!(answers, [true, false, false]);
    let other_watcher = h.connect();
    let snapshot = h.watch(&other_watcher, &s);
    assert_eq!(
        serde_json::to_value(&snapshot).unwrap()["members"],
        json!([{"actor_id": actor}])
    );
    for tab in &tabs {
        h.presence.release(tab.id, actor, &s);
    }
    assert_eq!(
        heard(&mut watcher),
        [joined(&s, 1, actor), left(&s, 2, actor)]
    );
}

#[tokio::test]
async fn clear_drops_everything_and_refuses_what_is_in_flight() {
    let h = Harness::default();
    let s = set("open:a");
    let mut client = h.connect();
    h.hold(&client, &s);
    h.watch(&client, &s);
    let pending = h.reserve(&client, client.actor, &[&set("open:b")]);
    heard(&mut client);
    h.presence.clear();
    assert!(heard(&mut client).is_empty(), "a clear tells no one");
    assert!(!h.set_exists(&s));
    assert!(!h.presence.holds(client.id, client.actor, &s));
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert_eq!(h.presence.admit_holds(admits).unwrap(), [None]);
    // the connection holds again from nothing
    assert!(h.hold(&client, &s).unwrap().joined);
}

#[tokio::test]
async fn an_admit_on_another_registry_admits_nothing() {
    let h = Harness::default();
    let other = Harness::default();
    let s = set("open:a");
    let client = h.connect();
    let pending = h.reserve(&client, client.actor, &[&s]);
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    assert_eq!(other.presence.admit_holds(admits).unwrap(), [None]);
    // the ticket released itself at the registry that issued it
    assert_eq!(h.presence.in_flight(), 0);
}

/// Let the spawned tasks run as far as they can.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// The ordering the fence exists for: a publish called while a removal holds
/// the set's fence waits until the removal has evicted and dropped it, so
/// the evicted never hears it and whoever stays does.
#[tokio::test]
async fn a_publish_waits_out_a_held_fence_and_misses_the_evicted() {
    let h = Harness::default();
    let s = set("open:a");
    let mut gone = h.connect();
    let mut stays = h.connect();
    h.watch(&gone, &s);
    h.watch(&stays, &s);

    let fence = h.presence.fence(&s).await;
    assert_eq!(fence.set_id(), &s);
    let publishing = tokio::spawn({
        let presence = Arc::clone(&h.presence);
        let s = s.clone();
        async move { presence.publish(&s, "app_event", &json!({})).await }
    });
    let narrowed = tokio::spawn({
        let presence = Arc::clone(&h.presence);
        let s = s.clone();
        let named = HashSet::from([gone.actor, stays.actor]);
        async move {
            presence
                .publish_to_actors(&s, &named, "app_narrow", &json!({}))
                .await
        }
    });
    settle().await;
    assert!(!publishing.is_finished(), "the fence holds the publish");
    assert!(!narrowed.is_finished(), "and the narrowed one");
    assert!(heard(&mut gone).is_empty());
    assert!(heard(&mut stays).is_empty());

    h.presence.evict(
        &PresenceEvictTarget::ActorInSet {
            actor_id: gone.actor,
            set_id: s.clone(),
        },
        EvictReason::Removed,
    );
    drop(fence);
    assert_eq!(publishing.await.unwrap().unwrap(), 1);
    assert_eq!(narrowed.await.unwrap().unwrap(), 1);
    assert_eq!(heard(&mut gone), [watch_ended(&s, "removed")]);
    assert_eq!(
        heard(&mut stays),
        [
            ("app_event".to_owned(), json!({})),
            ("app_narrow".to_owned(), json!({}))
        ]
    );
    assert_eq!(h.presence.fenced_sets(), 0);
}

/// A fence holds its own set only; a publish elsewhere goes at once.
#[tokio::test]
async fn a_fence_holds_its_own_set_alone() {
    let h = Harness::default();
    let (fenced, other) = (set("open:a"), set("open:b"));
    let mut watcher = h.connect();
    h.watch(&watcher, &other);
    let fence = h.presence.fence(&fenced).await;
    // resolves on its first poll: nothing to wait for
    assert_eq!(
        futures::FutureExt::now_or_never(h.presence.publish(&other, "app_event", &json!({})))
            .expect("not blocked")
            .unwrap(),
        1
    );
    assert_eq!(heard(&mut watcher).len(), 1);
    // a refused method answers at once too, even on the fenced set
    assert!(matches!(
        futures::FutureExt::now_or_never(h.presence.publish(&fenced, "presence_x", &json!({})))
            .expect("not blocked"),
        Err(PresencePublishError::ReservedMethod { .. })
    ));
    assert_eq!(h.presence.fenced_sets(), 1);
    drop(fence);
    assert_eq!(h.presence.fenced_sets(), 0);
}

/// A second fence of a set waits for the first, and the publishes called
/// meanwhile for both; once both drop, the set has no entry left.
#[tokio::test]
async fn fences_of_one_set_queue_in_order() {
    let h = Harness::default();
    let s = set("open:a");
    let mut watcher = h.connect();
    h.watch(&watcher, &s);
    let first = h.presence.fence(&s).await;
    let second = tokio::spawn({
        let presence = Arc::clone(&h.presence);
        let s = s.clone();
        async move { presence.fence(&s).await }
    });
    settle().await;
    let publishing = tokio::spawn({
        let presence = Arc::clone(&h.presence);
        let s = s.clone();
        async move { presence.publish(&s, "app_event", &json!({})).await }
    });
    settle().await;
    assert!(!second.is_finished(), "the first fence holds the second");
    drop(first);
    let second = second.await.unwrap();
    settle().await;
    assert!(!publishing.is_finished(), "queued behind the second too");
    assert!(heard(&mut watcher).is_empty());
    drop(second);
    assert_eq!(publishing.await.unwrap().unwrap(), 1);
    assert_eq!(heard(&mut watcher).len(), 1);
    assert_eq!(h.presence.fenced_sets(), 0);
}

/// The fences' map holds only sets with a fence held or awaited: each entry
/// goes once its last holder drops, a wait abandoned mid-way included, so
/// fencing many sets in turn leaves nothing behind.
#[tokio::test]
async fn the_fence_map_holds_only_sets_in_use() {
    let h = Harness::default();
    for i in 0..100 {
        let s = set(&format!("open:{i}"));
        let fence = h.presence.fence(&s).await;
        // a publish waiting on it, then dropped before it lands
        let params = json!({});
        let mut waiting = Box::pin(h.presence.publish(&s, "app_event", &params));
        assert!(futures::FutureExt::now_or_never(&mut waiting).is_none());
        // a second fence waiting on it, dropped alike
        let mut fencing = Box::pin(h.presence.fence(&s));
        assert!(futures::FutureExt::now_or_never(&mut fencing).is_none());
        assert_eq!(h.presence.fenced_sets(), 1);
        drop(waiting);
        drop(fencing);
        drop(fence);
        assert_eq!(h.presence.fenced_sets(), 0, "set {i}");
    }
    // a waiting publish that lands drops its entry too
    let s = set("open:last");
    let fence = h.presence.fence(&s).await;
    let publishing = tokio::spawn({
        let presence = Arc::clone(&h.presence);
        let s = s.clone();
        async move { presence.publish(&s, "app_event", &json!({})).await }
    });
    settle().await;
    drop(fence);
    assert_eq!(publishing.await.unwrap().unwrap(), 0);
    assert_eq!(h.presence.fenced_sets(), 0);
}

/// Fences and publishes acquired and dropped across workers, many at once on
/// a few sets, leave the map empty: each handle counts itself out under the
/// map's mutex, so the last one out removes the set whichever worker it runs
/// on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fence_map_empties_after_drops_race_across_workers() {
    let h = Harness::default();
    let sets: Vec<PresenceSetId> = (0..4).map(|i| set(&format!("open:{i}"))).collect();
    let tasks: Vec<_> = (0..400)
        .map(|i| {
            let presence = Arc::clone(&h.presence);
            let s = sets[i % sets.len()].clone();
            tokio::spawn(async move {
                if i % 3 == 0 {
                    presence.publish(&s, "app_event", &json!({})).await.unwrap();
                } else {
                    let fence = presence.fence(&s).await;
                    tokio::task::yield_now().await;
                    drop(fence);
                }
            })
        })
        .collect();
    // and some waits abandoned mid-way
    for s in &sets {
        let fence = h.presence.fence(s).await;
        let waiting = tokio::spawn({
            let presence = Arc::clone(&h.presence);
            let s = s.clone();
            async move { presence.fence(&s).await }
        });
        tokio::task::yield_now().await;
        waiting.abort();
        drop(fence);
    }
    for task in tasks {
        task.await.unwrap();
    }
    // a crowd of publishes waiting on one fence wake together when it drops,
    // and their handles drop at once on several workers
    for _ in 0..200 {
        let s = &sets[0];
        let fence = h.presence.fence(s).await;
        let crowd: Vec<_> = (0..16)
            .map(|_| {
                let presence = Arc::clone(&h.presence);
                let s = s.clone();
                tokio::spawn(
                    async move { presence.publish(&s, "app_event", &json!({})).await.unwrap() },
                )
            })
            .collect();
        until(|| crowd.iter().all(|task| !task.is_finished())).await;
        drop(fence);
        for task in crowd {
            task.await.unwrap();
        }
        assert_eq!(h.presence.fenced_sets(), 0, "every handle counted out");
    }
}

/// The ordering test on a multi-threaded runtime: the waiting publish runs on
/// another worker once the fence drops, and still misses the evicted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publish_waits_out_a_held_fence_across_workers() {
    for _ in 0..50 {
        let h = Harness::default();
        let s = set("open:a");
        let mut gone = h.connect();
        let mut stays = h.connect();
        h.watch(&gone, &s);
        h.watch(&stays, &s);
        let fence = h.presence.fence(&s).await;
        let publishing = tokio::spawn({
            let presence = Arc::clone(&h.presence);
            let s = s.clone();
            async move { presence.publish(&s, "app_event", &json!({})).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        assert!(!publishing.is_finished(), "the fence holds the publish");
        h.presence.evict(
            &PresenceEvictTarget::ActorInSet {
                actor_id: gone.actor,
                set_id: s.clone(),
            },
            EvictReason::Removed,
        );
        drop(fence);
        assert_eq!(publishing.await.unwrap().unwrap(), 1);
        assert_eq!(heard(&mut gone), [watch_ended(&s, "removed")]);
        assert_eq!(heard(&mut stays), [("app_event".to_owned(), json!({}))]);
        assert_eq!(h.presence.fenced_sets(), 0);
    }
}
