//! Unit tests of the room registry, over a real connection registry with
//! in-memory connections.

use std::num::NonZeroUsize;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    EvictReason, MemberId, ROOM_REJOIN_TOMBSTONE_TTL, ROOM_REJOIN_TOMBSTONES_PER_ACTOR,
    RealtimeScope, RoomError, RoomEvictTarget, RoomEvicted, RoomId, RoomIdError, RoomJoined,
    RoomRegistry, RoomRegistryOptions, RoomSeatAdmit, RoomSeatRequest,
};
use crate::{
    ConnectionId, ConnectionIdentity, ConnectionReceiver, ConnectionRegistry, connection_channel,
};

const BUDGET: usize = 1 << 20;

struct Harness {
    connections: Arc<ConnectionRegistry>,
    rooms: Arc<RoomRegistry>,
}

struct Client {
    id: ConnectionId,
    actor: Uuid,
    rx: ConnectionReceiver,
    signal: CancellationToken,
}

impl Default for Harness {
    fn default() -> Self {
        Self::new(RoomRegistryOptions::default())
    }
}

impl Harness {
    fn new(options: RoomRegistryOptions) -> Self {
        let connections = Arc::new(ConnectionRegistry::new());
        let rooms = Arc::new(RoomRegistry::new(Arc::clone(&connections), options));
        Self { connections, rooms }
    }

    /// A connection for a new actor.
    fn connect(&self) -> Client {
        self.connect_as(Uuid::new_v4())
    }

    /// A connection for `actor`.
    fn connect_as(&self, actor: Uuid) -> Client {
        self.connect_with_budget(actor, BUDGET)
    }

    fn connect_with_budget(&self, actor: Uuid, budget: usize) -> Client {
        let (sender, rx) = connection_channel(budget);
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

    fn reserve(&self, client: &Client, room: &RoomId) -> Result<super::PendingSeat, RoomError> {
        self.reserve_rejoin(client, room, None)
    }

    fn reserve_rejoin(
        &self,
        client: &Client,
        room: &RoomId,
        rejoin_of: Option<MemberId>,
    ) -> Result<super::PendingSeat, RoomError> {
        self.rooms.reserve_seat(RoomSeatRequest {
            connection_id: client.id,
            actor_id: client.actor,
            room_id: room.clone(),
            rejoin_of,
        })
    }

    fn join(&self, client: &Client, room: &RoomId) -> Result<RoomJoined, RoomError> {
        self.join_with(client, room, None, RoomSeatAdmit::default())
    }

    fn join_with(
        &self,
        client: &Client,
        room: &RoomId,
        rejoin_of: Option<MemberId>,
        admit: RoomSeatAdmit,
    ) -> Result<RoomJoined, RoomError> {
        let pending = self.reserve_rejoin(client, room, rejoin_of)?;
        self.rooms.admit_seat(pending, admit)
    }

    /// A connection for a new actor, seated in `room`.
    fn join_in(&self, room: &RoomId) -> (Client, RoomJoined) {
        let client = self.connect();
        let joined = self.join(&client, room).unwrap();
        (client, joined)
    }

    /// A connection for a new actor, watching `room`.
    fn watch_in(&self, room: &RoomId) -> Client {
        let client = self.connect();
        self.watch(&client, room).unwrap();
        client
    }

    fn watch(&self, client: &Client, room: &RoomId) -> Result<super::RoomOccupancy, RoomError> {
        let pending = self
            .rooms
            .reserve_watch(client.id, client.actor, room.clone())?;
        self.rooms.admit_watch(pending, None)
    }

    /// Close `client`'s socket the way its loop does, and wait for its
    /// disconnect waiter to release it.
    async fn disconnect(&self, client: &Client) {
        client.signal.cancel();
        self.connections.remove_connection(client.id);
        let rooms = Arc::clone(&self.rooms);
        let id = client.id;
        until(move || !rooms.state.lock().connections.contains_key(&id)).await;
    }

    fn room_exists(&self, room: &RoomId) -> bool {
        self.rooms.state.lock().rooms.contains_key(room)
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

fn room(id: &str) -> RoomId {
    RoomId::parse(id).unwrap()
}

/// Every frame queued for `client`, parsed.
fn frames(client: &mut Client) -> Vec<Value> {
    let mut out = Vec::new();
    while let Ok(frame) = client.rx.try_recv() {
        out.push(serde_json::from_str(frame.as_str()).unwrap());
    }
    out
}

/// The methods of every frame queued for `client`.
fn methods(client: &mut Client) -> Vec<String> {
    frames(client)
        .iter()
        .map(|f| f["method"].as_str().unwrap().to_owned())
        .collect()
}

fn member_ids(joined: &RoomJoined) -> Vec<MemberId> {
    joined.members.iter().map(|m| m.member_id).collect()
}

#[test]
fn room_ids_are_bounded_printable_ascii() {
    assert_eq!(RoomId::parse("space:1").unwrap().as_str(), "space:1");
    assert_eq!(RoomId::parse(&"x".repeat(128)).unwrap().as_str().len(), 128);
    assert_eq!(RoomId::parse(""), Err(RoomIdError::Length));
    assert_eq!(RoomId::parse(&"x".repeat(129)), Err(RoomIdError::Length));
    for bad in ["a b", "a\tb", "caf\u{e9}", "a\u{0}b", "\u{7f}"] {
        assert_eq!(RoomId::parse(bad), Err(RoomIdError::Character), "{bad:?}");
    }
}

#[test]
fn a_uuid_is_one_room_key() {
    let id = Uuid::from_u128(0x0123_4567_89ab_4cde_8f01_2345_6789_abcd);
    let key = RoomId::from_uuid(id);
    assert_eq!(key.as_str(), "01234567-89ab-4cde-8f01-23456789abcd");
    assert_eq!(RoomId::parse(key.as_str()), Ok(key.clone()));
    assert_eq!(key.to_uuid(), Some(id));
    // another spelling of the same UUID is another room, naming none
    for other in [
        "01234567-89AB-4CDE-8F01-23456789ABCD",
        "0123456789ab4cde8f0123456789abcd",
        "{01234567-89ab-4cde-8f01-23456789abcd}",
        "urn:uuid:01234567-89ab-4cde-8f01-23456789abcd",
        "line",
    ] {
        assert_eq!(room(other).to_uuid(), None, "{other}");
    }
}

#[tokio::test]
async fn a_join_answers_the_room_and_tells_the_others() {
    let h = Harness::default();
    let line = room("line");
    let mut a = h.connect();
    let mut b = h.connect();

    let joined_a = h
        .join_with(
            &a,
            &line,
            None,
            RoomSeatAdmit {
                state: Some("{\"mic\":false}".to_owned()),
                ..RoomSeatAdmit::default()
            },
        )
        .unwrap();
    assert_eq!(joined_a.seq, 1);
    assert_eq!(member_ids(&joined_a), [joined_a.member_id]);
    assert_eq!(joined_a.members[0].actor_id, a.actor);
    assert_eq!(
        joined_a.members[0].state.as_deref(),
        Some("{\"mic\":false}")
    );
    assert!(
        frames(&mut a).is_empty(),
        "the joiner hears only its answer"
    );

    let joined_b = h.join(&b, &line).unwrap();
    assert_eq!(joined_b.seq, 2);
    assert_eq!(
        member_ids(&joined_b),
        [joined_a.member_id, joined_b.member_id]
    );
    assert!(frames(&mut b).is_empty());
    let heard = frames(&mut a);
    assert_eq!(heard.len(), 1);
    assert_eq!(
        heard[0],
        json!({
            "jsonrpc": "2.0",
            "method": "room_member_joined",
            "params": {
                "room_id": "line",
                "seq": 2,
                "member": {"member_id": joined_b.member_id, "actor_id": b.actor, "state": null},
            },
        })
    );
    // the snapshot serializes as the wire answer
    assert_eq!(
        serde_json::to_value(&joined_b).unwrap()["topology"],
        json!("mesh")
    );
}

#[tokio::test]
async fn a_leave_tells_the_others_and_an_empty_room_is_deleted() {
    let h = Harness::default();
    let line = room("line");
    let (mut a, _) = h.join_in(&line);
    let (b, joined_b) = h.join_in(&line);
    frames(&mut a);

    assert!(h.rooms.leave(b.id, b.actor, &line));
    assert!(!h.rooms.leave(b.id, b.actor, &line), "idempotent");
    let heard = frames(&mut a);
    assert_eq!(
        heard[0]["params"],
        json!({"room_id": "line", "seq": 3, "member_id": joined_b.member_id})
    );

    assert!(h.rooms.leave(a.id, a.actor, &line));
    assert!(!h.room_exists(&line), "the empty room is deleted");
    assert!(h.rooms.occupancy(&line).is_none());
    // a new room by the same id starts again
    assert_eq!(h.join(&a, &line).unwrap().seq, 1);
}

#[tokio::test]
async fn a_send_reaches_its_addressee_or_the_room_minus_the_sender() {
    let h = Harness::new(RoomRegistryOptions {
        max_payload_bytes: 8,
        ..RoomRegistryOptions::default()
    });
    let line = room("line");
    let (mut a, joined_a) = h.join_in(&line);
    let (mut b, joined_b) = h.join_in(&line);
    let (mut c, _) = h.join_in(&line);
    let mut watcher = h.watch_in(&line);
    for client in [&mut a, &mut b, &mut c, &mut watcher] {
        frames(client);
    }

    let seq = h
        .rooms
        .send(a.id, a.actor, &line, Some(joined_b.member_id), "offer")
        .unwrap();
    let heard = frames(&mut b);
    assert_eq!(
        heard[0]["params"],
        json!({"room_id": "line", "seq": seq, "from": joined_a.member_id, "to": joined_b.member_id, "payload": "offer"})
    );
    assert!(frames(&mut a).is_empty());
    assert!(frames(&mut c).is_empty());

    h.rooms.send(a.id, a.actor, &line, None, "hi").unwrap();
    assert_eq!(methods(&mut b), ["room_message"]);
    assert_eq!(methods(&mut c), ["room_message"]);
    assert!(frames(&mut a).is_empty(), "not to the sender");
    assert!(frames(&mut watcher).is_empty(), "watchers get no messages");

    assert_eq!(
        h.rooms.send(watcher.id, watcher.actor, &line, None, "x"),
        Err(RoomError::NotJoined)
    );
    assert_eq!(
        h.rooms
            .send(a.id, a.actor, &line, Some(MemberId::random()), "x"),
        Err(RoomError::MemberNotFound)
    );
    // a seat never addresses itself
    assert_eq!(
        h.rooms
            .send(a.id, a.actor, &line, Some(joined_a.member_id), "x"),
        Err(RoomError::MemberNotFound)
    );
    assert!(frames(&mut a).is_empty());
    // the cap is UTF-8 bytes: four two-byte characters fit, five don't
    h.rooms
        .send(a.id, a.actor, &line, None, "\u{e9}\u{e9}\u{e9}\u{e9}")
        .unwrap();
    assert_eq!(
        h.rooms
            .send(a.id, a.actor, &line, None, "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"),
        Err(RoomError::PayloadTooLarge)
    );
}

#[tokio::test]
async fn state_reaches_the_others_and_the_watchers_and_is_bounded() {
    let h = Harness::new(RoomRegistryOptions {
        max_state_bytes: 4,
        ..RoomRegistryOptions::default()
    });
    let line = room("line");
    let (mut a, joined_a) = h.join_in(&line);
    let (mut b, _) = h.join_in(&line);
    let mut watcher = h.watch_in(&line);
    frames(&mut a);
    frames(&mut watcher);

    let seq = h
        .rooms
        .set_state(a.id, a.actor, &line, "on".to_owned())
        .unwrap();
    assert_eq!(seq, 3);
    assert!(frames(&mut a).is_empty(), "the setter has its answer");
    for client in [&mut b, &mut watcher] {
        let heard = frames(client);
        assert_eq!(
            heard[0]["params"],
            json!({"room_id": "line", "seq": 3, "member_id": joined_a.member_id, "state": "on"})
        );
    }
    assert_eq!(
        h.rooms.occupancy(&line).unwrap().members[0]
            .state
            .as_deref(),
        Some("on")
    );
    assert_eq!(
        h.rooms.set_state(a.id, a.actor, &line, "12345".to_owned()),
        Err(RoomError::StateTooLarge)
    );
    assert_eq!(
        h.rooms
            .set_state(watcher.id, watcher.actor, &line, "x".to_owned()),
        Err(RoomError::NotJoined)
    );
    let pending = h.reserve(&watcher, &line).unwrap();
    assert_eq!(
        h.rooms.admit_seat(
            pending,
            RoomSeatAdmit {
                state: Some("12345".to_owned()),
                ..RoomSeatAdmit::default()
            }
        ),
        Err(RoomError::StateTooLarge)
    );
    assert!(
        h.rooms.state.lock().flight.is_empty(),
        "the refused join leaves flight"
    );
}

/// Every event in a room takes the next `seq`, whatever its kind, so a
/// watcher sees one strictly increasing sequence.
#[tokio::test]
async fn every_event_in_a_room_takes_the_next_seq() {
    let h = Harness::default();
    let line = room("line");
    let mut watcher = h.connect();
    assert_eq!(h.watch(&watcher, &line).unwrap().seq, 0);
    let (a, _) = h.join_in(&line);
    let (b, _) = h.join_in(&line);
    let send_seq = h.rooms.send(a.id, a.actor, &line, None, "x").unwrap();
    h.rooms
        .set_state(b.id, b.actor, &line, "s".to_owned())
        .unwrap();
    h.rooms.leave(a.id, a.actor, &line);

    let seqs: Vec<u64> = frames(&mut watcher)
        .iter()
        .map(|f| f["params"]["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(
        send_seq, 3,
        "a message takes a seq though watchers never see it"
    );
    assert_eq!(seqs, [1, 2, 4, 5]);
    assert_eq!(h.rooms.occupancy(&line).unwrap().seq, 5);
}

#[tokio::test]
async fn a_watch_sees_the_members_without_joining_and_is_bounded() {
    let h = Harness::new(RoomRegistryOptions {
        max_watches_per_connection: 2,
        ..RoomRegistryOptions::default()
    });
    let line = room("line");
    let (a, joined_a) = h.join_in(&line);
    let mut watcher = h.connect();

    let occupancy = h.watch(&watcher, &line).unwrap();
    assert_eq!(occupancy.seq, 1);
    assert_eq!(occupancy.members.len(), 1);
    assert_eq!(occupancy.members[0].member_id, joined_a.member_id);
    // watching again answers again and counts once
    assert_eq!(h.watch(&watcher, &line).unwrap().seq, 1);
    h.watch(&watcher, &room("two")).unwrap();
    assert_eq!(
        h.watch(&watcher, &room("three")).unwrap_err(),
        RoomError::WatchLimit
    );

    h.rooms.leave(a.id, a.actor, &line);
    assert_eq!(methods(&mut watcher), ["room_member_left"]);
    assert!(h.room_exists(&line), "a watched room outlives its members");
    assert!(h.rooms.unwatch(watcher.id, &line));
    assert!(!h.rooms.unwatch(watcher.id, &line));
    assert!(!h.room_exists(&line), "and is deleted with its last watch");
    // a freed slot admits another watch
    h.watch(&watcher, &room("three")).unwrap();
}

/// The connection's watched rooms, sorted.
fn watched(h: &Harness, client: &Client) -> Vec<String> {
    let state = h.rooms.state.lock();
    let mut rooms: Vec<String> = state
        .connections
        .get(&client.id)
        .map_or_else(Vec::new, |conn| {
            conn.watches.iter().map(|r| r.as_str().to_owned()).collect()
        });
    rooms.sort();
    rooms
}

/// Reserve `ids` as one batch on `client`, then admit each under `scope`.
fn watch_batch(
    h: &Harness,
    client: &Client,
    ids: &[&str],
    scope: Option<&str>,
) -> Result<Vec<Option<super::RoomOccupancy>>, RoomError> {
    let pending = h.rooms.reserve_watches(
        client.id,
        client.actor,
        ids.iter().map(|id| room(id)).collect(),
    )?;
    h.rooms.admit_watches(
        pending
            .into_iter()
            .map(|watch| (watch, scope.map(RealtimeScope::new)))
            .collect(),
    )
}

#[tokio::test]
async fn a_batch_watch_admits_every_room_in_order() {
    let h = Harness::default();
    let (_, joined) = h.join_in(&room("b"));
    let watcher = h.connect();
    let occupancies = watch_batch(&h, &watcher, &["a", "b", "c"], None).unwrap();
    let rooms: Vec<&str> = occupancies
        .iter()
        .map(|o| o.as_ref().unwrap().room_id.as_str())
        .collect();
    assert_eq!(rooms, ["a", "b", "c"]);
    assert_eq!(
        occupancies[1].as_ref().unwrap().members[0].member_id,
        joined.member_id
    );
    assert_eq!(watched(&h, &watcher), ["a", "b", "c"]);
    assert!(h.rooms.state.lock().flight.is_empty());
}

#[tokio::test]
async fn a_batch_watch_past_the_bound_admits_none() {
    let h = Harness::new(RoomRegistryOptions {
        max_watches_per_connection: 3,
        ..RoomRegistryOptions::default()
    });
    let watcher = h.connect();
    h.watch(&watcher, &room("held")).unwrap();

    // the reserve refuses a batch that can't fit, before any read
    assert_eq!(
        watch_batch(&h, &watcher, &["a", "b", "c"], None).unwrap_err(),
        RoomError::WatchLimit
    );
    assert_eq!(
        watch_batch(&h, &watcher, &["a", "b", "c", "d"], None).unwrap_err(),
        RoomError::WatchLimit,
        "more rooms than a connection may watch"
    );
    assert_eq!(
        watch_batch(&h, &watcher, &["held", "held", "held", "held"], None).unwrap_err(),
        RoomError::WatchLimit,
        "more entries than the bound, repeats included, though they add no room"
    );
    assert_eq!(watched(&h, &watcher), ["held"]);
    assert!(h.rooms.state.lock().flight.is_empty());

    // a room already watched counts nothing, and a repeat counts once
    let occupancies = watch_batch(&h, &watcher, &["held", "a", "b"], None).unwrap();
    assert!(occupancies.iter().all(Option::is_some));
    assert_eq!(watched(&h, &watcher), ["a", "b", "held"]);
    assert!(h.rooms.unwatch(watcher.id, &room("a")));
    assert!(h.rooms.unwatch(watcher.id, &room("b")));
    let occupancies = watch_batch(&h, &watcher, &["c", "c"], None).unwrap();
    assert_eq!(occupancies.len(), 2);
    assert!(occupancies.iter().all(Option::is_some));
    assert_eq!(watched(&h, &watcher), ["c", "held"]);
}

#[tokio::test]
async fn a_batch_admit_counts_the_watches_admitted_while_it_was_in_flight() {
    let h = Harness::new(RoomRegistryOptions {
        max_watches_per_connection: 3,
        ..RoomRegistryOptions::default()
    });
    let watcher = h.connect();
    // two batches reserve side by side, each fitting alone
    let first = h
        .rooms
        .reserve_watches(watcher.id, watcher.actor, vec![room("a"), room("b")])
        .unwrap();
    let second = h
        .rooms
        .reserve_watches(watcher.id, watcher.actor, vec![room("c"), room("d")])
        .unwrap();
    let admit = |pending: Vec<super::PendingWatch>| {
        h.rooms
            .admit_watches(pending.into_iter().map(|w| (w, None)).collect())
    };
    assert_eq!(admit(first).unwrap().len(), 2);
    assert_eq!(admit(second).unwrap_err(), RoomError::WatchLimit);
    assert_eq!(
        watched(&h, &watcher),
        ["a", "b"],
        "the second admitted none"
    );
    assert!(h.rooms.state.lock().flight.is_empty());
}

#[tokio::test]
async fn a_batch_leaves_out_a_watch_evicted_in_flight() {
    let h = Harness::default();
    let watcher = h.connect();
    let pending = h
        .rooms
        .reserve_watches(
            watcher.id,
            watcher.actor,
            vec![room("a"), room("b"), room("c")],
        )
        .unwrap();
    // one room closed, one scope evicted, while the authorizer read
    h.rooms
        .evict(&RoomEvictTarget::Room(room("a")), EvictReason::Closed);
    h.rooms.evict(
        &RoomEvictTarget::Scope(RealtimeScope::new("gone")),
        EvictReason::Removed,
    );
    let scopes = ["kept", "gone", "kept"];
    let occupancies = h
        .rooms
        .admit_watches(
            pending
                .into_iter()
                .zip(scopes)
                .map(|(watch, scope)| (watch, Some(RealtimeScope::new(scope))))
                .collect(),
        )
        .unwrap();
    let admitted: Vec<Option<&str>> = occupancies
        .iter()
        .map(|o| o.as_ref().map(|o| o.room_id.as_str()))
        .collect();
    assert_eq!(admitted, [None, None, Some("c")]);
    assert_eq!(watched(&h, &watcher), ["c"]);
    assert!(h.rooms.state.lock().flight.is_empty());
}

#[tokio::test]
async fn a_batch_on_a_closed_socket_admits_none() {
    let h = Harness::default();
    let watcher = h.connect();
    let pending = h
        .rooms
        .reserve_watches(watcher.id, watcher.actor, vec![room("a"), room("b")])
        .unwrap();
    h.disconnect(&watcher).await;
    assert_eq!(
        h.rooms
            .admit_watches(pending.into_iter().map(|w| (w, None)).collect())
            .unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert!(h.rooms.state.lock().flight.is_empty());
    assert!(!h.room_exists(&room("a")));
    assert_eq!(
        h.rooms
            .reserve_watches(watcher.id, watcher.actor, vec![room("a")])
            .unwrap_err(),
        RoomError::ConnectionClosed
    );
}

#[tokio::test]
async fn a_dropped_batch_leaves_nothing_in_flight() {
    let h = Harness::default();
    let watcher = h.connect();
    let pending = h
        .rooms
        .reserve_watches(watcher.id, watcher.actor, vec![room("a"), room("b")])
        .unwrap();
    assert_eq!(h.rooms.state.lock().flight.len(), 2);
    drop(pending);
    assert!(h.rooms.state.lock().flight.is_empty());
    assert!(watched(&h, &watcher).is_empty());
}

#[tokio::test]
async fn a_full_room_refuses_and_a_verdict_lowers_the_cap() {
    let h = Harness::new(RoomRegistryOptions {
        max_members_per_room: NonZeroUsize::new(2).unwrap(),
        ..RoomRegistryOptions::default()
    });
    let line = room("line");
    let a = h.connect();
    let b = h.connect();
    let c = h.connect();
    let below = RoomSeatAdmit {
        max_members: Some(1),
        ..RoomSeatAdmit::default()
    };
    h.join(&a, &line).unwrap();
    assert_eq!(
        h.join_with(&b, &line, None, below).unwrap_err(),
        RoomError::Full
    );
    let above = RoomSeatAdmit {
        max_members: Some(10),
        ..RoomSeatAdmit::default()
    };
    h.join_with(&b, &line, None, above).unwrap();
    assert_eq!(h.join(&c, &line).unwrap_err(), RoomError::Full);
    assert!(
        h.rooms.state.lock().flight.is_empty(),
        "a refused join leaves nothing"
    );
}

/// An actor at its seat elsewhere, refused by a full room, keeps its seat.
#[tokio::test]
async fn a_refused_join_displaces_nothing() {
    let h = Harness::new(RoomRegistryOptions {
        max_members_per_room: NonZeroUsize::new(1).unwrap(),
        ..RoomRegistryOptions::default()
    });
    let (here, full) = (room("here"), room("full"));
    let mut a = h.connect();
    let b = h.connect();
    let joined = h.join(&a, &here).unwrap();
    h.join(&b, &full).unwrap();
    assert_eq!(h.join(&a, &full).unwrap_err(), RoomError::Full);
    assert!(frames(&mut a).is_empty());
    assert_eq!(
        h.rooms.occupancy(&here).unwrap().members[0].member_id,
        joined.member_id
    );
}

/// A full room still seats an actor whose move frees a seat in it.
#[tokio::test]
async fn a_move_within_a_full_room_frees_its_own_seat() {
    let h = Harness::new(RoomRegistryOptions {
        max_members_per_room: NonZeroUsize::new(1).unwrap(),
        ..RoomRegistryOptions::default()
    });
    let line = room("line");
    let actor = Uuid::new_v4();
    let old = h.connect_as(actor);
    let new = h.connect_as(actor);
    h.join(&old, &line).unwrap();
    let joined = h.join(&new, &line).unwrap();
    assert_eq!(member_ids(&joined), [joined.member_id]);
}

#[tokio::test]
async fn a_join_moves_the_actors_seat_from_another_room() {
    let h = Harness::default();
    let (first, second) = (room("first"), room("second"));
    let actor = Uuid::new_v4();
    let mut tab = h.connect_as(actor);
    let mut other = h.connect();
    let old = h.join(&tab, &first).unwrap();
    h.join(&other, &first).unwrap();
    frames(&mut tab);

    let new = h.join(&tab, &second).unwrap();
    assert_eq!(
        frames(&mut tab)[0]["params"],
        json!({"room_id": "first", "member_id": old.member_id, "reason": "moved", "moved_to": "second"})
    );
    assert_eq!(
        frames(&mut other)[0]["params"],
        json!({"room_id": "first", "seq": 3, "member_id": old.member_id})
    );
    assert_eq!(h.rooms.occupancy(&first).unwrap().members.len(), 1);
    assert_eq!(member_ids(&new), [new.member_id]);
    // the moved seat can't be taken back
    assert_eq!(
        h.join_with(&tab, &first, Some(old.member_id), RoomSeatAdmit::default())
            .unwrap_err(),
        RoomError::SeatMoved
    );
}

/// Two sockets of one actor reserve, then admit in the reverse order: the
/// last admitted wins, whichever reserved first.
#[tokio::test]
async fn the_last_admitted_of_two_sockets_wins() {
    let h = Harness::default();
    let line = room("line");
    let actor = Uuid::new_v4();
    let mut tab_1 = h.connect_as(actor);
    let mut tab_2 = h.connect_as(actor);
    let pending_1 = h.reserve(&tab_1, &line).unwrap();
    let pending_2 = h.reserve(&tab_2, &line).unwrap();

    let joined_2 = h
        .rooms
        .admit_seat(pending_2, RoomSeatAdmit::default())
        .unwrap();
    let joined_1 = h
        .rooms
        .admit_seat(pending_1, RoomSeatAdmit::default())
        .unwrap();
    assert_eq!(member_ids(&joined_1), [joined_1.member_id]);
    assert_eq!(
        frames(&mut tab_2)[0]["params"],
        json!({"room_id": "line", "member_id": joined_2.member_id, "reason": "moved", "moved_to": "line"})
    );
    assert!(frames(&mut tab_1).is_empty());
}

/// A connection joining a room it sits in again moves its own seat.
#[tokio::test]
async fn joining_again_moves_the_connections_own_seat() {
    let h = Harness::default();
    let line = room("line");
    let mut a = h.connect();
    let first = h.join(&a, &line).unwrap();
    let second = h.join(&a, &line).unwrap();
    assert_ne!(first.member_id, second.member_id);
    assert_eq!(member_ids(&second), [second.member_id]);
    assert_eq!(methods(&mut a), ["room_seat_lost"]);
}

/// A connection whose requests act as two actors of one account holds a seat
/// for each, and every seat operation touches only the acting actor's own.
#[tokio::test]
async fn seats_are_per_actor_on_one_connection() {
    let h = Harness::default();
    let line = room("line");
    let mut tab = h.connect();
    let other_actor = Uuid::new_v4();
    let mut other = h.connect();
    let first = h.join(&tab, &line).unwrap();
    let pending = h
        .rooms
        .reserve_seat(RoomSeatRequest {
            connection_id: tab.id,
            actor_id: other_actor,
            room_id: line.clone(),
            rejoin_of: None,
        })
        .unwrap();
    let second = h
        .rooms
        .admit_seat(pending, RoomSeatAdmit::default())
        .unwrap();
    assert_eq!(
        member_ids(&second),
        [first.member_id, second.member_id],
        "the second actor's join moved nothing"
    );
    h.join(&other, &line).unwrap();
    frames(&mut tab);
    frames(&mut other);

    // a state set and a send act from the acting actor's seat
    h.rooms
        .set_state(tab.id, other_actor, &line, "s".to_owned())
        .unwrap();
    assert_eq!(
        frames(&mut other)[0]["params"]["member_id"],
        json!(second.member_id)
    );
    // events skip the seat that caused them, not its connection: the first
    // seat on the same socket hears the second's state
    assert_eq!(
        frames(&mut tab)[0]["params"]["member_id"],
        json!(second.member_id)
    );
    h.rooms
        .send(tab.id, other_actor, &line, Some(first.member_id), "p")
        .unwrap();
    let heard = frames(&mut tab);
    assert_eq!(heard[0]["params"]["from"], json!(second.member_id));
    assert_eq!(heard[0]["params"]["to"], json!(first.member_id));
    // an actor with no seat on the connection has nothing to act on
    let stranger = Uuid::new_v4();
    assert_eq!(
        h.rooms.send(tab.id, stranger, &line, None, "p"),
        Err(RoomError::NotJoined)
    );
    assert!(!h.rooms.leave(tab.id, stranger, &line));

    // a leave ends only the acting actor's seat
    assert!(h.rooms.leave(tab.id, other_actor, &line));
    let members = h.rooms.occupancy(&line).unwrap().members;
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m.member_id == first.member_id));
    h.rooms
        .send(tab.id, tab.actor, &line, None, "still here")
        .unwrap();
}

#[tokio::test]
async fn a_seat_lost_to_a_disconnect_is_rejoined() {
    let h = Harness::default();
    let line = room("line");
    let actor = Uuid::new_v4();
    let mut other = h.connect();
    h.join(&other, &line).unwrap();
    let old_tab = h.connect_as(actor);
    let old = h.join(&old_tab, &line).unwrap();
    frames(&mut other);

    h.disconnect(&old_tab).await;
    assert_eq!(
        frames(&mut other)[0]["params"],
        json!({"room_id": "line", "seq": 3, "member_id": old.member_id})
    );
    let new_tab = h.connect_as(actor);
    h.join_with(
        &new_tab,
        &line,
        Some(old.member_id),
        RoomSeatAdmit::default(),
    )
    .unwrap();
    assert!(
        h.rooms
            .state
            .lock()
            .tombstones
            .by_actor
            .get(&actor)
            .is_some_and(|tombstones| tombstones.iter().any(|tombstone| {
                tombstone.member_id == old.member_id
                    && tombstone.kind == super::TombstoneKind::Disconnected
            })),
        "the rejoin keeps the tombstone it named as it was"
    );
}

/// A rejoin's answer lost with its socket: its client names the same seat
/// again, seated until another join seats the actor, then refused, so it
/// never takes the seat back from a newer tab.
#[tokio::test]
async fn a_seat_once_rejoined_is_seated_again_until_another_join() {
    let h = Harness::default();
    let (line, other) = (room("line"), room("other"));
    let actor = Uuid::new_v4();
    let first_tab = h.connect_as(actor);
    let first = h.join(&first_tab, &line).unwrap();
    h.disconnect(&first_tab).await;
    let rejoined_tab = h.connect_as(actor);
    let rejoined = h
        .join_with(
            &rejoined_tab,
            &line,
            Some(first.member_id),
            RoomSeatAdmit::default(),
        )
        .unwrap();
    h.disconnect(&rejoined_tab).await;

    // before any other join: seated again, moving the first rejoin's seat
    let mut again_tab = h.connect_as(actor);
    let again = h
        .join_with(
            &again_tab,
            &line,
            Some(first.member_id),
            RoomSeatAdmit::default(),
        )
        .unwrap();
    let last_tab = h.connect_as(actor);
    let last = h
        .join_with(
            &last_tab,
            &line,
            Some(first.member_id),
            RoomSeatAdmit::default(),
        )
        .unwrap();
    let again_frames = frames(&mut again_tab);
    assert_eq!(again_frames.len(), 1);
    assert_eq!(
        again_frames[0]["params"],
        json!({"room_id": "line", "member_id": again.member_id, "reason": "moved", "moved_to": "line"})
    );
    // the rejoined seat itself counts as moved since
    assert_eq!(
        h.reserve_rejoin(&h.connect_as(actor), &line, Some(rejoined.member_id))
            .unwrap_err(),
        RoomError::SeatMoved
    );

    // once another join seats the actor: refused, the newer tab keeping its seat
    h.disconnect(&last_tab).await;
    let newer_tab = h.connect_as(actor);
    let newer = h.join(&newer_tab, &other).unwrap();
    for named in [first.member_id, last.member_id] {
        assert_eq!(
            h.reserve_rejoin(&h.connect_as(actor), &line, Some(named))
                .unwrap_err(),
            RoomError::SeatMoved
        );
    }
    assert_eq!(
        h.rooms.occupancy(&other).unwrap().members[0].member_id,
        newer.member_id
    );
}

/// The steal-back: a seat released by its disconnect, then the actor seated
/// elsewhere — the dead seat's rejoin must not take the new seat back.
#[tokio::test]
async fn a_rejoin_after_the_actor_moved_on_is_refused() {
    let h = Harness::default();
    let (first, second) = (room("first"), room("second"));
    let actor = Uuid::new_v4();
    let dead_tab = h.connect_as(actor);
    let old = h.join(&dead_tab, &first).unwrap();
    h.disconnect(&dead_tab).await;

    let live_tab = h.connect_as(actor);
    let live = h.join(&live_tab, &second).unwrap();

    let reconnected = h.connect_as(actor);
    assert_eq!(
        h.reserve_rejoin(&reconnected, &first, Some(old.member_id))
            .unwrap_err(),
        RoomError::SeatMoved,
        "refused at the reserve, before the authorizer"
    );
    assert_eq!(
        h.rooms.occupancy(&second).unwrap().members[0].member_id,
        live.member_id
    );
}

/// A rejoin that takes back the very seat it names, its old socket's close
/// not yet seen: that seat stays released, so a rejoin whose answer was lost
/// too names it again and is seated, until another join seats the actor.
#[tokio::test]
async fn a_rejoin_taking_back_a_seat_its_old_socket_still_holds_can_be_named_again() {
    let h = Harness::default();
    let (line, other) = (room("line"), room("other"));
    let actor = Uuid::new_v4();
    // the half-open socket still holds its seat
    let half_open = h.connect_as(actor);
    let held = h.join(&half_open, &line).unwrap();
    let rejoined_tab = h.connect_as(actor);
    h.join_with(
        &rejoined_tab,
        &line,
        Some(held.member_id),
        RoomSeatAdmit::default(),
    )
    .unwrap();
    h.disconnect(&rejoined_tab).await;

    let again_tab = h.connect_as(actor);
    h.join_with(
        &again_tab,
        &line,
        Some(held.member_id),
        RoomSeatAdmit::default(),
    )
    .expect("no other join seated the actor");

    h.join(&h.connect_as(actor), &other).unwrap();
    assert_eq!(
        h.reserve_rejoin(&h.connect_as(actor), &line, Some(held.member_id))
            .unwrap_err(),
        RoomError::SeatMoved
    );
}

/// A tombstone another join turns moved guards a TTL from that join, not
/// from the disconnect that released it.
#[tokio::test(start_paused = true)]
async fn a_tombstone_turned_moved_ages_from_the_join_that_moved_it() {
    let h = Harness::default();
    let (line, other) = (room("line"), room("other"));
    let actor = Uuid::new_v4();
    let dead_tab = h.connect_as(actor);
    let old = h.join(&dead_tab, &line).unwrap();
    h.disconnect(&dead_tab).await;
    tokio::time::advance(ROOM_REJOIN_TOMBSTONE_TTL * 3 / 4).await;
    h.join(&h.connect_as(actor), &other).unwrap();
    // past a TTL from the disconnect, within one from the join
    tokio::time::advance(ROOM_REJOIN_TOMBSTONE_TTL / 2).await;
    assert_eq!(
        h.reserve_rejoin(&h.connect_as(actor), &line, Some(old.member_id))
            .unwrap_err(),
        RoomError::SeatMoved
    );
    // a TTL from the join: it guards nothing
    tokio::time::advance(ROOM_REJOIN_TOMBSTONE_TTL / 2).await;
    h.join_with(
        &h.connect_as(actor),
        &line,
        Some(old.member_id),
        RoomSeatAdmit::default(),
    )
    .expect("past its time a tombstone guards nothing");
}

/// The guard is decided at the admit too: a rejoin reserved before the
/// actor's other join admitted is refused after it.
#[tokio::test]
async fn a_rejoin_in_flight_when_the_actor_moved_on_is_refused() {
    let h = Harness::default();
    let (first, second) = (room("first"), room("second"));
    let actor = Uuid::new_v4();
    let dead_tab = h.connect_as(actor);
    let old = h.join(&dead_tab, &first).unwrap();
    h.disconnect(&dead_tab).await;

    let reconnected = h.connect_as(actor);
    let rejoin = h
        .reserve_rejoin(&reconnected, &first, Some(old.member_id))
        .unwrap();
    let live_tab = h.connect_as(actor);
    h.join(&live_tab, &second).unwrap();
    assert_eq!(
        h.rooms
            .admit_seat(rejoin, RoomSeatAdmit::default())
            .unwrap_err(),
        RoomError::SeatMoved
    );
}

#[tokio::test(start_paused = true)]
async fn tombstones_are_short_and_few() {
    let h = Harness::default();
    let (first, second) = (room("first"), room("second"));
    let actor = Uuid::new_v4();
    let tab = h.connect_as(actor);
    let old = h.join(&tab, &first).unwrap();
    h.join(&tab, &second).unwrap();
    tokio::time::advance(ROOM_REJOIN_TOMBSTONE_TTL).await;
    let late = h.connect_as(actor);
    h.join_with(&late, &first, Some(old.member_id), RoomSeatAdmit::default())
        .expect("past its time a tombstone guards nothing");

    // moves past the per-actor bound forget the oldest: each join moves the
    // seat the one before it took
    let mut seats = Vec::new();
    for _ in 0..ROOM_REJOIN_TOMBSTONES_PER_ACTOR + 2 {
        seats.push(h.join(&tab, &first).unwrap().member_id);
    }
    let tombstones = h.rooms.state.lock().tombstones.by_actor[&actor].len();
    assert_eq!(tombstones, ROOM_REJOIN_TOMBSTONES_PER_ACTOR);
    let fresh = h.connect_as(actor);
    drop(h.reserve_rejoin(&fresh, &first, Some(seats[0])).unwrap());
    assert_eq!(
        h.reserve_rejoin(&fresh, &first, Some(seats[1]))
            .unwrap_err(),
        RoomError::SeatMoved
    );
}

/// An eviction reaches a join between its reserve and its admit: by actor,
/// by actor in its room (seats and watches, or seats alone), and by room
/// outright, by scope only when the
/// verdict names that scope.
#[tokio::test]
async fn an_eviction_reaches_a_join_in_flight() {
    let h = Harness::default();
    let line = room("line");
    let a = h.connect();
    let scope = RealtimeScope::new("group-1");
    let in_scope = || RoomSeatAdmit {
        scope: Some(scope.clone()),
        ..RoomSeatAdmit::default()
    };

    for target in [
        RoomEvictTarget::Actor(a.actor),
        RoomEvictTarget::ActorInRoom {
            actor_id: a.actor,
            room_id: line.clone(),
        },
        RoomEvictTarget::Room(line.clone()),
        RoomEvictTarget::Scope(scope.clone()),
        RoomEvictTarget::ActorInScope {
            actor_id: a.actor,
            scope: scope.clone(),
        },
    ] {
        let pending = h.reserve(&a, &line).unwrap();
        let evicted = h.rooms.evict(&target, EvictReason::Removed);
        assert_eq!(
            evicted,
            RoomEvicted {
                pending: 1,
                ..RoomEvicted::default()
            },
            "{target:?}"
        );
        assert_eq!(
            h.rooms.admit_seat(pending, in_scope()).unwrap_err(),
            RoomError::Revoked,
            "{target:?}"
        );
        assert!(!h.room_exists(&line));
    }

    // a scope eviction leaves a join admitted under another scope alone
    let pending = h.reserve(&a, &line).unwrap();
    h.rooms.evict(
        &RoomEvictTarget::Scope(RealtimeScope::new("group-2")),
        EvictReason::Removed,
    );
    h.rooms.admit_seat(pending, in_scope()).unwrap();
    // and an eviction of another actor leaves it alone outright
    let b = h.connect();
    let pending = h.reserve(&b, &line).unwrap();
    h.rooms
        .evict(&RoomEvictTarget::Actor(a.actor), EvictReason::Removed);
    h.rooms.admit_seat(pending, in_scope()).unwrap();
    // an actor-in-room eviction leaves the actor's join to another room, and
    // another actor's join to the room, alone
    let other = room("other");
    let c = h.connect();
    let elsewhere = h.reserve(&a, &other).unwrap();
    let neighbour = h.reserve(&c, &line).unwrap();
    let evicted = h.rooms.evict(
        &RoomEvictTarget::ActorInRoom {
            actor_id: a.actor,
            room_id: line,
        },
        EvictReason::AccessEnded,
    );
    assert_eq!(evicted.pending, 0);
    h.rooms.admit_seat(elsewhere, in_scope()).unwrap();
    h.rooms.admit_seat(neighbour, in_scope()).unwrap();
}

/// An actor-in-room eviction ends the actor's seats and watches in that room
/// alone, telling each `access_ended`; the actor's place in other rooms, and
/// the other members, stay.
#[tokio::test]
async fn an_actor_in_room_eviction_ends_only_that_room() {
    let h = Harness::default();
    let line = room("line");
    let other = room("other");
    let actor = Uuid::new_v4();
    // the evictee sits in the line on one socket and watches both rooms on
    // another, where someone else sits
    let mut seated = h.connect_as(actor);
    let mut watching = h.connect_as(actor);
    let line_seat = h.join(&seated, &line).unwrap();
    h.watch(&watching, &line).unwrap();
    h.watch(&watching, &other).unwrap();
    let (mut stays, _) = h.join_in(&line);
    let (mut elsewhere, other_seat) = h.join_in(&other);
    for client in [&mut seated, &mut watching, &mut stays, &mut elsewhere] {
        frames(client);
    }

    let evicted = h.rooms.evict(
        &RoomEvictTarget::ActorInRoom {
            actor_id: actor,
            room_id: line.clone(),
        },
        EvictReason::AccessEnded,
    );
    assert_eq!(
        evicted,
        RoomEvicted {
            seats: 1,
            watches: 1,
            pending: 0
        }
    );
    assert_eq!(
        frames(&mut seated),
        [
            json!({"jsonrpc": "2.0", "method": "room_seat_lost", "params": {
                "room_id": "line", "member_id": line_seat.member_id,
                "reason": "access_ended", "moved_to": null
            }})
        ]
    );
    assert_eq!(
        frames(&mut watching),
        [
            json!({"jsonrpc": "2.0", "method": "room_watch_ended", "params": {
                "room_id": "line", "reason": "access_ended"
            }})
        ]
    );
    // the room hears who left, never why
    let heard = frames(&mut stays);
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0]["method"], "room_member_left");
    assert_eq!(
        heard[0]["params"],
        json!({"room_id": "line", "seq": 3, "member_id": line_seat.member_id})
    );

    let line_members = h.rooms.occupancy(&line).unwrap().members;
    assert_eq!(line_members.len(), 1);
    assert!(line_members.iter().all(|m| m.actor_id != actor));
    let other_members = h.rooms.occupancy(&other).unwrap().members;
    assert_eq!(
        other_members
            .iter()
            .map(|m| m.member_id)
            .collect::<Vec<_>>(),
        [other_seat.member_id]
    );
    // the watch of the other room stays: it still hears that room's events
    h.rooms
        .set_state(elsewhere.id, elsewhere.actor, &other, "s".to_owned())
        .unwrap();
    assert_eq!(methods(&mut watching), ["room_member_state"]);
    assert!(frames(&mut elsewhere).is_empty());
}

#[tokio::test]
async fn an_eviction_covers_seats_and_watches() {
    let h = Harness::default();
    let line = room("line");
    let scope = RealtimeScope::new("group");
    let actor = Uuid::new_v4();
    // the evicted actor sits in the room on one socket and watches it on another
    let mut seated = h.connect_as(actor);
    let mut watching = h.connect_as(actor);
    let mut stays = h.connect();
    let pending = h.reserve(&seated, &line).unwrap();
    let joined = h
        .rooms
        .admit_seat(
            pending,
            RoomSeatAdmit {
                scope: Some(scope.clone()),
                ..RoomSeatAdmit::default()
            },
        )
        .unwrap();
    h.join(&stays, &line).unwrap();
    let pending = h
        .rooms
        .reserve_watch(watching.id, actor, line.clone())
        .unwrap();
    h.rooms.admit_watch(pending, Some(scope.clone())).unwrap();
    for client in [&mut seated, &mut watching, &mut stays] {
        frames(client);
    }

    let evicted = h.rooms.evict(
        &RoomEvictTarget::ActorInScope {
            actor_id: actor,
            scope,
        },
        EvictReason::Removed,
    );
    assert_eq!(
        evicted,
        RoomEvicted {
            seats: 1,
            watches: 1,
            pending: 0
        }
    );
    assert_eq!(
        frames(&mut seated)[0]["params"],
        json!({"room_id": "line", "member_id": joined.member_id, "reason": "removed", "moved_to": null})
    );
    assert_eq!(
        frames(&mut watching)[0],
        json!({"jsonrpc": "2.0", "method": "room_watch_ended", "params": {"room_id": "line", "reason": "removed"}})
    );
    assert_eq!(
        frames(&mut stays)[0]["params"],
        json!({"room_id": "line", "seq": 3, "member_id": joined.member_id})
    );
    assert_eq!(h.rooms.occupancy(&line).unwrap().members.len(), 1);
}

/// A join or watch admitted on a registry that didn't issue it is refused,
/// and withdrawn from the one that did.
#[tokio::test]
async fn an_admit_on_another_registry_is_refused() {
    let h = Harness::default();
    let other = Harness::default();
    let a = h.connect();
    let line = room("line");
    let pending = h.reserve(&a, &line).unwrap();
    assert_eq!(
        other.rooms.admit_seat(pending, RoomSeatAdmit::default()),
        Err(RoomError::Revoked)
    );
    let pending = h.rooms.reserve_watch(a.id, a.actor, line).unwrap();
    assert_eq!(
        other.rooms.admit_watch(pending, None).map(|_| ()),
        Err(RoomError::Revoked)
    );
    let state = h.rooms.state.lock();
    assert!(state.flight.is_empty());
    assert_eq!(state.flight.on_connection(a.id), 0);
}

/// Closing a room tells each member its seat is lost and each watcher its
/// watch ended, and no one about the others leaving.
#[tokio::test]
async fn closing_a_room_ends_every_seat_and_watch() {
    let h = Harness::default();
    let line = room("line");
    let (mut a, _) = h.join_in(&line);
    let (mut b, _) = h.join_in(&line);
    let mut watcher = h.watch_in(&line);
    for client in [&mut a, &mut b, &mut watcher] {
        frames(client);
    }

    let evicted = h
        .rooms
        .evict(&RoomEvictTarget::Room(line.clone()), EvictReason::Closed);
    assert_eq!((evicted.seats, evicted.watches), (2, 1));
    for client in [&mut a, &mut b] {
        let heard = frames(client);
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0]["method"], "room_seat_lost");
        assert_eq!(heard[0]["params"]["reason"], "room_closed");
    }
    assert_eq!(methods(&mut watcher), ["room_watch_ended"]);
    assert!(!h.room_exists(&line));
}

#[tokio::test]
async fn a_leave_supersedes_the_connections_join_in_flight() {
    let h = Harness::default();
    let line = room("line");
    let a = h.connect();
    let pending = h.reserve(&a, &line).unwrap();
    // another actor's leave on the connection leaves the join alone
    assert!(!h.rooms.leave(a.id, Uuid::new_v4(), &line));
    assert!(h.rooms.leave(a.id, a.actor, &line));
    assert_eq!(
        h.rooms
            .admit_seat(pending, RoomSeatAdmit::default())
            .unwrap_err(),
        RoomError::JoinSuperseded
    );
}

#[tokio::test]
async fn a_dropped_join_in_flight_leaves_nothing() {
    let h = Harness::default();
    let a = h.connect();
    let pending = h.reserve(&a, &room("line")).unwrap();
    assert_eq!(h.rooms.state.lock().flight.len(), 1);
    drop(pending);
    let state = h.rooms.state.lock();
    assert!(state.flight.is_empty());
    assert_eq!(state.flight.on_connection(a.id), 0);
}

#[tokio::test]
async fn a_closed_socket_is_refused_at_either_phase() {
    let h = Harness::default();
    let line = room("line");

    // cancelled while still registered — the window between a close path
    // firing the token and the socket's loop removing the connection: no
    // entry, no waiter
    let closing = h.connect();
    closing.signal.cancel();
    assert!(h.connections.is_registered(closing.id));
    assert_eq!(
        h.reserve(&closing, &line).unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert_eq!(
        h.rooms
            .reserve_watch(closing.id, closing.actor, line.clone())
            .unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert_eq!(h.rooms.live_waiters(), 0);
    assert!(h.rooms.state.lock().connections.is_empty());

    // closed before the reserve: no entry, no waiter
    let gone = h.connect();
    gone.signal.cancel();
    h.connections.remove_connection(gone.id);
    assert_eq!(
        h.reserve(&gone, &line).unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert_eq!(
        h.rooms
            .reserve_watch(gone.id, gone.actor, line.clone())
            .unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert_eq!(h.rooms.live_waiters(), 0);

    // closed between the two: refused at once, before its waiter runs
    let a = h.connect();
    let pending = h.reserve(&a, &line).unwrap();
    a.signal.cancel();
    assert_eq!(
        h.rooms
            .admit_seat(pending, RoomSeatAdmit::default())
            .unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert!(!h.room_exists(&line));
}

#[tokio::test]
async fn a_disconnect_releases_every_seat_and_watch() {
    let h = Harness::default();
    let (first, second, watched) = (room("first"), room("second"), room("watched"));
    // a socket that sits in both rooms, as two actors of its account
    let mut other = h.connect();
    h.join(&other, &first).unwrap();
    let pending = h
        .rooms
        .reserve_seat(RoomSeatRequest {
            connection_id: other.id,
            actor_id: Uuid::new_v4(),
            room_id: second.clone(),
            rejoin_of: None,
        })
        .unwrap();
    h.rooms
        .admit_seat(pending, RoomSeatAdmit::default())
        .unwrap();
    // the leaving socket sits in each room as another actor of its account
    let leaving = h.connect();
    let in_first = h.join(&leaving, &first).unwrap();
    let pending = h
        .rooms
        .reserve_seat(RoomSeatRequest {
            connection_id: leaving.id,
            actor_id: Uuid::new_v4(),
            room_id: second.clone(),
            rejoin_of: None,
        })
        .unwrap();
    let in_second = h
        .rooms
        .admit_seat(pending, RoomSeatAdmit::default())
        .unwrap();
    h.watch(&leaving, &watched).unwrap();
    let in_flight = h.reserve(&leaving, &room("third")).unwrap();
    frames(&mut other);

    h.disconnect(&leaving).await;
    let mut left: Vec<Value> = frames(&mut other)
        .into_iter()
        .map(|f| f["params"].clone())
        .collect();
    left.sort_by_key(|p| p["room_id"].as_str().unwrap().to_owned());
    assert_eq!(
        left,
        [
            json!({"room_id": "first", "seq": 3, "member_id": in_first.member_id}),
            json!({"room_id": "second", "seq": 3, "member_id": in_second.member_id}),
        ]
    );
    assert!(!h.room_exists(&watched));
    assert_eq!(
        h.rooms
            .admit_seat(in_flight, RoomSeatAdmit::default())
            .unwrap_err(),
        RoomError::ConnectionClosed
    );
    assert_eq!(h.rooms.live_waiters(), 1, "only the other connection's");
}

/// A disconnect releases the seat of every actor that joined on the
/// connection, not one per room.
#[tokio::test]
async fn a_disconnect_releases_every_actors_seat() {
    let h = Harness::default();
    let line = room("line");
    let tab = h.connect();
    let second_actor = Uuid::new_v4();
    let mut other = h.connect();
    h.join(&tab, &line).unwrap();
    let pending = h
        .rooms
        .reserve_seat(RoomSeatRequest {
            connection_id: tab.id,
            actor_id: second_actor,
            room_id: line.clone(),
            rejoin_of: None,
        })
        .unwrap();
    h.rooms
        .admit_seat(pending, RoomSeatAdmit::default())
        .unwrap();
    h.join(&other, &line).unwrap();
    frames(&mut other);

    h.disconnect(&tab).await;
    assert_eq!(
        methods(&mut other),
        ["room_member_left", "room_member_left"]
    );
    assert_eq!(h.rooms.occupancy(&line).unwrap().members.len(), 1);
    assert!(
        !h.rooms
            .state
            .lock()
            .seat_of_actor
            .contains_key(&second_actor)
    );
}

/// A watch is one per connection and room, held for whichever actor last
/// asked: evicting that actor ends it, evicting an earlier asker doesn't.
#[tokio::test]
async fn a_watch_is_held_for_the_actor_that_last_asked() {
    let h = Harness::default();
    let line = room("line");
    let mut tab = h.connect();
    let second_actor = Uuid::new_v4();
    h.watch(&tab, &line).unwrap();
    let pending = h
        .rooms
        .reserve_watch(tab.id, second_actor, line.clone())
        .unwrap();
    h.rooms.admit_watch(pending, None).unwrap();

    let first = h
        .rooms
        .evict(&RoomEvictTarget::Actor(tab.actor), EvictReason::Removed);
    assert_eq!(first.watches, 0, "the earlier asker no longer holds it");
    assert!(frames(&mut tab).is_empty());
    let second = h
        .rooms
        .evict(&RoomEvictTarget::Actor(second_actor), EvictReason::Removed);
    assert_eq!(second.watches, 1);
    assert_eq!(frames(&mut tab)[0]["method"], "room_watch_ended");
    assert!(!h.room_exists(&line));
}

/// One waiter per connection, however many seats and watches it takes and
/// gives back; none once the socket closes.
#[tokio::test]
async fn one_waiter_per_connection_across_many_joins() {
    let h = Harness::default();
    let a = h.connect();
    let b = h.connect();
    for i in 0..200 {
        let line = room(&format!("line-{}", i % 3));
        h.join(&a, &line).unwrap();
        h.watch(&a, &line).unwrap();
        h.join(&b, &line).unwrap();
        drop(h.reserve(&a, &line).unwrap());
        assert!(h.rooms.leave(a.id, a.actor, &line));
        assert!(h.rooms.unwatch(a.id, &line));
        h.rooms.leave(b.id, b.actor, &line);
    }
    // let any stray waiter run before counting
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(h.rooms.live_waiters(), 2);
    {
        let state = h.rooms.state.lock();
        assert!(state.rooms.is_empty());
        assert!(state.flight.is_empty());
    }

    h.disconnect(&a).await;
    h.disconnect(&b).await;
    until(|| h.rooms.live_waiters() == 0).await;
    assert!(h.rooms.state.lock().connections.is_empty());
}

/// A member that stops reading overflows its outbound budget on the room's
/// fan-out: the connection registry closes it, and its seat is released as
/// a disconnect.
#[tokio::test]
async fn a_slow_member_is_closed_and_released() {
    let h = Harness::default();
    let line = room("line");
    let (mut sender, _) = h.join_in(&line);
    let slow = h.connect_with_budget(Uuid::new_v4(), 256);
    let slow_seat = h.join(&slow, &line).unwrap();
    frames(&mut sender);

    let payload = "x".repeat(100);
    let mut sent = 0;
    while !slow.signal.is_cancelled() {
        h.rooms
            .send(sender.id, sender.actor, &line, None, &payload)
            .unwrap();
        sent += 1;
        assert!(sent < 100, "the budget overflows");
    }
    assert!(!h.connections.is_registered(slow.id));
    let rooms = Arc::clone(&h.rooms);
    until(move || rooms.occupancy(&room("line")).unwrap().members.len() == 1).await;
    assert_eq!(
        frames(&mut sender)[0]["params"]["member_id"],
        json!(slow_seat.member_id)
    );
}

#[tokio::test]
async fn clear_drops_everything_and_refuses_what_is_in_flight() {
    let h = Harness::default();
    let line = room("line");
    let mut a = h.connect();
    h.join(&a, &line).unwrap();
    h.join(&a, &room("other")).unwrap();
    h.watch(&a, &line).unwrap();
    let pending = h.reserve(&a, &line).unwrap();
    frames(&mut a);

    h.rooms.clear();
    assert!(frames(&mut a).is_empty(), "silent");
    assert!(h.rooms.occupancy(&line).is_none());
    assert_eq!(
        h.rooms
            .admit_seat(pending, RoomSeatAdmit::default())
            .unwrap_err(),
        RoomError::Revoked
    );
    let state = h.rooms.state.lock();
    assert!(state.tombstones.by_actor.is_empty());
    assert!(state.seat_of_actor.is_empty());
    assert_eq!(state.connections.len(), 1, "the waiter's entry stays");
    drop(state);
    // and the connection joins afresh, on the same waiter
    h.join(&a, &line).unwrap();
    assert_eq!(h.rooms.live_waiters(), 1);
}
