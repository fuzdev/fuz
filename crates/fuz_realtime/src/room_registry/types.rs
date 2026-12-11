//! The room registry's vocabulary: ids, options, the shapes it answers and
//! fans out, and its refusals.

use std::fmt;
use std::num::NonZeroUsize;

use serde::{Deserialize, Deserializer, Serialize};

/// The notification a room's members and watchers get when a member joins
/// the room: `{room_id, seq, member}`.
pub const ROOM_MEMBER_JOINED_METHOD: &str = "room_member_joined";
/// The notification a room's members and watchers get when a member leaves
/// the room: `{room_id, seq, member_id}`, `member_id` its id in the room.
///
/// It says who left, never why: only the seat's own connection hears why the
/// server ended it (`room_seat_lost`).
pub const ROOM_MEMBER_LEFT_METHOD: &str = "room_member_left";
/// The notification a room's members and watchers get when a member sets its
/// state: `{room_id, seq, member_id, state}`, `member_id` its id in the room.
pub const ROOM_MEMBER_STATE_METHOD: &str = "room_member_state";
/// A member's payload, to its addressee or to the room minus its sender:
/// `{room_id, seq, from, to, payload}`, `to` null for a room-wide send.
pub const ROOM_MESSAGE_METHOD: &str = "room_message";
/// The notification a seat's own connection gets when the server ends the
/// seat: `{room_id, member_id, reason, moved_to}` ([`RoomSeatLostReason`]).
pub const ROOM_SEAT_LOST_METHOD: &str = "room_seat_lost";
/// The notification a watcher gets when the server ends its watch:
/// `{room_id, reason}` ([`RoomWatchEndedReason`]).
pub const ROOM_WATCH_ENDED_METHOD: &str = "room_watch_ended";
/// The prefix of the spine's own room notifications (the `ROOM_*_METHOD`
/// constants).
///
/// [`RoomRegistry::publish`](super::RoomRegistry::publish) refuses it in a
/// consumer's method ([`RoomPublishError::ReservedMethod`]), so a published
/// notification is never read as one of the registry's events.
pub const ROOM_RESERVED_METHOD_PREFIX: &str = "room_";

/// The longest [`RoomId`], in bytes (and characters: the id is ASCII).
pub const ROOM_ID_MAX_LENGTH: usize = 128;

/// Default [`RoomRegistryOptions::max_members_per_room`]: generous for a
/// full-mesh call, where every member holds a peer connection to every other.
pub const DEFAULT_ROOM_MAX_MEMBERS: usize = 32;
/// Default [`RoomRegistryOptions::max_payload_bytes`]: room for a session
/// description with many candidates, small beside the outbound budget.
pub const DEFAULT_ROOM_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Default [`RoomRegistryOptions::max_state_bytes`]: a few flags, encoded.
pub const DEFAULT_ROOM_MAX_STATE_BYTES: usize = 1024;
/// Default [`RoomRegistryOptions::max_watches_per_connection`].
pub const DEFAULT_ROOM_MAX_WATCHES_PER_CONNECTION: usize = 256;

/// A room's key — an opaque string the consumer chooses and parses (e.g. a
/// voice room keyed by a space id).
///
/// Bounded: 1 to [`ROOM_ID_MAX_LENGTH`] printable ASCII characters (`!`
/// through `~`, so no whitespace or control characters). ASCII keeps the
/// bound one number on both twins, where a UTF-16 length and a UTF-8 one
/// would differ. It deserializes through the same check, so an input field
/// typed `RoomId` refuses a bad id at params parse.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct RoomId(String);

impl RoomId {
    /// Parse a wire room id.
    ///
    /// # Errors
    ///
    /// [`RoomIdError`] when `raw` is empty, longer than
    /// [`ROOM_ID_MAX_LENGTH`], or holds a character outside `!`..=`~`.
    pub fn parse(raw: &str) -> Result<Self, RoomIdError> {
        check_room_id(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// The room keyed by `id`, in the wire's lowercase hyphenated form — the
    /// key a consumer gives a room named by a row's id (a space, a group).
    /// Infallible: that form is 36 printable ASCII characters, inside the
    /// bounds [`Self::parse`] checks.
    #[must_use]
    pub fn from_uuid(id: uuid::Uuid) -> Self {
        Self(id.hyphenated().to_string())
    }

    /// The UUID this id names when it is one in the form
    /// [`Self::from_uuid`] writes, and `None` for any other text — an
    /// uppercase or unhyphenated UUID included, so a row has one room key.
    #[must_use]
    pub fn to_uuid(&self) -> Option<uuid::Uuid> {
        uuid::Uuid::parse_str(&self.0)
            .ok()
            .filter(|id| id.hyphenated().to_string() == self.0)
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RoomId {
    type Error = RoomIdError;

    /// [`RoomId::parse`], keeping `raw`'s buffer.
    fn try_from(raw: String) -> Result<Self, RoomIdError> {
        check_room_id(&raw)?;
        Ok(Self(raw))
    }
}

/// By hand, since serde's `try_from` does not combine with the
/// `transparent` the serialization keeps.
impl<'de> Deserialize<'de> for RoomId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// The bounds of a [`RoomId`].
fn check_room_id(raw: &str) -> Result<(), RoomIdError> {
    if raw.is_empty() || raw.len() > ROOM_ID_MAX_LENGTH {
        return Err(RoomIdError::Length);
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(RoomIdError::Character);
    }
    Ok(())
}

impl fmt::Display for RoomId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a string is not a [`RoomId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoomIdError {
    #[error("a room id is 1 to {ROOM_ID_MAX_LENGTH} characters")]
    Length,
    #[error("a room id is printable ASCII with no spaces")]
    Character,
}

/// A member's id in the room — random, so a client addresses members without
/// ever seeing a connection id.
///
/// By default each seat is a member of its own, so every join, a rejoin
/// included, gets a new one; the id names the member, not the seat or
/// connection behind it.
///
/// A UUID on the wire (lowercase, hyphenated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct MemberId(uuid::Uuid);

impl MemberId {
    /// A fresh random id.
    #[must_use]
    pub fn random() -> Self {
        Self(uuid::Uuid::new_v4())
    }

    /// The id a client named (a `to` or a `rejoin_of`).
    #[must_use]
    pub const fn from_uuid(id: uuid::Uuid) -> Self {
        Self(id)
    }

    /// The id as a UUID.
    #[must_use]
    pub const fn as_uuid(self) -> uuid::Uuid {
        self.0
    }
}

impl fmt::Display for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A consumer's tag for the authority a seat or watch was admitted under.
///
/// Set from the authorizer's verdict — e.g. the group whose membership let
/// the actor in. Eviction targets it: when that authority changes, the
/// consumer evicts the scope, or an actor within it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoomScope(String);

impl RoomScope {
    /// Tag a scope.
    #[must_use]
    pub fn new(scope: impl Into<String>) -> Self {
        Self(scope.into())
    }

    /// The tag as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How a room's members reach each other's media — what the join answers,
/// so a client knows whom to connect to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomTopology {
    /// Every member connects to every other; the server relays only the
    /// members' messages.
    #[default]
    Mesh,
}

/// A [`crate::RoomRegistry`]'s bounds and rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoomRegistryOptions {
    /// One seat per actor across the whole registry: an admitted join moves
    /// the actor's other seat, wherever it is, and the newest admitted seat
    /// wins (`room_seat_lost` with reason `moved` to the seat it displaced).
    pub exclusive: bool,
    /// The most members a room seats; an authorizer's verdict may lower it
    /// for one join, never raise it.
    pub max_members_per_room: NonZeroUsize,
    /// The longest message payload, in UTF-8 bytes.
    pub max_payload_bytes: usize,
    /// The longest member state, in UTF-8 bytes.
    pub max_state_bytes: usize,
    /// The most rooms one connection watches at once.
    pub max_watches_per_connection: usize,
    /// What the join answers as the room's topology.
    pub topology: RoomTopology,
}

impl Default for RoomRegistryOptions {
    fn default() -> Self {
        Self {
            exclusive: false,
            max_members_per_room: NonZeroUsize::new(DEFAULT_ROOM_MAX_MEMBERS)
                .unwrap_or(NonZeroUsize::MIN),
            max_payload_bytes: DEFAULT_ROOM_MAX_PAYLOAD_BYTES,
            max_state_bytes: DEFAULT_ROOM_MAX_STATE_BYTES,
            max_watches_per_connection: DEFAULT_ROOM_MAX_WATCHES_PER_CONNECTION,
            topology: RoomTopology::Mesh,
        }
    }
}

/// One member of a room, as members and watchers see it, by its id in the
/// room (`member_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoomMember {
    pub member_id: MemberId,
    pub actor_id: uuid::Uuid,
    /// The member's client-encoded state, `null` until it sets one.
    pub state: Option<String>,
}

/// What an admitted join answers: the seat, and the room as of `seq`.
///
/// `member_id` is the caller's id in the room, and `seq` the seq of the
/// joiner's own `room_member_joined`, so a client drops every buffered event
/// at or below it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoomJoined {
    pub room_id: RoomId,
    pub member_id: MemberId,
    pub seq: u64,
    /// Every member, the joiner included, in seating order.
    pub members: Vec<RoomMember>,
    pub topology: RoomTopology,
}

/// What an admitted watch answers, and what [`crate::RoomRegistry::occupancy`]
/// reads: the room's members as of `seq`, each by its id in the room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoomOccupancy {
    pub room_id: RoomId,
    pub seq: u64,
    pub members: Vec<RoomMember>,
}

/// Why the server ended a seat, as `room_seat_lost` tells the seat's own
/// connection, and no one else: the room hears only that the member left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomSeatLostReason {
    /// A newer seat took over; `moved_to` names its room.
    Moved,
    /// [`RoomEvictReason::Removed`].
    Removed,
    /// [`RoomEvictReason::AccessEnded`].
    AccessEnded,
    /// [`RoomEvictReason::RoomClosed`].
    RoomClosed,
    /// The consumer took back the seat's showing, which the actor chose
    /// ([`crate::RoomRegistry::withdraw_seats`]): nothing to rejoin.
    Withdrawn,
}

/// Why the server ended a watch, as `room_watch_ended` tells the watcher's
/// own connection: an eviction's reason ([`RoomEvictReason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomWatchEndedReason {
    /// [`RoomEvictReason::Removed`].
    Removed,
    /// [`RoomEvictReason::AccessEnded`].
    AccessEnded,
    /// [`RoomEvictReason::RoomClosed`].
    RoomClosed,
}

/// Why the consumer evicts ([`crate::RoomRegistry::evict`]), which each
/// removed seat hears as its [`RoomSeatLostReason`] and each removed watch as
/// its [`RoomWatchEndedReason`]; the room hears none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomEvictReason {
    /// The actor was removed from the group the room belongs to (a member
    /// removed or banned, say), and with it from every room of the group.
    Removed,
    /// The actor keeps its place in the group but lost access to this one
    /// room (a space it can no longer see, say).
    AccessEnded,
    /// The room itself is gone (its space deleted, say).
    RoomClosed,
}

impl From<RoomEvictReason> for RoomSeatLostReason {
    fn from(reason: RoomEvictReason) -> Self {
        match reason {
            RoomEvictReason::Removed => Self::Removed,
            RoomEvictReason::AccessEnded => Self::AccessEnded,
            RoomEvictReason::RoomClosed => Self::RoomClosed,
        }
    }
}

impl From<RoomEvictReason> for RoomWatchEndedReason {
    fn from(reason: RoomEvictReason) -> Self {
        match reason {
            RoomEvictReason::Removed => Self::Removed,
            RoomEvictReason::AccessEnded => Self::AccessEnded,
            RoomEvictReason::RoomClosed => Self::RoomClosed,
        }
    }
}

/// What [`crate::RoomRegistry::evict`] removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomEvictTarget {
    /// Every seat and watch of an actor.
    Actor(uuid::Uuid),
    /// An actor's seats and watches admitted under one scope.
    ActorInScope {
        actor_id: uuid::Uuid,
        scope: RoomScope,
    },
    /// An actor's seats and watches in one room, whatever their scope.
    ActorInRoom {
        actor_id: uuid::Uuid,
        room_id: RoomId,
    },
    /// Every seat and watch of a room.
    Room(RoomId),
    /// Every seat and watch admitted under a scope.
    Scope(RoomScope),
}

/// What one [`crate::RoomRegistry::evict`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoomEvicted {
    /// Seated members removed.
    pub seats: usize,
    /// Watches removed.
    pub watches: usize,
    /// Joins and watches in flight it reached: refused outright by an actor,
    /// actor-in-room, or room target (a join or watch in flight already
    /// names its actor and room); marked by a scope or actor-in-scope target
    /// (refused at admission only if their verdict names the scope).
    pub pending: usize,
}

/// What one [`crate::RoomRegistry::withdraw_seats`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoomWithdrawn {
    /// Seated members removed.
    pub seats: usize,
    /// Joins in flight it refused.
    pub pending: usize,
}

/// Why [`RoomRegistry::publish`](super::RoomRegistry::publish) or
/// [`RoomRegistry::publish_to_actors`](super::RoomRegistry::publish_to_actors)
/// sent nothing.
/// Both are the caller's bug, never the room's state: a missing room is a
/// count of `0`, not an error.
#[derive(Debug, thiserror::Error)]
pub enum RoomPublishError {
    /// The method starts with [`ROOM_RESERVED_METHOD_PREFIX`], the spine's
    /// own notifications'.
    #[error("the method {method:?} takes the room notifications' reserved prefix")]
    ReservedMethod {
        /// The method refused.
        method: String,
    },
    /// The params failed to serialize (a map with non-string keys, a
    /// `Serialize` impl that errors).
    #[error("failed to serialize the published params")]
    Serialize(#[source] serde_json::Error),
}

/// A room operation's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoomError {
    /// The connection is gone or closing, so nothing is seated on it.
    #[error("the connection is closed")]
    ConnectionClosed,
    /// The join or watch can't be admitted: an eviction (or, for a join, a
    /// withdrawal) or a clear reached it in flight, or its ticket was already
    /// spent or withdrawn.
    #[error("the join or watch was revoked before it was admitted")]
    Revoked,
    /// The connection left the room while its join was in flight.
    #[error("the join was superseded by a leave")]
    JoinSuperseded,
    /// The seat a rejoin names moved elsewhere since — its actor was seated
    /// again after it — so the rejoin would take that newer seat back.
    #[error("the seat named by the rejoin has moved")]
    SeatMoved,
    /// The room seats its maximum already.
    #[error("the room is full")]
    Full,
    /// The connection holds no seat in the room.
    #[error("not joined to the room")]
    NotJoined,
    /// The addressee is not a member of the room.
    #[error("no such member in the room")]
    MemberNotFound,
    /// The payload is over [`RoomRegistryOptions::max_payload_bytes`].
    #[error("the payload is too large")]
    PayloadTooLarge,
    /// The state is over [`RoomRegistryOptions::max_state_bytes`].
    #[error("the state is too large")]
    StateTooLarge,
    /// The connection watches [`RoomRegistryOptions::max_watches_per_connection`]
    /// rooms already.
    #[error("too many watches on this connection")]
    WatchLimit,
}
