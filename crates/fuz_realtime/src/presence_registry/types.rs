//! The presence registry's vocabulary: ids, options, the shapes it answers
//! and fans out, and its refusals.

use std::fmt;
use std::num::NonZeroUsize;

use serde::{Deserialize, Deserializer, Serialize};

use crate::hub::key::{KeyError, check_key};
use crate::realtime_scope::{EvictReason, RealtimeScope};

/// The notification a set's watchers get when an actor becomes present:
/// `{set_id, seq, member}`, on the actor's first hold.
pub const PRESENCE_JOINED_METHOD: &str = "presence_joined";
/// The notification a set's watchers get when an actor stops being present:
/// `{set_id, seq, actor_id}`, on the end of the actor's last hold.
///
/// It says who left, never why: only a connection whose hold the server
/// ended hears why (`presence_hold_lost`).
pub const PRESENCE_LEFT_METHOD: &str = "presence_left";
/// The notification a watcher gets when the server ends its watch:
/// `{set_id, reason}` ([`PresenceWatchEndedReason`]).
pub const PRESENCE_WATCH_ENDED_METHOD: &str = "presence_watch_ended";
/// The notification a connection gets when the server ends one of its holds.
///
/// `{set_id, actor_id, reason}` ([`PresenceHoldLostReason`]), once per actor
/// that lost it, whether or not that actor stays present through another
/// hold.
pub const PRESENCE_HOLD_LOST_METHOD: &str = "presence_hold_lost";
/// The prefixes of the presence and room registries' notifications.
///
/// The presence registry's (the `PRESENCE_*_METHOD` constants) and the room
/// registry's (`room_member_joined` and the rest); the spine's other
/// notifications on a socket (`role_grant_offer_*`, say) aren't reserved.
///
/// [`PresenceRegistry::publish`](super::PresenceRegistry::publish) refuses
/// each in a consumer's method ([`PresencePublishError::ReservedMethod`]), so
/// a published notification is never read as a presence or room event.
pub const PRESENCE_RESERVED_METHOD_PREFIXES: &[&str] = &["presence_", "room_"];

/// The longest [`PresenceSetId`], in bytes (and characters: the id is
/// ASCII), the same bound as a room id's.
pub const PRESENCE_SET_ID_MAX_LENGTH: usize = crate::room_registry::ROOM_ID_MAX_LENGTH;

/// Default [`PresenceRegistryOptions::max_present_per_set`]: actors, not
/// tabs, so a large group fits.
pub const DEFAULT_PRESENCE_MAX_PRESENT_PER_SET: NonZeroUsize = NonZeroUsize::new(512).unwrap();
/// Default [`PresenceRegistryOptions::max_watches_per_connection`].
pub const DEFAULT_PRESENCE_MAX_WATCHES_PER_CONNECTION: usize = 256;
/// Default [`PresenceRegistryOptions::max_holds_per_connection`].
pub const DEFAULT_PRESENCE_MAX_HOLDS_PER_CONNECTION: usize = 256;

/// A presence set's key — an opaque string the consumer chooses and parses
/// (e.g. a group keyed by its id).
///
/// Bounded as a room id is: 1 to [`PRESENCE_SET_ID_MAX_LENGTH`] printable
/// ASCII characters (`!` through `~`). It deserializes through the same
/// check, so an input field typed `PresenceSetId` refuses a bad id at params
/// parse.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct PresenceSetId(String);

impl PresenceSetId {
    /// Parse a wire set id.
    ///
    /// # Errors
    ///
    /// [`PresenceSetIdError`] when `raw` is empty, longer than
    /// [`PRESENCE_SET_ID_MAX_LENGTH`], or holds a character outside
    /// `!`..=`~`.
    pub fn parse(raw: &str) -> Result<Self, PresenceSetIdError> {
        check_set_id(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// The set keyed by `id`, in the wire's lowercase hyphenated form — the
    /// key a consumer gives a set named by a row's id. Infallible: that form
    /// is 36 printable ASCII characters, inside the bounds [`Self::parse`]
    /// checks.
    #[must_use]
    pub fn from_uuid(id: uuid::Uuid) -> Self {
        Self(id.hyphenated().to_string())
    }

    /// The UUID this id names when it is one in the form [`Self::from_uuid`]
    /// writes, and `None` for any other text — an uppercase or unhyphenated
    /// UUID included, so a row has one set key.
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

impl TryFrom<String> for PresenceSetId {
    type Error = PresenceSetIdError;

    /// [`PresenceSetId::parse`], keeping `raw`'s buffer.
    fn try_from(raw: String) -> Result<Self, PresenceSetIdError> {
        check_set_id(&raw)?;
        Ok(Self(raw))
    }
}

/// By hand, as [`crate::RoomId`]'s is.
impl<'de> Deserialize<'de> for PresenceSetId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for PresenceSetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The bounds of a [`PresenceSetId`], a room id's.
fn check_set_id(raw: &str) -> Result<(), PresenceSetIdError> {
    check_key(raw, PRESENCE_SET_ID_MAX_LENGTH).map_err(|e| match e {
        KeyError::Length => PresenceSetIdError::Length,
        KeyError::Character => PresenceSetIdError::Character,
    })
}

/// Why a string is not a [`PresenceSetId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PresenceSetIdError {
    #[error("a presence set id is 1 to {PRESENCE_SET_ID_MAX_LENGTH} characters")]
    Length,
    #[error("a presence set id is printable ASCII with no spaces")]
    Character,
}

/// A [`crate::PresenceRegistry`]'s bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceRegistryOptions {
    /// The most actors present in a set at once; an authorizer's verdict may
    /// lower it for a new actor's hold, never raise it. A further hold of an
    /// actor already present is never refused by it.
    pub max_present_per_set: NonZeroUsize,
    /// The most sets one connection watches at once.
    pub max_watches_per_connection: usize,
    /// The most holds one connection has at once, each set and actor one.
    pub max_holds_per_connection: usize,
}

impl Default for PresenceRegistryOptions {
    fn default() -> Self {
        Self {
            max_present_per_set: DEFAULT_PRESENCE_MAX_PRESENT_PER_SET,
            max_watches_per_connection: DEFAULT_PRESENCE_MAX_WATCHES_PER_CONNECTION,
            max_holds_per_connection: DEFAULT_PRESENCE_MAX_HOLDS_PER_CONNECTION,
        }
    }
}

/// One actor present in a set, as watchers see it: the actor, never its
/// holds, so no one learns how many tabs it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresenceMember {
    pub actor_id: uuid::Uuid,
}

/// What an admitted watch answers, and what
/// [`crate::PresenceRegistry::snapshot`] reads: the actors present as of
/// `seq`, in the order they became present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresenceSnapshot {
    pub set_id: PresenceSetId,
    pub seq: u64,
    pub members: Vec<PresenceMember>,
}

/// What an admitted hold answers: the set, and whether this hold made its
/// actor present (`false` when another hold already did). The answer goes
/// only to the holder's own connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceHeld {
    pub set_id: PresenceSetId,
    pub joined: bool,
}

/// Why the server ended a hold, as `presence_hold_lost` tells the hold's own
/// connection, and no one else: the set hears only that the actor left,
/// and only when that was its last hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceHoldLostReason {
    /// [`EvictReason::Removed`].
    Removed,
    /// [`EvictReason::AccessEnded`].
    AccessEnded,
    /// [`EvictReason::Closed`]: the set itself is gone.
    Closed,
    /// The consumer took back the actor's showing, which the actor chose
    /// ([`crate::PresenceRegistry::withdraw`]): nothing to hold again.
    Withdrawn,
}

/// Why the server ended a watch, as `presence_watch_ended` tells the
/// watcher's own connection: an eviction's reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceWatchEndedReason {
    /// [`EvictReason::Removed`].
    Removed,
    /// [`EvictReason::AccessEnded`].
    AccessEnded,
    /// [`EvictReason::Closed`]: the set itself is gone.
    Closed,
}

impl From<EvictReason> for PresenceHoldLostReason {
    fn from(reason: EvictReason) -> Self {
        match reason {
            EvictReason::Removed => Self::Removed,
            EvictReason::AccessEnded => Self::AccessEnded,
            EvictReason::Closed => Self::Closed,
        }
    }
}

impl From<EvictReason> for PresenceWatchEndedReason {
    fn from(reason: EvictReason) -> Self {
        match reason {
            EvictReason::Removed => Self::Removed,
            EvictReason::AccessEnded => Self::AccessEnded,
            EvictReason::Closed => Self::Closed,
        }
    }
}

/// What [`crate::PresenceRegistry::evict`] removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceEvictTarget {
    /// Every hold and watch of an actor.
    Actor(uuid::Uuid),
    /// An actor's holds and watches admitted under one scope.
    ActorInScope {
        actor_id: uuid::Uuid,
        scope: RealtimeScope,
    },
    /// An actor's holds and watches in one set, whatever their scope.
    ActorInSet {
        actor_id: uuid::Uuid,
        set_id: PresenceSetId,
    },
    /// Every hold and watch of a set.
    Set(PresenceSetId),
    /// Every hold and watch admitted under a scope.
    Scope(RealtimeScope),
}

/// What one [`crate::PresenceRegistry::evict`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PresenceEvicted {
    /// Holds removed.
    pub holds: usize,
    /// Watches removed.
    pub watches: usize,
    /// Holds and watches in flight it reached: refused outright by an actor,
    /// actor-in-set, or set target; marked by a scope or actor-in-scope
    /// target (refused at admission if their verdict names the scope, or
    /// outright past the bound on marks).
    pub pending: usize,
}

/// What one [`crate::PresenceRegistry::withdraw`] removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PresenceWithdrawn {
    /// Holds removed.
    pub holds: usize,
    /// Holds in flight it refused.
    pub pending: usize,
}

/// Why [`PresenceRegistry::publish`](super::PresenceRegistry::publish) or
/// [`PresenceRegistry::publish_to_actors`](super::PresenceRegistry::publish_to_actors)
/// sent nothing. Both are the caller's bug, never the set's state: a missing
/// set is a count of `0`, not an error.
#[derive(Debug, thiserror::Error)]
pub enum PresencePublishError {
    /// The method starts with one of [`PRESENCE_RESERVED_METHOD_PREFIXES`],
    /// the spine's own notifications'.
    #[error("the method {method:?} takes a reserved prefix of the spine's notifications")]
    ReservedMethod {
        /// The method refused.
        method: String,
    },
    /// The params failed to serialize.
    #[error("failed to serialize the published params")]
    Serialize(#[source] serde_json::Error),
}

/// A presence batch's refusal, the whole batch's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PresenceError {
    /// The connection is gone or closing.
    #[error("the connection is closed")]
    ConnectionClosed,
    /// The batch would pass
    /// [`PresenceRegistryOptions::max_watches_per_connection`].
    #[error("too many watches on this connection")]
    WatchLimit,
    /// The batch would pass
    /// [`PresenceRegistryOptions::max_holds_per_connection`].
    #[error("too many holds on this connection")]
    HoldLimit,
}
