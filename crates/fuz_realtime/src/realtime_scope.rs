//! What the realtime registries share about authority.
//!
//! The scope a seat, hold, or watch was admitted under ([`RealtimeScope`]),
//! why a consumer evicts ([`EvictReason`]), and the bound on scope evictions
//! one admission in flight records ([`MAX_POISONED_SCOPES`]).
//! [`crate::RoomRegistry`] and [`crate::PresenceRegistry`] both take them;
//! the twin of `fuz_app`'s `actions/realtime_scope.ts`.

/// A consumer's tag for the authority a seat, hold, or watch was admitted
/// under.
///
/// Set from the authorizer's verdict — e.g. the group whose membership let
/// the actor in. Eviction targets it: when that authority changes, the
/// consumer evicts the scope, or an actor within it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RealtimeScope(String);

impl RealtimeScope {
    /// Tag a scope.
    #[must_use]
    pub fn new(scope: impl Into<String>) -> Self {
        Self(scope.into())
    }

    /// The scope tagged by `id`, in the wire's lowercase hyphenated form — the
    /// tag a consumer gives the authority a row's id names (a group, a space),
    /// written as `RoomId::from_uuid` and `PresenceSetId::from_uuid` write
    /// their keys.
    #[must_use]
    pub fn from_uuid(id: uuid::Uuid) -> Self {
        Self(id.hyphenated().to_string())
    }

    /// The tag as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why the consumer evicts.
///
/// Taken by [`crate::RoomRegistry::evict`] and
/// [`crate::PresenceRegistry::evict`]. Only the connection that lost
/// something hears it — a room's seat as its [`crate::RoomSeatLostReason`]
/// and watch as its [`crate::RoomWatchEndedReason`], a presence set's hold as
/// its [`crate::PresenceHoldLostReason`] and watch as its
/// [`crate::PresenceWatchEndedReason`] — and the room or set never does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictReason {
    /// The actor was removed from the group the room or set belongs to (a
    /// member removed or banned, say), and with it from all of the group's.
    Removed,
    /// The actor keeps its place in the group but lost access to this one
    /// room or set (a space it can no longer see, say).
    AccessEnded,
    /// The room or presence set itself is gone (its space deleted, say).
    /// Each side keeps its own wire word for it: a room's seats and watches
    /// hear `room_closed`, a presence set's holds and watches `closed`.
    Closed,
}

/// The most scope evictions one join, hold, or watch in flight records;
/// past it it is refused outright, whatever its verdict's scope.
///
/// A client sees what any eviction of its request in flight answers: a
/// room's join or watch is refused as if the room were missing
/// (`room_not_found` from the verbs), a presence set is left out of the
/// answer. It trips only when more distinct scopes than this are
/// evicted during one authorizer read. Both twins hold the same bound.
pub const MAX_POISONED_SCOPES: usize = 16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_from_a_uuid_is_its_wire_form() {
        let id = uuid::Uuid::parse_str("0B4F5B0E-1C8A-4D63-9A51-1F0C2A3B4C5D").unwrap();
        let scope = RealtimeScope::from_uuid(id);
        assert_eq!(scope.as_str(), "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d");
        assert_eq!(
            crate::RoomId::from_uuid(id).as_str(),
            scope.as_str(),
            "the same text a room keyed by the id carries"
        );
    }
}
