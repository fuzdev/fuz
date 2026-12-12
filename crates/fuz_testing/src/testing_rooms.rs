//! The room backdoor, `_testing_room_evict`.
//!
//! The overview is on [`create_testing_room_action_specs`].

use std::sync::Arc;

use fuz_actions::{ActionSpec, action_handler};
use fuz_http::{InputShape, JsonrpcError, invalid_input_params};
use fuz_realtime::{EvictReason, RealtimeScope, RoomEvictTarget, RoomId, RoomRegistry};
use serde_json::{Value, json};

/// The spec's wire method.
const TESTING_ROOM_EVICT_METHOD: &str = "_testing_room_evict";

/// Declared input keys — a strict object.
const TESTING_ROOM_EVICT_KEYS: &[&str] = &["target", "reason"];

/// Read `params` as the twin's input schema reads it
/// ([`create_testing_room_evict_action_spec`]'s "Wire").
fn parse_input(params: &Value) -> Result<(RoomEvictTarget, EvictReason), JsonrpcError> {
    if !params.is_object() {
        return Err(invalid_input_params("params must be an object", None));
    }
    fuz_http::reject_unknown_keys(params, TESTING_ROOM_EVICT_KEYS)?;
    let target = params
        .get("target")
        .filter(|target| target.is_object())
        .ok_or_else(|| invalid_input_params("target (object) is required", None))?;
    let kind = fuz_http::parse_str_param(target, "kind")?;
    let scope = |target: &Value| -> Result<RealtimeScope, JsonrpcError> {
        fuz_http::parse_str_param(target, "scope").map(RealtimeScope::new)
    };
    let room_id = |target: &Value| -> Result<RoomId, JsonrpcError> {
        let raw = fuz_http::parse_str_param(target, "room_id")?;
        RoomId::parse(raw).map_err(|e| invalid_input_params(&format!("room_id: {e}"), None))
    };
    let target = match kind {
        "actor" => {
            fuz_http::reject_unknown_keys(target, &["kind", "actor_id"])?;
            RoomEvictTarget::Actor(fuz_http::parse_uuid_param(target, "actor_id")?)
        }
        "actor_in_scope" => {
            fuz_http::reject_unknown_keys(target, &["kind", "actor_id", "scope"])?;
            RoomEvictTarget::ActorInScope {
                actor_id: fuz_http::parse_uuid_param(target, "actor_id")?,
                scope: scope(target)?,
            }
        }
        "actor_in_room" => {
            fuz_http::reject_unknown_keys(target, &["kind", "actor_id", "room_id"])?;
            RoomEvictTarget::ActorInRoom {
                actor_id: fuz_http::parse_uuid_param(target, "actor_id")?,
                room_id: room_id(target)?,
            }
        }
        "room" => {
            fuz_http::reject_unknown_keys(target, &["kind", "room_id"])?;
            RoomEvictTarget::Room(room_id(target)?)
        }
        "scope" => {
            fuz_http::reject_unknown_keys(target, &["kind", "scope"])?;
            RoomEvictTarget::Scope(scope(target)?)
        }
        _ => return Err(invalid_input_params("target.kind is unknown", None)),
    };
    let reason = match params.get("reason").and_then(Value::as_str) {
        Some("removed") => EvictReason::Removed,
        Some("access_ended") => EvictReason::AccessEnded,
        Some("closed") => EvictReason::Closed,
        _ => {
            return Err(invalid_input_params(
                "reason must be \"removed\", \"access_ended\", or \"closed\"",
                None,
            ));
        }
    };
    Ok((target, reason))
}

/// Build the `_testing_room_evict` action spec over `registry`, the one the
/// binary's room verbs run on.
///
/// Calls a backend's room registry's [`RoomRegistry::evict`], as a consumer
/// does after its own authority change commits, so the cross suites pin
/// eviction on both spines without a consumer's domain to drive it. Built
/// only by [`create_testing_room_action_specs`].
///
/// ## Wire
///
/// Params, a strict object `{target, reason}`:
///
/// - `target` — what to evict, a strict object on `kind`:
///   `{kind: "actor", actor_id}`, `{kind: "actor_in_scope", actor_id, scope}`,
///   `{kind: "actor_in_room", actor_id, room_id}`,
///   `{kind: "room", room_id}`, or `{kind: "scope", scope}` — the
///   [`RoomEvictTarget`] arms. `actor_id` is a wire UUID, `room_id` a
///   [`RoomId`], `scope` any string.
/// - `reason` — `"removed"`, `"access_ended"`, or `"closed"`
///   ([`EvictReason`]).
///
/// Anything else is `invalid_params` with no reason, as the TS twin's input
/// schema refuses it. The result is the registry's count,
/// `{seats, watches, pending}` ([`fuz_realtime::RoomEvicted`]).
///
/// Without side effects, like the room verbs: the registry is memory, so no
/// transaction opens. Gated on the daemon-token credential, matching
/// `_testing_reset`. Mirrors `fuz_app`'s TS `_testing_room_evict`.
#[must_use]
fn create_testing_room_evict_action_spec(registry: Arc<RoomRegistry>) -> ActionSpec {
    let handler = action_handler(move |params, _ctx| {
        let registry = Arc::clone(&registry);
        Box::pin(async move {
            let (target, reason) = parse_input(&params)?;
            let evicted = registry.evict(&target, reason);
            Ok(json!({
                "seats": evicted.seats,
                "watches": evicted.watches,
                "pending": evicted.pending,
            }))
        })
    });

    ActionSpec::read_only(
        TESTING_ROOM_EVICT_METHOD,
        crate::TESTING_ACTION_AUTH,
        InputShape::Object,
        handler,
    )
}

/// Build the room backdoors over `registry`, the one the binary's room verbs
/// run on: `_testing_room_evict`, whose wire is on its builder.
///
/// They let the cross suites drive what a consumer does to a room registry
/// after its own writes commit (evict seats and watches) on both spines,
/// without a consumer's domain to drive it; `_testing_gate`
/// ([`crate::create_testing_gate_action_spec`]) lands it while a join or
/// watch is in flight. A test binary mounting the room verbs
/// (`fuz_actions::room`) mounts these beside them; a binary without rooms
/// has no registry to drive and mounts none. Mirrors `fuz_app`'s TS
/// `create_testing_room_actions`, in the order of its
/// `ROOM_TESTING_BACKDOOR_METHODS`.
#[must_use]
pub fn create_testing_room_action_specs(registry: Arc<RoomRegistry>) -> Vec<ActionSpec> {
    vec![create_testing_room_evict_action_spec(registry)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_backdoors_in_order() {
        let registry = Arc::new(RoomRegistry::new(
            Arc::new(fuz_realtime::ConnectionRegistry::new()),
            fuz_realtime::RoomRegistryOptions::default(),
        ));
        let methods: Vec<_> = create_testing_room_action_specs(registry)
            .iter()
            .map(|spec| spec.method)
            .collect();
        assert_eq!(methods, ["_testing_room_evict"]);
    }

    #[test]
    fn the_input_reads_each_target_and_reason() {
        let actor = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";
        let parsed = |params: Value| parse_input(&params).map(|(target, _)| target);
        assert_eq!(
            parsed(json!({"target": {"kind": "actor", "actor_id": actor}, "reason": "removed"}))
                .unwrap(),
            RoomEvictTarget::Actor(actor.parse().unwrap())
        );
        assert_eq!(
            parsed(json!({
                "target": {"kind": "actor_in_scope", "actor_id": actor, "scope": "g1"},
                "reason": "removed"
            }))
            .unwrap(),
            RoomEvictTarget::ActorInScope {
                actor_id: actor.parse().unwrap(),
                scope: RealtimeScope::new("g1"),
            }
        );
        assert_eq!(
            parse_input(&json!({
                "target": {"kind": "actor_in_room", "actor_id": actor, "room_id": "open:a"},
                "reason": "access_ended"
            }))
            .unwrap(),
            (
                RoomEvictTarget::ActorInRoom {
                    actor_id: actor.parse().unwrap(),
                    room_id: RoomId::parse("open:a").unwrap(),
                },
                EvictReason::AccessEnded
            )
        );
        assert_eq!(
            parsed(json!({"target": {"kind": "room", "room_id": "open:a"}, "reason": "closed"}))
                .unwrap(),
            RoomEvictTarget::Room(RoomId::parse("open:a").unwrap())
        );
        assert_eq!(
            parse_input(&json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "closed"}))
                .unwrap(),
            (
                RoomEvictTarget::Scope(RealtimeScope::new("g1")),
                EvictReason::Closed
            )
        );
    }

    #[test]
    fn the_input_is_strict() {
        let actor = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";
        for params in [
            json!(null),
            json!([]),
            json!({"reason": "removed"}),
            json!({"target": {"kind": "scope", "scope": "g1"}}),
            json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "moved"}),
            json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "removed", "x": 1}),
            json!({"target": {"kind": "scope", "scope": "g1", "x": 1}, "reason": "removed"}),
            json!({"target": {"kind": "scope", "actor_id": actor}, "reason": "removed"}),
            json!({"target": {"kind": "actor", "actor_id": "nope"}, "reason": "removed"}),
            json!({"target": {"kind": "room", "room_id": "has space"}, "reason": "removed"}),
            json!({"target": {"kind": "actor_in_room", "actor_id": actor}, "reason": "removed"}),
            json!({"target": {"kind": "actor_in_room", "room_id": "open:a"}, "reason": "removed"}),
            json!({
                "target": {"kind": "actor_seats_in_room", "actor_id": actor, "room_id": "open:a"},
                "reason": "removed"
            }),
            json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "evicted"}),
            json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "withdrawn"}),
            json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "room_closed"}),
            json!({
                "target": {"kind": "actor_in_room", "actor_id": actor, "room_id": "open:a", "scope": "g1"},
                "reason": "removed"
            }),
            json!({"target": {"kind": "scope", "scope": "g1"}, "reason": "access-ended"}),
            json!({"target": {"kind": "everyone"}, "reason": "removed"}),
            json!({"target": "scope", "reason": "removed"}),
        ] {
            assert!(parse_input(&params).is_err(), "{params}");
        }
    }
}
