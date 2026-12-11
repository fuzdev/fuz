//! `_testing_room_withdraw` action spec.
//!
//! The overview is on [`create_testing_room_withdraw_action_spec`].

use std::sync::Arc;

use fuz_actions::{ActionSpec, action_handler};
use fuz_http::{InputShape, JsonrpcError, invalid_input_params};
use fuz_realtime::{RoomId, RoomRegistry};
use serde_json::{Value, json};
use uuid::Uuid;

/// The spec's wire method.
const TESTING_ROOM_WITHDRAW_METHOD: &str = "_testing_room_withdraw";

/// Declared input keys — a strict object.
const TESTING_ROOM_WITHDRAW_KEYS: &[&str] = &["actor_id", "room_id"];

/// Read `params` as the twin's input schema reads it (module doc, "Wire").
fn parse_input(params: &Value) -> Result<(Uuid, RoomId), JsonrpcError> {
    if !params.is_object() {
        return Err(invalid_input_params("params must be an object", None));
    }
    fuz_http::reject_unknown_keys(params, TESTING_ROOM_WITHDRAW_KEYS)?;
    let actor_id = fuz_http::parse_uuid_param(params, "actor_id")?;
    let raw = fuz_http::parse_str_param(params, "room_id")?;
    let room_id =
        RoomId::parse(raw).map_err(|e| invalid_input_params(&format!("room_id: {e}"), None))?;
    Ok((actor_id, room_id))
}

/// Build the `_testing_room_withdraw` action spec over `registry`, the one
/// the binary's room verbs run on.
///
/// Calls a backend's room registry's [`RoomRegistry::withdraw_seats`], as a
/// consumer does after the actor takes back a seat it chose, so the cross
/// suites pin withdrawal on both spines without a consumer's domain to drive
/// it. A test binary mounting the room verbs (`fuz_actions::room`) mounts
/// this beside them, over the same registry.
///
/// ## Wire
///
/// Params, a strict object `{actor_id, room_id}`: `actor_id` a wire UUID,
/// `room_id` a [`RoomId`]. Anything else is `invalid_params` with no reason,
/// as the TS twin's input schema refuses it. The result is the registry's
/// count, `{seats, pending}` ([`fuz_realtime::RoomWithdrawn`]).
///
/// Without side effects, like the room verbs: the registry is memory, so no
/// transaction opens. Gated on the daemon-token credential, matching
/// `_testing_reset`. Mirrors `fuz_app`'s TS `_testing_room_withdraw`.
#[must_use]
pub fn create_testing_room_withdraw_action_spec(registry: Arc<RoomRegistry>) -> ActionSpec {
    let handler = action_handler(move |params, _ctx| {
        let registry = Arc::clone(&registry);
        Box::pin(async move {
            let (actor_id, room_id) = parse_input(&params)?;
            let withdrawn = registry.withdraw_seats(actor_id, &room_id);
            Ok(json!({
                "seats": withdrawn.seats,
                "pending": withdrawn.pending,
            }))
        })
    });

    ActionSpec::read_only(
        TESTING_ROOM_WITHDRAW_METHOD,
        crate::TESTING_ACTION_AUTH,
        InputShape::Object,
        handler,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_input_reads_the_actor_and_room() {
        let actor = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";
        assert_eq!(
            parse_input(&json!({"actor_id": actor, "room_id": "open:a"})).unwrap(),
            (actor.parse().unwrap(), RoomId::parse("open:a").unwrap())
        );
    }

    #[test]
    fn the_input_is_strict() {
        let actor = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";
        for params in [
            json!(null),
            json!([]),
            json!({}),
            json!({"actor_id": actor}),
            json!({"room_id": "open:a"}),
            json!({"actor_id": "nope", "room_id": "open:a"}),
            json!({"actor_id": actor, "room_id": "has space"}),
            json!({"actor_id": actor, "room_id": "open:a", "reason": "withdrawn"}),
        ] {
            assert!(parse_input(&params).is_err(), "{params}");
        }
    }
}
