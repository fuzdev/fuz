//! `_testing_room_publish` action spec.
//!
//! The overview is on [`create_testing_room_publish_action_spec`].

use std::collections::HashSet;
use std::sync::Arc;

use fuz_actions::{ActionSpec, action_handler};

use fuz_http::{InputShape, JsonrpcError, internal_error_with_source, invalid_input_params};
use fuz_realtime::{RoomId, RoomRegistry};
use serde_json::{Value, json};
use uuid::Uuid;

/// The spec's wire method.
const TESTING_ROOM_PUBLISH_METHOD: &str = "_testing_room_publish";

/// The notification method every publish through the spec sends.
pub const TESTING_ROOM_PUBLISHED_METHOD: &str = "_testing_room_published";

/// Declared input keys — a strict object.
const TESTING_ROOM_PUBLISH_KEYS: &[&str] = &["room_id", "params", "actor_ids"];

/// What one call publishes: the room, the params, and, for a filtered
/// publish, the actors it reaches.
type PublishInput<'a> = (RoomId, &'a Value, Option<HashSet<Uuid>>);

/// Read `params` as the twin's input schema reads it (module doc, "Wire").
fn parse_input(params: &Value) -> Result<PublishInput<'_>, JsonrpcError> {
    if !params.is_object() {
        return Err(invalid_input_params("params must be an object", None));
    }
    fuz_http::reject_unknown_keys(params, TESTING_ROOM_PUBLISH_KEYS)?;
    let raw = fuz_http::parse_str_param(params, "room_id")?;
    let room_id =
        RoomId::parse(raw).map_err(|e| invalid_input_params(&format!("room_id: {e}"), None))?;
    let published = params
        .get("params")
        .filter(|published| published.is_object())
        .ok_or_else(|| invalid_input_params("params (object) is required", None))?;
    let actor_ids = match params.get("actor_ids") {
        None => None,
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .map(|item| {
                    item.as_str()
                        .filter(|raw| fuz_http::is_valid_uuid(raw))
                        .and_then(|raw| Uuid::parse_str(raw).ok())
                        .ok_or_else(|| invalid_input_params("actor_ids: not a uuid", None))
                })
                .collect::<Result<HashSet<Uuid>, JsonrpcError>>()?,
        ),
        Some(_) => return Err(invalid_input_params("actor_ids must be an array", None)),
    };
    Ok((room_id, published, actor_ids))
}

/// Build the `_testing_room_publish` action spec over `registry`, the one the
/// binary's room verbs run on.
///
/// Calls a backend's room registry's [`RoomRegistry::publish`] with
/// [`TESTING_ROOM_PUBLISHED_METHOD`], or [`RoomRegistry::publish_to_actors`]
/// when the call names `actor_ids`, as a consumer does after its own write
/// commits, so the cross suites pin who a publish reaches (every seat and
/// watch, or the named actors' alone, once per connection, and no one
/// evicted before it) on both spines
/// without a consumer's domain to drive it. A test binary mounting the room
/// verbs (`fuz_actions::room`) mounts this beside them, over the same
/// registry.
///
/// ## Wire
///
/// Params, a strict object `{room_id, params, actor_ids?}`: `room_id` a
/// [`RoomId`], `params` any JSON object, sent as the notification's params
/// unchanged, and `actor_ids`, when present, an array of wire UUIDs naming
/// the actors a filtered publish reaches (empty reaches no one).
/// Anything else is `invalid_params` with no reason, as the TS twin's input
/// schema refuses it. The result is `{sent}`, how many connections took the
/// frame (`0` for a room with no one in it).
///
/// Without side effects, like the room verbs: the registry is memory, so no
/// transaction opens. Gated on the daemon-token credential, matching
/// `_testing_reset`. Mirrors `fuz_app`'s TS `_testing_room_publish`.
#[must_use]
pub fn create_testing_room_publish_action_spec(registry: Arc<RoomRegistry>) -> ActionSpec {
    let handler = action_handler(move |params, _ctx| {
        let registry = Arc::clone(&registry);
        Box::pin(async move {
            let (room_id, published, actor_ids) = parse_input(&params)?;
            // the method is a constant outside the reserved prefix, and a JSON
            // value always serializes, so neither refusal can reach here
            let sent = actor_ids
                .map_or_else(
                    || registry.publish(&room_id, TESTING_ROOM_PUBLISHED_METHOD, published),
                    |actor_ids| {
                        registry.publish_to_actors(
                            &room_id,
                            &actor_ids,
                            TESTING_ROOM_PUBLISHED_METHOD,
                            published,
                        )
                    },
                )
                .map_err(|e| internal_error_with_source(TESTING_ROOM_PUBLISH_METHOD, &e))?;
            Ok(json!({ "sent": sent }))
        })
    });

    ActionSpec::read_only(
        TESTING_ROOM_PUBLISH_METHOD,
        crate::TESTING_ACTION_AUTH,
        InputShape::Object,
        handler,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_input_reads_the_room_and_the_params() {
        let input = json!({"room_id": "open:a", "params": {"seq": 1}});
        let (room_id, published, actor_ids) = parse_input(&input).unwrap();
        assert_eq!(room_id, RoomId::parse("open:a").unwrap());
        assert_eq!(published, &json!({"seq": 1}));
        assert_eq!(actor_ids, None);
        let actor = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";
        let input = json!({"room_id": "open:a", "params": {}, "actor_ids": [actor]});
        let (_, _, actor_ids) = parse_input(&input).unwrap();
        assert_eq!(actor_ids, Some([actor.parse().unwrap()].into()));
        let input = json!({"room_id": "open:a", "params": {}, "actor_ids": []});
        assert_eq!(parse_input(&input).unwrap().2, Some(HashSet::new()));
    }

    #[test]
    fn the_input_is_strict() {
        for params in [
            json!(null),
            json!([]),
            json!({"room_id": "open:a"}),
            json!({"params": {}}),
            json!({"room_id": "has space", "params": {}}),
            json!({"room_id": "open:a", "params": []}),
            json!({"room_id": "open:a", "params": 1}),
            json!({"room_id": "open:a", "params": {}, "x": 1}),
            json!({"room_id": "open:a", "params": {}, "actor_ids": null}),
            json!({"room_id": "open:a", "params": {}, "actor_ids": "x"}),
            json!({"room_id": "open:a", "params": {}, "actor_ids": ["nope"]}),
            json!({"room_id": "open:a", "params": {}, "actor_ids": [1]}),
        ] {
            assert!(parse_input(&params).is_err(), "{params}");
        }
    }
}
