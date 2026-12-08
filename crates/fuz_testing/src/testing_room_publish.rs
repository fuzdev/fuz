//! `_testing_room_publish` action spec.
//!
//! The overview is on [`create_testing_room_publish_action_spec`].

use std::sync::Arc;

use fuz_actions::{ActionSpec, action_handler};
use fuz_http::{InputShape, JsonrpcError, internal_error_with_source, invalid_input_params};
use fuz_realtime::{RoomId, RoomRegistry};
use serde_json::{Value, json};

/// The spec's wire method.
const TESTING_ROOM_PUBLISH_METHOD: &str = "_testing_room_publish";

/// The notification method every publish through the spec sends.
pub const TESTING_ROOM_PUBLISHED_METHOD: &str = "_testing_room_published";

/// Declared input keys — a strict object.
const TESTING_ROOM_PUBLISH_KEYS: &[&str] = &["room_id", "params"];

/// Read `params` as the twin's input schema reads it (module doc, "Wire").
fn parse_input(params: &Value) -> Result<(RoomId, &Value), JsonrpcError> {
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
    Ok((room_id, published))
}

/// Build the `_testing_room_publish` action spec over `registry`, the one the
/// binary's room verbs run on.
///
/// Calls a backend's room registry's [`RoomRegistry::publish`] with
/// [`TESTING_ROOM_PUBLISHED_METHOD`], as a consumer does after its own write
/// commits, so the cross suites pin who a publish reaches (every seat and
/// watch, once per connection, and no one evicted before it) on both spines
/// without a consumer's domain to drive it. A test binary mounting the room
/// verbs (`fuz_actions::room`) mounts this beside them, over the same
/// registry.
///
/// ## Wire
///
/// Params, a strict object `{room_id, params}`: `room_id` a [`RoomId`], and
/// `params` any JSON object, sent as the notification's params unchanged.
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
            let (room_id, published) = parse_input(&params)?;
            // the method is a constant outside the reserved prefix, and a JSON
            // value always serializes, so neither refusal can reach here
            let sent = registry
                .publish(&room_id, TESTING_ROOM_PUBLISHED_METHOD, published)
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
        let (room_id, published) = parse_input(&input).unwrap();
        assert_eq!(room_id, RoomId::parse("open:a").unwrap());
        assert_eq!(published, &json!({"seq": 1}));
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
        ] {
            assert!(parse_input(&params).is_err(), "{params}");
        }
    }
}
