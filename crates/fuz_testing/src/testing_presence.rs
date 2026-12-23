//! The presence backdoors, `_testing_presence_evict`,
//! `_testing_presence_withdraw`, and `_testing_presence_publish`, built
//! together.
//!
//! The overview is on [`create_testing_presence_action_specs`].

use std::collections::HashSet;
use std::sync::Arc;

use crate::TestingGate;
use fuz_actions::{ActionSpec, action_handler};
use fuz_http::{InputShape, JsonrpcError, internal_error_with_source, invalid_input_params};
use fuz_realtime::{
    EvictReason, PresenceEvictTarget, PresenceRegistry, PresenceSetId, RealtimeScope,
};
use serde_json::{Value, json};
use uuid::Uuid;

const TESTING_PRESENCE_EVICT_METHOD: &str = "_testing_presence_evict";
const TESTING_PRESENCE_WITHDRAW_METHOD: &str = "_testing_presence_withdraw";
const TESTING_PRESENCE_PUBLISH_METHOD: &str = "_testing_presence_publish";

/// The notification method every publish through `_testing_presence_publish`
/// sends.
pub const TESTING_PRESENCE_PUBLISHED_METHOD: &str = "_testing_presence_published";

/// Build the presence backdoors over `registry` and `gate`.
///
/// `registry` is the one the binary's presence verbs run on, and `gate` the
/// one its test authorizers park on; the backdoors come in the order of the
/// TS twin's `PRESENCE_TESTING_BACKDOOR_METHODS`:
///
/// - `_testing_presence_evict` — `{target, reason, fence?}` →
///   `{holds, watches, pending}`: [`PresenceRegistry::evict`]. `target` is a
///   strict object on `kind`: `{kind: "actor", actor_id}`,
///   `{kind: "actor_in_scope", actor_id, scope}`,
///   `{kind: "actor_in_set", actor_id, set_id}`, `{kind: "set", set_id}`, or
///   `{kind: "scope", scope}` ([`PresenceEvictTarget`]); `reason` is
///   `"removed"`, `"access_ended"`, or `"closed"` ([`EvictReason`]).
///   `fence`, a strict `{set_id, gate}`, makes it a removal in flight: it
///   acquires the set's fence ([`PresenceRegistry::fence`]), parks on the
///   gate until `_testing_gate` releases it, then evicts and only then drops
///   the fence, as a consumer's removal holds it from inside its transaction
///   to its eviction, so a cross case publishes while it is held.
/// - `_testing_presence_withdraw` — `{actor_id, set_id}` →
///   `{holds, pending}`: [`PresenceRegistry::withdraw`].
/// - `_testing_presence_publish` — `{set_id, params, actor_ids?}` →
///   `{sent}`: [`PresenceRegistry::publish`] with
///   `_testing_presence_published` and `params` as given, or
///   [`PresenceRegistry::publish_to_actors`] when `actor_ids` is present.
///
/// They let the cross suites drive what a consumer does to a presence
/// registry after its own writes commit, on both spines, without a
/// consumer's domain to drive it; `_testing_gate`
/// ([`crate::create_testing_gate_action_spec`]) lands it while a batch is in
/// flight. Each input is strict, anything else
/// `invalid_params` with no reason, as the TS twin's input schemas refuse
/// it. Without side effects, like the presence verbs: the registry is
/// memory. Gated on the daemon-token credential, matching `_testing_reset`.
/// A binary mounting the presence verbs mounts these beside them. Mirrors
/// `fuz_app`'s TS `create_testing_presence_actions`.
#[must_use]
pub fn create_testing_presence_action_specs(
    registry: Arc<PresenceRegistry>,
    gate: Arc<TestingGate>,
) -> Vec<ActionSpec> {
    let evict = {
        let registry = Arc::clone(&registry);
        action_handler(move |params, _ctx| {
            let registry = Arc::clone(&registry);
            let gate = Arc::clone(&gate);
            Box::pin(async move {
                let (target, reason, fence) = parse_evict(&params)?;
                let fence = match fence {
                    Some((set_id, name)) => {
                        let fence = registry.fence(&set_id).await;
                        gate.park(&name).await;
                        Some(fence)
                    }
                    None => None,
                };
                let evicted = registry.evict(&target, reason);
                // evicted, then dropped: a publish waiting on it must find the
                // evicted gone
                drop(fence);
                Ok(json!({
                    "holds": evicted.holds,
                    "watches": evicted.watches,
                    "pending": evicted.pending,
                }))
            })
        })
    };
    let withdraw = {
        let registry = Arc::clone(&registry);
        action_handler(move |params, _ctx| {
            let registry = Arc::clone(&registry);
            Box::pin(async move {
                let (actor_id, set_id) = parse_withdraw(&params)?;
                let withdrawn = registry.withdraw(actor_id, &set_id);
                Ok(json!({ "holds": withdrawn.holds, "pending": withdrawn.pending }))
            })
        })
    };
    let publish = action_handler(move |params, _ctx| {
        let registry = Arc::clone(&registry);
        Box::pin(async move {
            let (set_id, published, actor_ids) = parse_publish(&params)?;
            // the method is a constant outside the reserved prefix, and a JSON
            // value always serializes, so neither refusal can reach here
            let sent = match actor_ids {
                None => {
                    registry
                        .publish(&set_id, TESTING_PRESENCE_PUBLISHED_METHOD, published)
                        .await
                }
                Some(actor_ids) => {
                    registry
                        .publish_to_actors(
                            &set_id,
                            &actor_ids,
                            TESTING_PRESENCE_PUBLISHED_METHOD,
                            published,
                        )
                        .await
                }
            }
            .map_err(|e| internal_error_with_source(TESTING_PRESENCE_PUBLISH_METHOD, &e))?;
            Ok(json!({ "sent": sent }))
        })
    });
    [
        (TESTING_PRESENCE_EVICT_METHOD, evict),
        (TESTING_PRESENCE_WITHDRAW_METHOD, withdraw),
        (TESTING_PRESENCE_PUBLISH_METHOD, publish),
    ]
    .into_iter()
    .map(|(method, handler)| {
        ActionSpec::read_only(
            method,
            crate::TESTING_ACTION_AUTH,
            InputShape::Object,
            handler,
        )
    })
    .collect()
}

/// Read `params` as a strict object with `keys`.
fn strict<'a>(params: &'a Value, keys: &[&str]) -> Result<&'a Value, JsonrpcError> {
    if !params.is_object() {
        return Err(invalid_input_params("params must be an object", None));
    }
    fuz_http::reject_unknown_keys(params, keys)?;
    Ok(params)
}

fn set_id_param(params: &Value) -> Result<PresenceSetId, JsonrpcError> {
    let raw = fuz_http::parse_str_param(params, "set_id")?;
    PresenceSetId::parse(raw).map_err(|e| invalid_input_params(&format!("set_id: {e}"), None))
}

/// What one eviction names: the target, the reason, and, for a fenced one,
/// the set it fences and the gate it parks on.
type EvictInput = (
    PresenceEvictTarget,
    EvictReason,
    Option<(PresenceSetId, String)>,
);

fn parse_evict(params: &Value) -> Result<EvictInput, JsonrpcError> {
    let params = strict(params, &["target", "reason", "fence"])?;
    let target = params
        .get("target")
        .filter(|target| target.is_object())
        .ok_or_else(|| invalid_input_params("target (object) is required", None))?;
    let kind = fuz_http::parse_str_param(target, "kind")?;
    let scope = |target: &Value| -> Result<RealtimeScope, JsonrpcError> {
        fuz_http::parse_str_param(target, "scope").map(RealtimeScope::new)
    };
    let target = match kind {
        "actor" => {
            fuz_http::reject_unknown_keys(target, &["kind", "actor_id"])?;
            PresenceEvictTarget::Actor(fuz_http::parse_uuid_param(target, "actor_id")?)
        }
        "actor_in_scope" => {
            fuz_http::reject_unknown_keys(target, &["kind", "actor_id", "scope"])?;
            PresenceEvictTarget::ActorInScope {
                actor_id: fuz_http::parse_uuid_param(target, "actor_id")?,
                scope: scope(target)?,
            }
        }
        "actor_in_set" => {
            fuz_http::reject_unknown_keys(target, &["kind", "actor_id", "set_id"])?;
            PresenceEvictTarget::ActorInSet {
                actor_id: fuz_http::parse_uuid_param(target, "actor_id")?,
                set_id: set_id_param(target)?,
            }
        }
        "set" => {
            fuz_http::reject_unknown_keys(target, &["kind", "set_id"])?;
            PresenceEvictTarget::Set(set_id_param(target)?)
        }
        "scope" => {
            fuz_http::reject_unknown_keys(target, &["kind", "scope"])?;
            PresenceEvictTarget::Scope(scope(target)?)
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
    let fence = match params.get("fence") {
        None => None,
        Some(fence) if fence.is_object() => {
            fuz_http::reject_unknown_keys(fence, &["set_id", "gate"])?;
            let gate = fuz_http::parse_str_param(fence, "gate")?;
            if !crate::testing_gate::is_testing_gate_name(gate) {
                return Err(invalid_input_params(
                    "fence.gate must be non-empty without a \":\"",
                    None,
                ));
            }
            Some((set_id_param(fence)?, gate.to_owned()))
        }
        Some(_) => return Err(invalid_input_params("fence must be an object", None)),
    };
    Ok((target, reason, fence))
}

fn parse_withdraw(params: &Value) -> Result<(Uuid, PresenceSetId), JsonrpcError> {
    let params = strict(params, &["actor_id", "set_id"])?;
    Ok((
        fuz_http::parse_uuid_param(params, "actor_id")?,
        set_id_param(params)?,
    ))
}

/// What one publish names: the set, the params, and, for a filtered
/// publish, the actors it reaches.
type PublishInput<'a> = (PresenceSetId, &'a Value, Option<HashSet<Uuid>>);

fn parse_publish(params: &Value) -> Result<PublishInput<'_>, JsonrpcError> {
    let params = strict(params, &["set_id", "params", "actor_ids"])?;
    let set_id = set_id_param(params)?;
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
    Ok((set_id, published, actor_ids))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTOR: &str = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";

    fn set(id: &str) -> PresenceSetId {
        PresenceSetId::parse(id).unwrap()
    }

    #[test]
    fn the_presence_backdoors_in_order() {
        let registry = Arc::new(PresenceRegistry::new(
            Arc::new(fuz_realtime::ConnectionRegistry::new()),
            fuz_realtime::PresenceRegistryOptions::default(),
        ));
        let methods: Vec<_> = create_testing_presence_action_specs(registry, Arc::default())
            .iter()
            .map(|spec| spec.method)
            .collect();
        assert_eq!(
            methods,
            [
                "_testing_presence_evict",
                "_testing_presence_withdraw",
                "_testing_presence_publish"
            ]
        );
    }

    #[test]
    fn the_evict_input_reads_each_target_and_reason() {
        let actor: Uuid = ACTOR.parse().unwrap();
        let parsed = |target: Value, reason: &str| {
            let (target, reason, fence) =
                parse_evict(&json!({"target": target, "reason": reason})).unwrap();
            assert_eq!(fence, None);
            (target, reason)
        };
        assert_eq!(
            parsed(json!({"kind": "actor", "actor_id": ACTOR}), "removed"),
            (PresenceEvictTarget::Actor(actor), EvictReason::Removed)
        );
        assert_eq!(
            parsed(
                json!({"kind": "actor_in_scope", "actor_id": ACTOR, "scope": "g"}),
                "access_ended"
            ),
            (
                PresenceEvictTarget::ActorInScope {
                    actor_id: actor,
                    scope: RealtimeScope::new("g")
                },
                EvictReason::AccessEnded
            )
        );
        assert_eq!(
            parsed(
                json!({"kind": "actor_in_set", "actor_id": ACTOR, "set_id": "s"}),
                "closed"
            )
            .0,
            PresenceEvictTarget::ActorInSet {
                actor_id: actor,
                set_id: set("s")
            }
        );
        assert_eq!(
            parsed(json!({"kind": "set", "set_id": "s"}), "removed").0,
            PresenceEvictTarget::Set(set("s"))
        );
        assert_eq!(
            parsed(json!({"kind": "scope", "scope": "g"}), "removed").0,
            PresenceEvictTarget::Scope(RealtimeScope::new("g"))
        );
        let (_, _, fence) = parse_evict(&json!({
            "target": {"kind": "set", "set_id": "s"},
            "reason": "removed",
            "fence": {"set_id": "s", "gate": "g"}
        }))
        .unwrap();
        assert_eq!(fence, Some((set("s"), "g".to_owned())));
    }

    #[test]
    fn the_inputs_are_strict() {
        for params in [
            json!(null),
            json!({}),
            json!({"target": {"kind": "actor", "actor_id": ACTOR}}),
            json!({"target": {"kind": "room", "room_id": "s"}, "reason": "removed"}),
            json!({"target": {"kind": "set", "set_id": "has space"}, "reason": "removed"}),
            json!({"target": {"kind": "set", "set_id": "s", "x": 1}, "reason": "removed"}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "withdrawn"}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "room_closed"}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "removed", "fence": null}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "removed", "fence": {"set_id": "s"}}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "removed", "fence": {"gate": "g"}}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "removed", "fence": {"set_id": "s", "gate": "a:b"}}),
            json!({"target": {"kind": "set", "set_id": "s"}, "reason": "removed", "fence": {"set_id": "s", "gate": "g", "x": 1}}),
        ] {
            assert!(parse_evict(&params).is_err(), "{params}");
        }
        assert!(parse_withdraw(&json!({"actor_id": ACTOR, "set_id": "s"})).is_ok());
        for params in [
            json!({"actor_id": ACTOR}),
            json!({"set_id": "s"}),
            json!({"actor_id": ACTOR, "set_id": "s", "reason": "withdrawn"}),
        ] {
            assert!(parse_withdraw(&params).is_err(), "{params}");
        }
        let input = json!({"set_id": "s", "params": {"n": 1}, "actor_ids": [ACTOR]});
        let (set_id, published, actor_ids) = parse_publish(&input).unwrap();
        assert_eq!(set_id, set("s"));
        assert_eq!(published, &json!({"n": 1}));
        assert_eq!(actor_ids, Some([ACTOR.parse().unwrap()].into()));
        for params in [
            json!({"set_id": "s"}),
            json!({"set_id": "s", "params": []}),
            json!({"set_id": "s", "params": {}, "actor_ids": null}),
            json!({"set_id": "s", "params": {}, "actor_ids": ["nope"]}),
            json!({"set_id": "s", "params": {}, "x": 1}),
        ] {
            assert!(parse_publish(&params).is_err(), "{params}");
        }
    }
}
