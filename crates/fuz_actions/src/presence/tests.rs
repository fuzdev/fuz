//! Unit tests of the presence specs' shapes, inputs, bounds, refusals, and
//! revocation helpers. The verbs over a live socket are
//! `tests/presence_ws.rs`.

use std::sync::Arc;

use fuz_auth::{AuthAxis, CredentialGate, IdAccess, IdAccessGrain, RateLimitClass};
use fuz_http::{InputShape, JsonrpcErrorCode};
use fuz_realtime::{
    ConnectionId, ConnectionIdentity, ConnectionRegistry, EvictReason, PresenceError,
    PresenceEvictTarget, PresenceHoldAdmit, PresenceRegistry, PresenceRegistryOptions,
    PresenceSetId, connection_channel,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    PRESENCE_SET_IDS_MAX, PresenceAuthorize, PresenceAuthorizeInput, PresenceSetIdsInput,
    PresenceSpecSetOptions, PresenceVerdict, build_presence_spec_set, presence_error,
    to_unique_presence_set_ids,
};

struct DenyAll;

impl PresenceAuthorize for DenyAll {
    fn authorize<'a>(
        &'a self,
        input: &'a PresenceAuthorizeInput<'a>,
        _db: &'a fuz_db::ActionDb<'a>,
    ) -> futures::future::BoxFuture<'a, Result<Vec<PresenceVerdict>, fuz_http::JsonrpcError>> {
        let denied = vec![PresenceVerdict::Deny; input.set_ids.len()];
        Box::pin(async { Ok(denied) })
    }
}

fn options() -> PresenceSpecSetOptions {
    PresenceSpecSetOptions::new(
        Arc::new(PresenceRegistry::new(
            Arc::new(ConnectionRegistry::new()),
            PresenceRegistryOptions::default(),
        )),
        Arc::new(DenyAll),
    )
}

fn set(id: &str) -> PresenceSetId {
    PresenceSetId::parse(id).unwrap()
}

#[test]
fn the_specs_are_ws_only_actor_required_and_without_side_effects() {
    // the default options: watch and hold take a session only
    let specs = build_presence_spec_set(options());
    let methods: Vec<&str> = specs.iter().map(|s| s.method).collect();
    assert_eq!(
        methods,
        [
            "presence_watch",
            "presence_unwatch",
            "presence_hold",
            "presence_release"
        ]
    );
    for spec in &specs {
        let admits = matches!(spec.method, "presence_watch" | "presence_hold");
        assert!(spec.ws_only, "{}", spec.method);
        assert!(!spec.side_effects, "{}", spec.method);
        assert_eq!(spec.input, InputShape::Object, "{}", spec.method);
        // the verbs that admit run the authorizer's read, charged once per
        // request on the account budget
        assert_eq!(
            spec.rate_limit,
            admits.then_some(RateLimitClass::Account),
            "{}",
            spec.method
        );
        assert_eq!(spec.auth.account, AuthAxis::Required);
        assert_eq!(spec.auth.actor, AuthAxis::Required);
        assert_eq!(spec.auth.roles, None);
        let credentials = if admits {
            CredentialGate::SESSION_ONLY
        } else {
            CredentialGate::Any
        };
        assert_eq!(spec.auth.credentials, credentials, "{}", spec.method);
        let access = if admits {
            IdAccess::Delegated
        } else {
            IdAccess::Own(IdAccessGrain::Connection)
        };
        assert_eq!(
            spec.id_access,
            [("set_ids[]", access)].as_slice(),
            "{}",
            spec.method
        );
    }
    crate::ActionRegistry::compile(specs).expect("the specs compile");
}

#[test]
fn the_input_is_strict() {
    let parse = |params: Value| fuz_http::parse_strict_params::<PresenceSetIdsInput>(params);
    let actor = "0b4f5b0e-1c8a-4d63-9a51-1f0c2a3b4c5d";
    assert!(parse(json!({"set_ids": []})).is_ok());
    assert!(parse(json!({"set_ids": ["a", "b"], "acting": actor})).is_ok());
    for bad in [
        json!({}),
        json!({"set_ids": "a"}),
        json!({"set_ids": [1]}),
        json!({"set_ids": ["has space"]}),
        json!({"set_ids": ["x".repeat(129)]}),
        json!({"set_ids": [""]}),
        json!({"set_ids": [], "x": 1}),
    ] {
        let error = parse(bad.clone()).unwrap_err();
        assert_eq!(error.code, JsonrpcErrorCode::InvalidParams, "{bad}");
        assert!(error.data.is_none(), "{bad}");
    }
}

#[test]
fn a_widened_gate_admits_any_credential() {
    let specs = build_presence_spec_set(PresenceSpecSetOptions {
        admit_credentials: CredentialGate::Any,
        ..options()
    });
    for spec in &specs {
        assert_eq!(
            spec.auth.credentials,
            CredentialGate::Any,
            "{}",
            spec.method
        );
    }
}

#[test]
fn a_batch_is_bounded_at_params_with_repeats_then_deduplicated_in_order() {
    let parse = |params: Value| fuz_http::parse_strict_params::<PresenceSetIdsInput>(params);
    let copies = |n: usize| json!({ "set_ids": vec!["a"; n] });
    // the bound counts repeats, as the twin's `max_length` does
    assert_eq!(
        parse(copies(PRESENCE_SET_IDS_MAX)).unwrap().set_ids.len(),
        PRESENCE_SET_IDS_MAX
    );
    for over in [
        copies(PRESENCE_SET_IDS_MAX + 1),
        // refused at the bound, before the entry past it is parsed
        json!({ "set_ids": vec![json!("a"); PRESENCE_SET_IDS_MAX].into_iter().chain([json!(1)]).collect::<Vec<_>>() }),
    ] {
        // the bound's own refusal, not another decode error (the wire's
        // message is the generic `invalid params`; the detail is serde's)
        let detail = serde_json::from_value::<PresenceSetIdsInput>(over.clone())
            .unwrap_err()
            .to_string();
        assert!(detail.contains("invalid length"), "{detail}");
        let error = parse(over).unwrap_err();
        assert_eq!(error.code, JsonrpcErrorCode::InvalidParams);
        assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE);
        assert!(error.data.is_none(), "a plain schema refusal, no reason");
    }
    let ids = |raw: &[&str]| raw.iter().map(|id| set(id)).collect::<Vec<_>>();
    assert_eq!(
        to_unique_presence_set_ids(ids(&["b", "a", "b", "c"])),
        ids(&["b", "a", "c"])
    );
}

#[test]
fn each_refusal_names_its_reason() {
    let cases = [
        (
            PresenceError::ConnectionClosed,
            JsonrpcErrorCode::RequestCancelled,
            None,
        ),
        (
            PresenceError::WatchLimit,
            JsonrpcErrorCode::Conflict,
            Some("presence_watch_limit"),
        ),
        (
            PresenceError::HoldLimit,
            JsonrpcErrorCode::Conflict,
            Some("presence_hold_limit"),
        ),
    ];
    for (refusal, code, reason) in cases {
        let error = presence_error(refusal);
        assert_eq!(error.code, code, "{refusal:?}");
        assert_eq!(
            error.data.as_ref().and_then(|d| d["reason"].as_str()),
            reason,
            "{refusal:?}"
        );
    }
}

/// A connection on `connections` for a fresh actor.
fn open(connections: &ConnectionRegistry) -> (ConnectionId, Uuid) {
    let (sender, receiver) = connection_channel(1 << 16);
    drop(receiver);
    let id = connections
        .add_connection(
            sender,
            ConnectionIdentity::default(),
            CancellationToken::new(),
        )
        .id;
    (id, Uuid::new_v4())
}

fn hold(
    registry: &Arc<PresenceRegistry>,
    connection: ConnectionId,
    actor: Uuid,
    set: &PresenceSetId,
) {
    let pending = registry
        .reserve_holds(connection, actor, vec![set.clone()])
        .unwrap();
    let admits = pending
        .into_iter()
        .map(|p| (p, PresenceHoldAdmit::default()))
        .collect();
    registry.admit_holds(admits).unwrap();
}

#[tokio::test]
async fn a_queued_eviction_and_withdrawal_run_on_a_commit_and_a_failed_commit_step() {
    let connections = Arc::new(ConnectionRegistry::new());
    let registry = Arc::new(PresenceRegistry::new(
        Arc::clone(&connections),
        PresenceRegistryOptions::default(),
    ));
    let group = set("group");
    let (connection, actor) = open(&connections);
    let present = || {
        registry
            .snapshot(&group)
            .is_some_and(|snapshot| !snapshot.members.is_empty())
    };
    let effects = crate::PostCommitEffects::new(Arc::default());
    let queues: [&dyn Fn(); 2] = [
        &|| {
            super::queue_presence_evict(
                &effects,
                &registry,
                PresenceEvictTarget::Set(group.clone()),
                EvictReason::Closed,
            );
        },
        &|| super::queue_presence_withdraw(&effects, &registry, actor, group.clone()),
    ];
    for queue in queues {
        hold(&registry, connection, actor, &group);
        queue();
        effects.clear();
        assert!(present(), "a rollback ends nothing");

        queue();
        assert_eq!(effects.run_revocations(), 1);
        assert!(!present(), "a failed commit step ends the holds");

        hold(&registry, connection, actor, &group);
        queue();
        effects.drain_all().await;
        assert!(!present(), "a commit ends the holds");
    }
}
