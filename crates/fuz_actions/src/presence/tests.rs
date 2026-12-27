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
    let queue = |evict: bool| {
        let (effects, registry, group) = (&effects, &registry, group.clone());
        async move {
            if evict {
                super::queue_presence_evict(
                    effects,
                    registry,
                    super::PresenceEviction {
                        fence: vec![group.clone()],
                        targets: vec![PresenceEvictTarget::Set(group)],
                        reason: EvictReason::Closed,
                    },
                )
                .await
                .unwrap();
            } else {
                super::queue_presence_withdraw(effects, registry, actor, [group]);
            }
        }
    };
    for evict in [true, false] {
        hold(&registry, connection, actor, &group);
        queue(evict).await;
        effects.clear();
        assert!(present(), "a rollback ends nothing");

        queue(evict).await;
        assert_eq!(effects.run_revocations(), 1);
        assert!(!present(), "a failed commit step ends the holds");

        hold(&registry, connection, actor, &group);
        queue(evict).await;
        effects.drain_all().await;
        assert!(!present(), "a commit ends the holds");
    }
}

/// A connection on `connections` watching `set` as `actor`, and the channel
/// its frames land on.
fn watcher(
    registry: &Arc<PresenceRegistry>,
    connections: &ConnectionRegistry,
    actor: Uuid,
    set: &PresenceSetId,
) -> fuz_realtime::ConnectionReceiver {
    let (sender, receiver) = connection_channel(1 << 16);
    let connection = connections
        .add_connection(
            sender,
            ConnectionIdentity::default(),
            CancellationToken::new(),
        )
        .id;
    let pending = registry
        .reserve_watches(connection, actor, vec![set.clone()])
        .unwrap();
    let admitted = registry
        .admit_watches(pending.into_iter().map(|p| (p, None)).collect())
        .unwrap();
    assert!(admitted[0].is_some(), "watching");
    receiver
}

/// The methods of the frames waiting on `receiver`.
fn methods(receiver: &mut fuz_realtime::ConnectionReceiver) -> Vec<String> {
    let mut methods = Vec::new();
    while let Ok(frame) = receiver.try_recv() {
        let frame: Value = serde_json::from_str(frame.as_str()).unwrap();
        methods.push(frame["method"].as_str().unwrap().to_owned());
    }
    methods
}

/// Let the spawned tasks run as far as they can.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// A registry over fresh connections, a set, and two watchers of it: one a
/// removal takes out, one who stays.
struct Fenced {
    connections: Arc<ConnectionRegistry>,
    registry: Arc<PresenceRegistry>,
    group: PresenceSetId,
    gone: Uuid,
    gone_rx: fuz_realtime::ConnectionReceiver,
    stays_rx: fuz_realtime::ConnectionReceiver,
}

impl Fenced {
    fn new() -> Self {
        let connections = Arc::new(ConnectionRegistry::new());
        let registry = Arc::new(PresenceRegistry::new(
            Arc::clone(&connections),
            PresenceRegistryOptions::default(),
        ));
        let group = set("group");
        let gone = Uuid::new_v4();
        let gone_rx = watcher(&registry, &connections, gone, &group);
        let stays_rx = watcher(&registry, &connections, Uuid::new_v4(), &group);
        Self {
            connections,
            registry,
            group,
            gone,
            gone_rx,
            stays_rx,
        }
    }

    /// Queue the removal of `gone` on `effects`, fenced, as a removal does
    /// last in its transaction.
    async fn queue_removal(&self, effects: &crate::PostCommitEffects) {
        super::queue_presence_evict(
            effects,
            &self.registry,
            super::PresenceEviction {
                fence: vec![self.group.clone()],
                targets: vec![PresenceEvictTarget::ActorInSet {
                    actor_id: self.gone,
                    set_id: self.group.clone(),
                }],
                reason: EvictReason::Removed,
            },
        )
        .await
        .unwrap();
    }

    /// A publish to the set from another request, after its own commit.
    fn publish(&self) -> tokio::task::JoinHandle<usize> {
        let registry = Arc::clone(&self.registry);
        let group = self.group.clone();
        tokio::spawn(async move {
            registry
                .publish(&group, "app_event", &json!({}))
                .await
                .unwrap()
        })
    }
}

/// A committed removal: another request's publish, called while the removal
/// holds the fence, lands only once the eviction has run, so the removed
/// never hear it.
#[tokio::test]
async fn a_publish_waits_out_a_committed_fenced_removal() {
    let mut f = Fenced::new();
    let effects = crate::PostCommitEffects::new(Arc::default());
    f.queue_removal(&effects).await;
    let publishing = f.publish();
    settle().await;
    assert!(!publishing.is_finished(), "the removal holds the fence");
    effects.drain_all().await;
    assert_eq!(publishing.await.unwrap(), 1);
    assert_eq!(methods(&mut f.gone_rx), ["presence_watch_ended"]);
    assert_eq!(methods(&mut f.stays_rx), ["app_event"]);
    drop(f.connections);
}

/// A rolled-back removal drops its fence with its revocation, evicting
/// nothing: the publish waiting on it lands, delayed, never dropped, and
/// reaches the member the removal would have taken out.
#[tokio::test]
async fn a_rolled_back_fenced_removal_releases_its_fence_unevicted() {
    let mut f = Fenced::new();
    let effects = crate::PostCommitEffects::new(Arc::default());
    f.queue_removal(&effects).await;
    let publishing = f.publish();
    settle().await;
    assert!(!publishing.is_finished(), "the removal holds the fence");
    effects.clear();
    assert_eq!(publishing.await.unwrap(), 2);
    assert_eq!(methods(&mut f.gone_rx), ["app_event"]);
    assert_eq!(methods(&mut f.stays_rx), ["app_event"]);
}

/// A removal whose commit step fails may have landed: its revocation runs,
/// evicting and then dropping the fence, while a publish queued in the same
/// request, an ordinary effect, never goes out; another request's publish
/// waiting on the fence lands after the eviction.
#[tokio::test]
async fn a_failed_commit_step_evicts_then_releases_the_fence() {
    let mut f = Fenced::new();
    let effects = crate::PostCommitEffects::new(Arc::default());
    f.queue_removal(&effects).await;
    super::queue_presence_publish(
        &effects,
        &f.registry,
        f.group.clone(),
        None,
        "app_own",
        json!({}),
    );
    let publishing = f.publish();
    settle().await;
    assert!(!publishing.is_finished(), "the removal holds the fence");
    assert_eq!(effects.run_revocations(), 1);
    assert!(effects.is_empty());
    assert_eq!(publishing.await.unwrap(), 1);
    assert_eq!(methods(&mut f.gone_rx), ["presence_watch_ended"]);
    assert_eq!(methods(&mut f.stays_rx), ["app_event"]);
}

/// A request that removes a member and publishes to the set in one commit
/// doesn't wait on its own fence, whichever it queued first: the drain
/// starts every entry in order, and the publish lands once the eviction
/// has run, reaching only who stays.
#[tokio::test]
async fn a_removal_publishing_to_its_own_set_lands_after_its_eviction() {
    for publish_first in [true, false] {
        let mut f = Fenced::new();
        let effects = crate::PostCommitEffects::new(Arc::default());
        let publish = |effects: &crate::PostCommitEffects| {
            super::queue_presence_publish(
                effects,
                &f.registry,
                f.group.clone(),
                None,
                "app_own",
                json!({}),
            );
        };
        if publish_first {
            // queued before the fence was acquired, so it reaches the fence's
            // wait only in the drain
            publish(&effects);
            f.queue_removal(&effects).await;
        } else {
            f.queue_removal(&effects).await;
            publish(&effects);
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), effects.drain_all())
            .await
            .expect("no self-deadlock");
        assert_eq!(methods(&mut f.gone_rx), ["presence_watch_ended"]);
        assert_eq!(methods(&mut f.stays_rx), ["app_own"]);
    }
}

/// A queued publish reaches the named audience alone, once its commit
/// lands, and a rollback sends nothing.
#[tokio::test]
async fn a_queued_publish_runs_on_a_commit_narrowed_to_its_audience() {
    let mut f = Fenced::new();
    let effects = crate::PostCommitEffects::new(Arc::default());
    super::queue_presence_publish(
        &effects,
        &f.registry,
        f.group.clone(),
        Some(vec![f.gone]),
        "app_event",
        json!({}),
    );
    effects.clear();
    super::queue_presence_publish(
        &effects,
        &f.registry,
        f.group.clone(),
        Some(vec![f.gone]),
        "app_event",
        json!({}),
    );
    effects.drain_all().await;
    assert_eq!(methods(&mut f.gone_rx), ["app_event"]);
    assert!(methods(&mut f.stays_rx).is_empty());
}

/// One withdrawal reaches every set it names, as one revocation; no sets,
/// and no targets with no fence, queue nothing.
#[tokio::test]
async fn a_queued_withdrawal_spans_its_sets_and_empty_queues_nothing() {
    let connections = Arc::new(ConnectionRegistry::new());
    let registry = Arc::new(PresenceRegistry::new(
        Arc::clone(&connections),
        PresenceRegistryOptions::default(),
    ));
    let (a, b) = (set("a"), set("b"));
    let (connection, actor) = open(&connections);
    hold(&registry, connection, actor, &a);
    hold(&registry, connection, actor, &b);
    let effects = crate::PostCommitEffects::new(Arc::default());
    super::queue_presence_withdraw(&effects, &registry, actor, [a.clone(), b.clone()]);
    assert_eq!(effects.len(), 1);
    effects.drain_all().await;
    assert!(registry.snapshot(&a).is_none() && registry.snapshot(&b).is_none());

    super::queue_presence_withdraw(&effects, &registry, actor, []);
    super::queue_presence_evict(&effects, &registry, fences_only(vec![]))
        .await
        .unwrap();
    assert!(effects.is_empty());
    // fences alone still queue their release, the repeat fenced once
    super::queue_presence_evict(
        &effects,
        &registry,
        fences_only(vec![b.clone(), a.clone(), b.clone()]),
    )
    .await
    .unwrap();
    assert_eq!(effects.len(), 1);
    assert!(
        futures::FutureExt::now_or_never(registry.publish(&b, "app_event", &json!({}))).is_none(),
        "fenced"
    );
    effects.clear();
    assert_eq!(
        futures::FutureExt::now_or_never(registry.publish(&a, "app_event", &json!({})))
            .expect("the fence went with the rollback")
            .unwrap(),
        0
    );
}

/// The fences go in set-id order whatever order a call names them in, so two
/// removals naming the same sets in opposite orders never hold one each and
/// wait on the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fences_are_acquired_in_set_id_order() {
    let registry = Arc::new(PresenceRegistry::new(
        Arc::new(ConnectionRegistry::new()),
        PresenceRegistryOptions::default(),
    ));
    let (a, b) = (set("a"), set("b"));
    let rounds: Vec<_> = (0..200)
        .map(|i| {
            let registry = Arc::clone(&registry);
            let fence = if i % 2 == 0 {
                vec![a.clone(), b.clone()]
            } else {
                vec![b.clone(), a.clone()]
            };
            tokio::spawn(async move {
                let effects = crate::PostCommitEffects::new(Arc::default());
                super::queue_presence_evict(&effects, &registry, fences_only(fence))
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
                effects.drain_all().await;
            })
        })
        .collect();
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        for round in rounds {
            round.await.unwrap();
        }
    })
    .await
    .expect("no two removals wait on each other");
}

/// The committed-removal ordering on a multi-threaded runtime, where a
/// waiting publish resumes on another worker the moment its fence drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_publish_waits_out_a_committed_fenced_removal_across_workers() {
    for _ in 0..50 {
        let mut f = Fenced::new();
        let effects = crate::PostCommitEffects::new(Arc::default());
        f.queue_removal(&effects).await;
        let publishing = f.publish();
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        effects.drain_all().await;
        assert_eq!(publishing.await.unwrap(), 1);
        assert_eq!(methods(&mut f.gone_rx), ["presence_watch_ended"]);
        assert_eq!(methods(&mut f.stays_rx), ["app_event"]);
    }
}

/// An eviction that fences `fence` and evicts nothing.
fn fences_only(fence: Vec<PresenceSetId>) -> super::PresenceEviction {
    super::PresenceEviction {
        fence,
        targets: vec![],
        reason: EvictReason::Removed,
    }
}

/// A second fence of a set within one request is refused before anything is
/// acquired, rather than waiting on the first; once the first drops, with its
/// revocation or a rollback, the set may be fenced again.
#[tokio::test]
async fn a_repeat_fence_in_one_request_is_refused_until_the_first_drops() {
    let registry = Arc::new(PresenceRegistry::new(
        Arc::new(ConnectionRegistry::new()),
        PresenceRegistryOptions::default(),
    ));
    let (a, b) = (set("a"), set("b"));
    let effects = crate::PostCommitEffects::new(Arc::default());
    super::queue_presence_evict(&effects, &registry, fences_only(vec![a.clone()]))
        .await
        .unwrap();
    let log = fuz_testing::LogCapture::start();
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        super::queue_presence_evict(&effects, &registry, fences_only(vec![b.clone(), a.clone()])),
    )
    .await
    .expect("refused, not waiting on itself")
    .unwrap_err();
    assert_eq!(refused.code, JsonrpcErrorCode::InternalError);
    assert_eq!(refused.message, fuz_http::INTERNAL_ERROR_MESSAGE);
    assert_eq!(refused.data, None);
    let events = log.events();
    assert_eq!(events.len(), 1, "{events:#?}");
    assert_eq!(events[0].level, tracing::Level::ERROR);
    assert_eq!(events[0].field("set_id"), Some(a.to_string().as_str()));
    assert_eq!(effects.len(), 1, "nothing more queued");
    // `b` wasn't fenced: the refusal acquired nothing
    assert_eq!(
        futures::FutureExt::now_or_never(registry.publish(&b, "app_event", &json!({})))
            .expect("b is free")
            .unwrap(),
        0
    );
    // a rollback drops the fence and the record with it
    effects.clear();
    super::queue_presence_evict(&effects, &registry, fences_only(vec![a.clone(), b]))
        .await
        .unwrap();
    // and so does the commit's drain
    effects.drain_all().await;
    super::queue_presence_evict(&effects, &registry, fences_only(vec![a]))
        .await
        .unwrap();
}
