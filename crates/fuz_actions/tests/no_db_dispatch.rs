//! A no-db action holds no pooled client: pool-of-one tests of the dispatcher.
//!
//! The fault they pin: a client held across a handler that awaits its caller
//! is parked for as long as the caller stays silent, so a few unanswered
//! `peer/ping`s would answer every other account 503.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use fuz_actions::perform_action::{PerformActionInput, PerformActionOptions, perform_action};
use fuz_actions::{
    ActionRegistry, ActionSpec, HEARTBEAT_METHOD, PEER_PING_METHOD, heartbeat_action_spec,
    peer_ping_action_spec,
};
use fuz_auth::{AUTH_MIGRATIONS, AuthSpec, CredentialGate, CredentialType, ResolvedAuth};
use fuz_db::Pool;
use fuz_http::InputShape;
use fuz_realtime::{
    ActionPeer, ConnectionId, ConnectionIdentity, ConnectionRegistry, PeerError, connection_channel,
};
use fuz_testing::{
    TestEngine, TestingDbOptions, dispatch_options, perform_with_auth, resolve_test_credential,
    seed_account_actor,
};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_actions",
    migrations: &[AUTH_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// Long enough for a local query on a loaded machine, under the 5 s checkout
/// timeout and the 10 s ping deadline a held client would show as.
const PROMPT: Duration = Duration::from_secs(3);

/// The control's wait, which can't end while the one client is held.
const HELD_WAIT: Duration = Duration::from_millis(200);

/// A client that never replies; counts the requests that reached it.
struct SilentPeer {
    asked: Semaphore,
}

impl ActionPeer for SilentPeer {
    fn request<'a>(
        &'a self,
        _conn: ConnectionId,
        _method: &'a str,
        _params: &'a Value,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, PeerError>> {
        Box::pin(async move {
            self.asked.add_permits(1);
            tokio::time::sleep(timeout).await;
            Err(PeerError::Timeout)
        })
    }
}

/// An actor-axis no-db method that awaits its caller.
const ACTOR_ASK: &str = "actor_ask";

/// A pool of one client over the suite's database, and a dispatcher on it.
fn pool_of_one(url: &str, peer: Arc<dyn ActionPeer>) -> PerformActionOptions {
    let pool = fuz_db::create_pool(
        url,
        &fuz_db::PoolOptions {
            max_size: std::num::NonZeroUsize::MIN,
            ..fuz_db::PoolOptions::default()
        },
    )
    .unwrap();
    let read = |method, auth| {
        ActionSpec::read_only(
            method,
            auth,
            InputShape::Object,
            Arc::new(|_params, ctx| {
                Box::pin(async move {
                    let row = ctx.db.query_opt("SELECT 1", &[]).await.unwrap().unwrap();
                    Ok(json!(row.get::<_, i32>(0)))
                })
            }),
        )
    };
    // Actor-axis: the authorization phase takes the client, and must give it
    // back before the handler waits.
    let actor_ask = ActionSpec::no_db(
        ACTOR_ASK,
        AuthSpec::authenticated(CredentialGate::Any),
        InputShape::Object,
        false,
        Arc::new(|params, ctx| {
            Box::pin(async move {
                let _ = ctx.request_client("ask", &params).await;
                Ok(Value::Null)
            })
        }),
    );
    PerformActionOptions {
        peer,
        ..dispatch_options(
            &pool,
            vec![
                heartbeat_action_spec(),
                peer_ping_action_spec(),
                read("read", AuthSpec::account_grain(CredentialGate::Any)),
                read("actor_read", AuthSpec::authenticated(CredentialGate::Any)),
                actor_ask,
            ],
        )
    }
}

/// Any connection id: [`SilentPeer`] reads none of it.
fn connection_id() -> ConnectionId {
    let registry = Arc::new(ConnectionRegistry::new());
    let (sender, _receiver) = connection_channel(1 << 20);
    registry
        .add_connection(
            sender,
            ConnectionIdentity::default(),
            fuz_realtime::SignalToken::new(),
        )
        .id
}

async fn ask(options: &PerformActionOptions, method: &str, auth: Option<&ResolvedAuth>) {
    let (params, request_id) = (json!({}), json!(1));
    let signal = fuz_realtime::SignalToken::new();
    let span = tracing::Span::none();
    let _ = perform_action(
        PerformActionInput {
            method,
            params: &params,
            request_id: &request_id,
            auth,
            client_ip: None,
            connection_id: Some(connection_id()),
            notify: &fuz_realtime::http_no_op_notify,
            signal: &signal,
            log: &span,
        },
        options,
    )
    .await;
}

async fn account(pool: &Pool, username: &str) -> ResolvedAuth {
    let (account_id, _) = seed_account_actor(pool, username).await;
    resolve_test_credential(pool, account_id, CredentialType::Session).await
}

#[tokio::test]
async fn unanswered_requests_leave_the_pool_to_other_accounts() {
    let db = DB.open().await;
    let auth = account(&db, "no_db_reader").await;
    let peer = Arc::new(SilentPeer {
        asked: Semaphore::new(0),
    });
    let silent: Arc<dyn ActionPeer> = Arc::<SilentPeer>::clone(&peer);
    let options = Arc::new(pool_of_one(db.url(), silent));

    // Connect first, so the timed reads are one query each.
    perform_with_auth(&options, "read", json!({}), Some(&auth))
        .await
        .unwrap();

    let mut asks = tokio::task::JoinSet::new();
    for method in [PEER_PING_METHOD, PEER_PING_METHOD, ACTOR_ASK] {
        let options = Arc::clone(&options);
        let auth = auth.clone();
        asks.spawn(async move { ask(&options, method, Some(&auth)).await });
    }
    // All three are waiting on the client at once, on a pool of one.
    let _asked = tokio::time::timeout(PROMPT, peer.asked.acquire_many(3))
        .await
        .expect("none waits for a pooled client")
        .unwrap();

    for method in ["read", "actor_read"] {
        let read = tokio::time::timeout(
            PROMPT,
            perform_with_auth(&options, method, json!({}), Some(&auth)),
        )
        .await
        .expect("the read doesn't wait on them");
        assert_eq!(read.unwrap().to_value().unwrap(), json!(1), "{method}");
    }
    assert!(asks.try_join_next().is_none(), "they still wait");
    asks.abort_all();
}

/// With the one client held elsewhere, a no-db call still answers, while a
/// call that needs the database is the control that it is really exhausted.
#[tokio::test]
async fn no_db_calls_answer_on_an_exhausted_pool() {
    let db = DB.open().await;
    let auth = account(&db, "no_db_exhausted").await;
    let options = pool_of_one(db.url(), fuz_realtime::noop_action_peer());
    let held = options.pool.get().await.unwrap();

    let heartbeat = tokio::time::timeout(
        PROMPT,
        perform_with_auth(&options, HEARTBEAT_METHOD, Value::Null, Some(&auth)),
    )
    .await
    .expect("heartbeat takes no client");
    assert_eq!(heartbeat.unwrap().to_value().unwrap(), json!({}));

    // No socket: the handler's own refusal, so it ran.
    let refused = tokio::time::timeout(
        PROMPT,
        perform_with_auth(&options, PEER_PING_METHOD, json!({}), None),
    )
    .await
    .expect("peer/ping takes no client")
    .expect_err("no transport");
    assert_eq!(
        refused.data.unwrap()["reason"],
        fuz_actions::REASON_PEER_NO_TRANSPORT
    );

    tokio::time::timeout(
        HELD_WAIT,
        perform_with_auth(&options, "read", json!({}), Some(&auth)),
    )
    .await
    .expect_err("the control waits for the held client");
    drop(held);
}

/// A DB handler's client is back in the pool before its post-commit effects
/// run: each effect checks out the pool's one client itself.
#[tokio::test]
async fn post_commit_effects_run_with_the_client_returned() {
    let db = DB.open().await;
    let base = pool_of_one(db.url(), fuz_realtime::noop_action_peer());
    let ran = Arc::new(AtomicUsize::new(0));
    let spec = |method, side_effects| {
        let (pool, ran) = (base.pool.clone(), Arc::clone(&ran));
        ActionSpec::new(
            method,
            AuthSpec::public(),
            InputShape::Object,
            side_effects,
            Arc::new(move |_params, ctx| {
                let (pool, ran) = (pool.clone(), Arc::clone(&ran));
                Box::pin(async move {
                    ctx.post_commit_effects.push_fn(move || async move {
                        if tokio::time::timeout(PROMPT, pool.get())
                            .await
                            .is_ok_and(|client| client.is_ok())
                        {
                            ran.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                    Ok(Value::Null)
                })
            }),
        )
    };
    let options = PerformActionOptions {
        registry: Arc::new(
            ActionRegistry::compile(vec![spec("write", true), spec("read", false)]).unwrap(),
        ),
        ..base.clone()
    };
    for (count, method) in [(1, "write"), (2, "read")] {
        perform_with_auth(&options, method, json!({}), None)
            .await
            .unwrap();
        assert_eq!(ran.load(Ordering::SeqCst), count, "{method}");
    }
}
