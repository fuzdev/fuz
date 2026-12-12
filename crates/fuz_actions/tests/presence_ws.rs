//! PG-backed tests of the presence verbs through the real WebSocket
//! endpoint: sessions upgrade over loopback TCP, and every frame runs the
//! dispatcher, whose actor resolution reads the database. The registry's own
//! rules are its unit tests' (`fuz_realtime`'s `presence_registry`); these
//! pin the wire: the answers, the notifications each socket hears, a hold
//! answered with no read, the per-request bound and the registry's bounds,
//! the admit gate's session-only default and its widening, an authorizer's wrong verdict count, a client
//! `cancel` and an eviction reaching a batch held in its authorizer, and a
//! disconnect's release.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fuz_actions::presence::{
    PRESENCE_SET_IDS_MAX, PresenceAuthorize, PresenceAuthorizeInput, PresenceSpecSetOptions,
    PresenceVerdict, build_presence_spec_set,
};
use fuz_actions::{ActionRegistry, WsRouteState, register_action_ws};
use fuz_auth::token_scope::TokenScopeDocument;
use fuz_auth::{
    AUTH_MIGRATIONS, AuditEmitter, NoopConnectionCloser, RateLimiterMode, SESSION_COOKIE_NAME,
};
use fuz_db::Pool;
use fuz_realtime::{
    ConnectionRegistry, EvictReason, PresenceEvictTarget, PresenceRegistry,
    PresenceRegistryOptions, PresenceSetId, RealtimeScope,
};
use fuz_testing::{
    TestEngine, TestingDbOptions, mint_api_token, mint_session_cookie, seed_account_actor,
    testing_keyring,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use uuid::Uuid;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_actions",
    migrations: &[AUTH_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// Bound on every wait a broken case could otherwise turn into a hang.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// The suite's authorizer, by each set id's prefix, one read per batch:
///
/// - `ok:<scope>:<rest>` — allowed under `<scope>`;
/// - `zero:<rest>` — allowed with a cap of 0 on actors present;
/// - `gate:<rest>` — the batch waits for the case's release, after
///   announcing it has been reached, then allowed under the scope `g1`;
/// - `short:<rest>` — the batch answers one verdict too few, a bug;
/// - anything else — denied.
#[derive(Default)]
struct SuiteAuthorize {
    reached: Notify,
    release: Notify,
    /// The batch reads made.
    reads: AtomicUsize,
}

impl PresenceAuthorize for SuiteAuthorize {
    fn authorize<'a>(
        &'a self,
        input: &'a PresenceAuthorizeInput<'a>,
        _db: &'a fuz_db::ActionDb<'a>,
    ) -> futures::future::BoxFuture<'a, Result<Vec<PresenceVerdict>, fuz_http::JsonrpcError>> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if input
                .set_ids
                .iter()
                .any(|s| s.as_str().starts_with("gate:"))
            {
                self.reached.notify_one();
                self.release.notified().await;
            }
            let short = input
                .set_ids
                .iter()
                .any(|s| s.as_str().starts_with("short:"));
            Ok(input
                .set_ids
                .iter()
                .skip(usize::from(short))
                .map(|set_id| {
                    let id = set_id.as_str();
                    if let Some(rest) = id.strip_prefix("ok:") {
                        let scope = rest.split(':').next().unwrap_or_default();
                        return PresenceVerdict::Allow {
                            scope: Some(RealtimeScope::new(scope)),
                            max_present: None,
                        };
                    }
                    if id.starts_with("zero:") {
                        return PresenceVerdict::Allow {
                            scope: None,
                            max_present: Some(0),
                        };
                    }
                    if id.starts_with("gate:") {
                        return PresenceVerdict::Allow {
                            scope: Some(RealtimeScope::new("g1")),
                            max_present: None,
                        };
                    }
                    PresenceVerdict::Deny
                })
                .collect())
        })
    }
}

struct Server {
    addr: SocketAddr,
    presence: Arc<PresenceRegistry>,
    authorize: Arc<SuiteAuthorize>,
}

/// Serve the presence verbs on the real WS endpoint over a fresh registry,
/// its verbs that admit taking `admit_credentials` (`None` for the spine's
/// default, a session only).
async fn serve(pool: &Pool, admit_credentials: Option<fuz_auth::CredentialGate>) -> Server {
    let connections = Arc::new(ConnectionRegistry::new());
    let presence = Arc::new(PresenceRegistry::new(
        Arc::clone(&connections),
        PresenceRegistryOptions {
            max_watches_per_connection: 3,
            max_holds_per_connection: 3,
            ..PresenceRegistryOptions::default()
        },
    ));
    let authorize = Arc::new(SuiteAuthorize::default());
    let authorizer: Arc<dyn PresenceAuthorize> = Arc::<SuiteAuthorize>::clone(&authorize);
    let defaults = PresenceSpecSetOptions::new(Arc::clone(&presence), authorizer);
    let specs = build_presence_spec_set(PresenceSpecSetOptions {
        admit_credentials: admit_credentials.unwrap_or(defaults.admit_credentials),
        ..defaults
    });
    let notification_sender: Arc<dyn fuz_auth::NotificationSender> =
        Arc::<ConnectionRegistry>::clone(&connections);
    let state = WsRouteState {
        dispatch: fuz_actions::ActionDispatch {
            gate: fuz_testing::testing_auth_gate(pool.clone()),
            registry: Arc::new(ActionRegistry::compile(specs).unwrap()),
            audit: Arc::new(AuditEmitter::new(pool.clone(), Arc::default())),
            connection_closer: Arc::new(NoopConnectionCloser),
            notification_sender,
            rate_limits: fuz_actions::ActionRateLimits::defaults(
                RateLimiterMode::DisabledForTesting,
            ),
            inbound_budget: fuz_http::InboundBytesBudget::new(),
        },
        connection_registry: Arc::clone(&connections),
        required_roles: Vec::new(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = register_action_ws(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Server {
        addr,
        presence,
        authorize,
    }
}

/// One client socket, speaking JSON-RPC frames by hand.
struct Socket {
    stream: TcpStream,
    actor_id: Uuid,
    next_id: u64,
}

impl Socket {
    /// Seed an account and open an upgraded socket under its session.
    async fn open(pool: &Pool, addr: SocketAddr, username: &str) -> Self {
        let (account_id, actor_id) = seed_account_actor(pool, username).await;
        Self::open_as(pool, addr, account_id, actor_id).await
    }

    /// Open an upgraded socket under a fresh session of `account_id`.
    async fn open_as(pool: &Pool, addr: SocketAddr, account_id: Uuid, actor_id: Uuid) -> Self {
        let cookie =
            mint_session_cookie(pool, &testing_keyring(), account_id, SESSION_COOKIE_NAME).await;
        Self::upgrade(addr, actor_id, &format!("Cookie: {cookie}")).await
    }

    /// Seed an account and open an upgraded socket under a bearer API token
    /// of its own.
    async fn open_bearer(pool: &Pool, addr: SocketAddr, username: &str) -> Self {
        let (account_id, actor_id) = seed_account_actor(pool, username).await;
        let minted = mint_api_token(pool, account_id, &TokenScopeDocument::full()).await;
        Self::upgrade(
            addr,
            actor_id,
            &format!("Authorization: Bearer {}", minted.token),
        )
        .await
    }

    /// Upgrade a socket whose request carries the credential header `auth`.
    async fn upgrade(addr: SocketAddr, actor_id: Uuid, auth: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
             {auth}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        Self {
            stream,
            actor_id,
            next_id: 0,
        }
    }

    /// Write one masked text frame (an all-zero mask leaves the payload as
    /// it is).
    async fn write(&mut self, message: &Value) {
        let text = message.to_string();
        let len = text.len();
        let mut frame = vec![0x81];
        if len < 126 {
            frame.push(0x80 | u8::try_from(len).unwrap());
        } else if let Ok(len) = u16::try_from(len) {
            frame.push(0x80 | 0x7e);
            frame.extend_from_slice(&len.to_be_bytes());
        } else {
            frame.push(0x80 | 0x7f);
            frame.extend_from_slice(&u64::try_from(len).unwrap().to_be_bytes());
        }
        frame.extend_from_slice(&[0, 0, 0, 0]);
        frame.extend_from_slice(text.as_bytes());
        self.stream.write_all(&frame).await.unwrap();
    }

    /// Read one text frame, parsed.
    async fn read(&mut self) -> Value {
        let read = async {
            let mut header = [0u8; 2];
            self.stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0] & 0x0f, 0x1, "a text frame");
            let len = match header[1] & 0x7f {
                126 => {
                    let mut extended = [0u8; 2];
                    self.stream.read_exact(&mut extended).await.unwrap();
                    usize::from(u16::from_be_bytes(extended))
                }
                127 => {
                    let mut extended = [0u8; 8];
                    self.stream.read_exact(&mut extended).await.unwrap();
                    usize::try_from(u64::from_be_bytes(extended)).unwrap()
                }
                short => usize::from(short),
            };
            let mut payload = vec![0u8; len];
            self.stream.read_exact(&mut payload).await.unwrap();
            serde_json::from_slice(&payload).unwrap()
        };
        tokio::time::timeout(STEP_TIMEOUT, read)
            .await
            .expect("the server writes a frame")
    }

    /// Send a request, returning its id.
    async fn send(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        id
    }

    /// Read until the response to `id`, failing on any notification first.
    async fn response(&mut self, id: u64) -> Value {
        let message = self.read().await;
        assert_eq!(
            message["id"],
            json!(id),
            "the answer comes first: {message}"
        );
        message
    }

    /// A request's result, failing on an error.
    async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        let response = self.response(id).await;
        assert!(response.get("error").is_none(), "{method}: {response}");
        response["result"].clone()
    }

    /// A request's error.
    async fn refused(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        let response = self.response(id).await;
        assert!(
            response.get("error").is_some(),
            "{method} answered {response}"
        );
        response["error"].clone()
    }

    /// The next frame, a notification of `method`; its params.
    async fn heard(&mut self, method: &str) -> Value {
        let message = self.read().await;
        assert_eq!(message["method"], json!(method), "{message}");
        assert!(message.get("id").is_none());
        message["params"].clone()
    }
}

fn reason(error: &Value) -> &str {
    error["data"]["reason"].as_str().unwrap_or_default()
}

fn set(id: &str) -> PresenceSetId {
    PresenceSetId::parse(id).unwrap()
}

fn present(server: &Server, id: &str) -> Vec<Value> {
    server
        .presence
        .snapshot(&set(id))
        .map_or_else(Vec::new, |s| {
            s.members.iter().map(|m| json!(m.actor_id)).collect()
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_hold_and_release_over_the_socket() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut watcher = Socket::open(&pool, server.addr, "presence_watcher").await;
    let (account_id, actor_id) = seed_account_actor(&pool, "presence_holder").await;
    let mut tab1 = Socket::open_as(&pool, server.addr, account_id, actor_id).await;
    let mut tab2 = Socket::open_as(&pool, server.addr, account_id, actor_id).await;
    let group = "ok:g1:group";

    // a denied set is simply absent; a repeat answers once
    assert_eq!(
        watcher
            .call(
                "presence_watch",
                json!({"set_ids": [group, "nope:x", group]})
            )
            .await,
        json!({"snapshots": [{"set_id": group, "seq": 0, "members": []}]})
    );
    assert_eq!(
        tab1.call("presence_hold", json!({"set_ids": [group, "nope:x"]}))
            .await,
        json!({"set_ids": [group]})
    );
    assert_eq!(
        watcher.heard("presence_joined").await,
        json!({"set_id": group, "seq": 1, "member": {"actor_id": actor_id}})
    );
    // a second tab of the same actor holds silently
    assert_eq!(
        tab2.call("presence_hold", json!({"set_ids": [group]}))
            .await,
        json!({"set_ids": [group]})
    );
    // a repeat on the same connection is answered held with no read
    let reads = server.authorize.reads.load(Ordering::SeqCst);
    assert_eq!(
        tab2.call("presence_hold", json!({"set_ids": [group]}))
            .await,
        json!({"set_ids": [group]})
    );
    assert_eq!(server.authorize.reads.load(Ordering::SeqCst), reads);

    // one tab's release leaves its person present; the last one's is heard
    assert_eq!(
        tab1.call(
            "presence_release",
            json!({"set_ids": [group, "ok:g1:other"]})
        )
        .await,
        json!({"set_ids": [group]})
    );
    assert_eq!(present(&server, group), [json!(actor_id)]);
    assert_eq!(
        tab2.call("presence_release", json!({"set_ids": [group]}))
            .await,
        json!({"set_ids": [group]})
    );
    assert_eq!(
        watcher.heard("presence_left").await,
        json!({"set_id": group, "seq": 2, "actor_id": actor_id})
    );
    assert_eq!(
        watcher
            .call("presence_unwatch", json!({"set_ids": [group, group]}))
            .await,
        json!({"set_ids": [group]})
    );
    assert!(server.presence.snapshot(&set(group)).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_answer_their_reasons() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut a = Socket::open(&pool, server.addr, "presence_refusals").await;

    // past the per-request bound, repeats included: the input schema's
    // `max_length`, a plain `invalid_params`
    for method in [
        "presence_watch",
        "presence_hold",
        "presence_unwatch",
        "presence_release",
    ] {
        let error = a
            .refused(
                method,
                json!({"set_ids": vec!["ok:g:a"; PRESENCE_SET_IDS_MAX + 1]}),
            )
            .await;
        assert_eq!(error["code"], -32602, "{method}: {error}");
        assert!(error.get("data").is_none(), "{method}: {error}");
        let error = a.refused(method, json!({"set_ids": ["has space"]})).await;
        assert_eq!(error["code"], -32602, "{method}: {error}");
        assert!(error.get("data").is_none(), "{method}: {error}");
    }
    // past the registry's bounds, refused whole
    a.call("presence_watch", json!({"set_ids": ["ok:g:a", "ok:g:b"]}))
        .await;
    let error = a
        .refused("presence_watch", json!({"set_ids": ["ok:g:c", "ok:g:d"]}))
        .await;
    assert_eq!(reason(&error), "presence_watch_limit", "{error}");
    // a socket that watches none of what it holds, so no event precedes an
    // answer
    let mut b = Socket::open(&pool, server.addr, "presence_refusals_b").await;
    b.call("presence_hold", json!({"set_ids": ["ok:g:a", "ok:g:b"]}))
        .await;
    let error = b
        .refused("presence_hold", json!({"set_ids": ["ok:g:c", "ok:g:d"]}))
        .await;
    assert_eq!(reason(&error), "presence_hold_limit", "{error}");
    assert!(server.presence.snapshot(&set("ok:g:c")).is_none());
    // a cap of 0 admits no one new: absent, not refused
    assert_eq!(
        b.call("presence_hold", json!({"set_ids": ["zero:x"]}))
            .await,
        json!({"set_ids": []})
    );
    // a wrong verdict count is a bug: nothing admitted
    let error = b
        .refused("presence_hold", json!({"set_ids": ["short:x"]}))
        .await;
    assert_eq!(error["code"], -32603, "{error}");
    assert!(server.presence.snapshot(&set("short:x")).is_none());
}

/// Under the default admit gate, session-only, a token's socket is refused a
/// watch and a hold, and takes an unwatch and a release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_gate_refuses_a_token_watch_and_hold() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut token = Socket::open_bearer(&pool, server.addr, "presence_token").await;
    for method in ["presence_watch", "presence_hold"] {
        let error = token.refused(method, json!({"set_ids": ["ok:g:a"]})).await;
        assert_eq!(reason(&error), "credential_type_required", "{method}");
    }
    for method in ["presence_unwatch", "presence_release"] {
        assert_eq!(
            token.call(method, json!({"set_ids": ["ok:g:a"]})).await,
            json!({"set_ids": []})
        );
    }
    let mut session = Socket::open(&pool, server.addr, "presence_session").await;
    assert_eq!(
        session
            .call("presence_hold", json!({"set_ids": ["ok:g:a"]}))
            .await,
        json!({"set_ids": ["ok:g:a"]})
    );
}

/// A widened admit gate lets a token's socket watch and hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_widened_gate_admits_a_token_watch_and_hold() {
    let pool = DB.open().await;
    let server = serve(&pool, Some(fuz_auth::CredentialGate::Any)).await;
    let mut token = Socket::open_bearer(&pool, server.addr, "presence_token_widened").await;
    // the hold first, so the watch's own socket hears no join before its answer
    assert_eq!(
        token
            .call("presence_hold", json!({"set_ids": ["ok:g:a"]}))
            .await,
        json!({"set_ids": ["ok:g:a"]})
    );
    let watched = token
        .call("presence_watch", json!({"set_ids": ["ok:g:a"]}))
        .await;
    assert_eq!(watched["snapshots"][0]["set_id"], "ok:g:a", "{watched}");
}

/// A client `cancel` of a batch held in its authorizer admits none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_batch_holds_none() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut a = Socket::open(&pool, server.addr, "presence_cancel").await;
    let id = a
        .send("presence_hold", json!({"set_ids": ["gate:x", "ok:g2:y"]}))
        .await;
    tokio::time::timeout(STEP_TIMEOUT, server.authorize.reached.notified())
        .await
        .expect("the batch reaches its authorizer");
    a.write(&json!({"jsonrpc": "2.0", "method": "cancel", "params": {"request_id": id}}))
        .await;
    a.call("presence_release", json!({"set_ids": ["ok:g:barrier"]}))
        .await;
    server.authorize.release.notify_one();
    let response = a.response(id).await;
    assert_eq!(response["error"]["code"], -32010, "{response}");
    for id in ["gate:x", "ok:g2:y"] {
        assert!(server.presence.snapshot(&set(id)).is_none());
    }
}

/// An eviction landing while a batch's authorizer reads leaves that set out
/// and admits the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_leaves_out_a_set_evicted_mid_authorizer() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut a = Socket::open(&pool, server.addr, "presence_evict_mid").await;
    let id = a
        .send("presence_hold", json!({"set_ids": ["gate:x", "ok:g2:y"]}))
        .await;
    tokio::time::timeout(STEP_TIMEOUT, server.authorize.reached.notified())
        .await
        .expect("the batch reaches its authorizer");
    let evicted = server.presence.evict(
        &PresenceEvictTarget::Scope(RealtimeScope::new("g1")),
        EvictReason::Removed,
    );
    assert_eq!(
        evicted.pending, 2,
        "both marked; only gate:x's verdict names g1"
    );
    server.authorize.release.notify_one();
    let response = a.response(id).await;
    assert_eq!(response["result"], json!({"set_ids": ["ok:g2:y"]}));
}

/// A set the connection held before the read, whose hold ends during it,
/// is left out of the answer, after the connection hears it lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_set_held_before_the_read_and_lost_during_it_is_left_out() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut a = Socket::open(&pool, server.addr, "presence_lost_mid").await;
    let group = "ok:g2:group";
    a.call("presence_hold", json!({"set_ids": [group]})).await;
    let id = a
        .send("presence_hold", json!({"set_ids": [group, "gate:x"]}))
        .await;
    tokio::time::timeout(STEP_TIMEOUT, server.authorize.reached.notified())
        .await
        .expect("the batch reaches its authorizer");
    assert_eq!(server.presence.withdraw(a.actor_id, &set(group)).holds, 1);
    assert_eq!(
        a.heard("presence_hold_lost").await,
        json!({"set_id": group, "actor_id": a.actor_id, "reason": "withdrawn"})
    );
    server.authorize.release.notify_one();
    let response = a.response(id).await;
    assert_eq!(response["result"], json!({"set_ids": ["gate:x"]}));
}

/// A disconnect releases the socket's holds; the set hears its last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_socket_releases_its_holds() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let mut watcher = Socket::open(&pool, server.addr, "presence_close_w").await;
    let mut holder = Socket::open(&pool, server.addr, "presence_close_h").await;
    let group = "ok:g:group";
    watcher
        .call("presence_watch", json!({"set_ids": [group]}))
        .await;
    holder
        .call("presence_hold", json!({"set_ids": [group]}))
        .await;
    watcher.heard("presence_joined").await;
    let actor_id = holder.actor_id;
    drop(holder);
    assert_eq!(
        watcher.heard("presence_left").await,
        json!({"set_id": group, "seq": 2, "actor_id": actor_id})
    );
}

/// A withdrawal tells each connection that lost a hold why, and the set
/// once, and keeps the actor's watch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_is_told_to_each_tab_and_the_set_once() {
    let pool = DB.open().await;
    let server = serve(&pool, None).await;
    let (account_id, actor_id) = seed_account_actor(&pool, "presence_withdraw").await;
    let mut tab1 = Socket::open_as(&pool, server.addr, account_id, actor_id).await;
    let mut tab2 = Socket::open_as(&pool, server.addr, account_id, actor_id).await;
    let group = "ok:g:group";
    tab1.call("presence_hold", json!({"set_ids": [group]}))
        .await;
    assert_eq!(
        tab1.call("presence_watch", json!({"set_ids": [group]}))
            .await,
        json!({"snapshots": [{"set_id": group, "seq": 1, "members": [{"actor_id": actor_id}]}]})
    );
    tab2.call("presence_hold", json!({"set_ids": [group]}))
        .await;
    let withdrawn = server.presence.withdraw(actor_id, &set(group));
    assert_eq!(withdrawn.holds, 2);
    assert_eq!(
        tab1.heard("presence_left").await,
        json!({"set_id": group, "seq": 2, "actor_id": actor_id})
    );
    assert_eq!(
        tab1.heard("presence_hold_lost").await,
        json!({"set_id": group, "actor_id": actor_id, "reason": "withdrawn"})
    );
    assert_eq!(
        tab2.heard("presence_hold_lost").await,
        json!({"set_id": group, "actor_id": actor_id, "reason": "withdrawn"})
    );
    assert_eq!(
        tab1.call("presence_unwatch", json!({"set_ids": [group]}))
            .await,
        json!({"set_ids": [group]}),
        "the watch stayed"
    );
}
