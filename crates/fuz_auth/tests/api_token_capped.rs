//! `create_capped_api_token` — the rows it writes, the closes it queues, and
//! when it mints nothing. The order of its account lock against a concurrent
//! delete, password change or mint is in `credential_mint_race.rs`, through
//! `account_token_create`. Twin of `fuz_app`'s
//! `api_token_queries.capped.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fuz_auth::account_action_specs::DEFAULT_MAX_TOKENS;
use fuz_auth::api_token_queries::{
    CappedApiToken, CreateCappedApiTokenOptions, create_capped_api_token,
    query_api_token_find_for_account, query_create_api_token, query_validate_api_token,
};
use fuz_auth::{
    AuditEmitter, AuditEventType, CollectingAuditPostCommit, ConnectionCloseTarget,
    ConnectionCloser, CredentialType, MAX_TOKEN_SCOPE_BYTES, TokenScope, TokenScopeDocument,
    create_capped_session, generate_api_token, hash_api_token, hash_session_token,
};
use fuz_http::{INTERNAL_ERROR_MESSAGE, JsonrpcError, JsonrpcErrorCode};
use fuz_testing::{
    LogCapture, RecordingConnectionCloser, TestDb, execute_sql, in_tx, refuse_audit_rows,
};
use serde_json::{Value, json};

use crate::common;
use common::{build_audit, fresh_db, seed_account};

const CLIENT_IP: &str = "203.0.113.7";

/// An account with a live session, and what a request's mint on them needs.
struct Minter {
    pool: TestDb,
    audit: Arc<AuditEmitter>,
    recorder: Arc<RecordingConnectionCloser>,
    closer: Arc<dyn ConnectionCloser>,
    post_commit: CollectingAuditPostCommit,
    account_id: uuid::Uuid,
    session_hash: String,
    scope: TokenScopeDocument,
}

impl Minter {
    async fn new() -> Self {
        let pool = fresh_db().await;
        let account_id = seed_account(&pool, "minter", None).await;
        let session_hash = seed_session(&pool, &account_id).await;
        let recorder = Arc::new(RecordingConnectionCloser::default());
        Self {
            audit: build_audit(fuz_db::Pool::clone(&pool)),
            closer: Arc::<RecordingConnectionCloser>::clone(&recorder),
            recorder,
            post_commit: CollectingAuditPostCommit::default(),
            account_id,
            session_hash,
            scope: TokenScopeDocument::full(),
            pool,
        }
    }

    /// An uncapped mint of an eternal full-scope token.
    fn options(&self) -> CreateCappedApiTokenOptions<'_> {
        CreateCappedApiTokenOptions {
            audit: &self.audit,
            post_commit: &self.post_commit,
            connection_closer: &self.closer,
            account_id: self.account_id,
            session_hash: Some(&self.session_hash),
            credential_type: Some(CredentialType::Session),
            client_ip: Some(CLIENT_IP),
            name: "minted",
            scope: &self.scope,
            expires_at: None,
            max_tokens: None,
        }
    }

    /// Mint in a transaction of its own, committed when it succeeds and rolled
    /// back when it errors, leaving the post-commit queue to the caller.
    async fn mint(
        &self,
        options: CreateCappedApiTokenOptions<'_>,
    ) -> Result<Option<CappedApiToken>, JsonrpcError> {
        in_tx!(self.pool, |tx| create_capped_api_token(&tx, options))
    }

    /// Store a token directly, `days_ago` old, and return its id.
    async fn seed_token(&self, days_ago: i32) -> String {
        let client = self.pool.get().await.expect("pool.get");
        let token = generate_api_token();
        query_create_api_token(
            &client,
            &token.id,
            &self.account_id,
            "seeded",
            &token.token_hash,
            &self.scope.to_json().expect("scope json"),
            None,
        )
        .await
        .expect("seed token");
        execute_sql(
            &self.pool,
            "UPDATE api_token SET created_at = NOW() - make_interval(days => $2) WHERE id = $1",
            &[&token.id, &days_ago],
        )
        .await;
        token.id
    }

    /// The account's token ids, sorted.
    async fn token_ids(&self) -> Vec<String> {
        let client = self.pool.get().await.expect("pool.get");
        let rows = query_api_token_find_for_account(&client, &self.account_id)
            .await
            .expect("find tokens");
        sorted(rows.into_iter().map(|row| row.id).collect())
    }

    /// Every audit row, as `event_type`, `outcome`, `account_id`, `ip` and `metadata`.
    async fn audit_rows(&self) -> Vec<Value> {
        let client = self.pool.get().await.expect("pool.get");
        client
            .query(
                "SELECT event_type, outcome, account_id, ip, metadata::text FROM audit_log
                 ORDER BY seq",
                &[],
            )
            .await
            .expect("audit rows")
            .iter()
            .map(|row| {
                let metadata: Option<String> = row.get(4);
                json!({
                    "event_type": row.get::<_, String>(0),
                    "outcome": row.get::<_, String>(1),
                    "account_id": row.get::<_, Option<uuid::Uuid>>(2),
                    "ip": row.get::<_, Option<String>>(3),
                    "metadata": metadata.map_or(Value::Null, |text| {
                        serde_json::from_str(&text).expect("metadata json")
                    }),
                })
            })
            .collect()
    }

    /// Nothing was stored, recorded or queued.
    async fn assert_minted_nothing(&self) {
        assert_eq!(self.token_ids().await, Vec::<String>::new());
        assert_eq!(self.audit_rows().await, Vec::<Value>::new());
        self.post_commit.drain().await;
        assert_eq!(self.recorder.closed(), vec![]);
    }
}

/// Seed a live session of `account_id` and return its id (the token hash).
async fn seed_session(pool: &fuz_db::Pool, account_id: &uuid::Uuid) -> String {
    let client = pool.get().await.expect("pool.get");
    let session = create_capped_session(&client, account_id)
        .await
        .expect("seed session");
    hash_session_token(&session.token).as_str().to_owned()
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[tokio::test]
async fn it_stores_the_hash_of_the_token_it_answers_with_the_scope_and_the_expiry() {
    let minter = Minter::new().await;
    let scope = TokenScopeDocument::methods(["account_verify".to_owned()].into());
    let minted = minter
        .mint(CreateCappedApiTokenOptions {
            scope: &scope,
            // 2099-01-02T03:04:05Z
            expires_at: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(4_071_006_245)),
            ..minter.options()
        })
        .await
        .expect("mint")
        .expect("a live account and session");
    assert_eq!(minted.expires_at.as_deref(), Some("2099-01-02T03:04:05Z"));

    let client = minter.pool.get().await.expect("pool.get");
    let row = query_validate_api_token(&client, &hash_api_token(&minted.token))
        .await
        .expect("validate query")
        .expect("the answered token authenticates");
    assert_eq!(row.id, minted.id);
    assert_eq!(row.account_id, minter.account_id);
    assert!(
        matches!(&row.scope, TokenScope::Methods(methods) if methods.contains("account_verify")),
        "{:?}",
        row.scope
    );
}

#[tokio::test]
async fn no_expiry_mints_an_eternal_token() {
    let minter = Minter::new().await;
    let minted = minter
        .mint(minter.options())
        .await
        .expect("mint")
        .expect("a live account and session");
    assert_eq!(minted.expires_at, None);
    let client = minter.pool.get().await.expect("pool.get");
    let row = query_validate_api_token(&client, &hash_api_token(&minted.token))
        .await
        .expect("validate query")
        .expect("the answered token authenticates");
    assert_eq!(row.expires_in, None);
}

#[tokio::test]
async fn it_writes_one_token_create_audit_row() {
    let minter = Minter::new().await;
    let minted = minter
        .mint(minter.options())
        .await
        .expect("mint")
        .expect("a live account and session");
    assert_eq!(
        minter.audit_rows().await,
        vec![json!({
            "event_type": "token_create",
            "outcome": "success",
            "account_id": minter.account_id,
            "ip": CLIENT_IP,
            "metadata": {
                "token_id": minted.id,
                "name": "minted",
                "credential_type": "session",
            },
        })]
    );
}

/// The mint keeps the newest others and closes the evicted tokens' connections
/// from the post-commit queue, never inline.
#[tokio::test]
async fn past_the_cap_it_evicts_the_oldest_others_and_queues_their_closes() {
    let minter = Minter::new().await;
    let oldest = minter.seed_token(3).await;
    let older = minter.seed_token(2).await;
    let newest = minter.seed_token(1).await;

    let minted = minter
        .mint(CreateCappedApiTokenOptions {
            max_tokens: Some(2),
            ..minter.options()
        })
        .await
        .expect("mint")
        .expect("a live account and session");

    let evicted = sorted(vec![oldest, older]);
    assert_eq!(minter.token_ids().await, sorted(vec![minted.id, newest]));
    assert_eq!(
        minter.recorder.closed(),
        vec![],
        "nothing closes before the drain"
    );

    minter.post_commit.drain().await;
    let mut closed = Vec::new();
    for target in minter.recorder.closed() {
        let ConnectionCloseTarget::Token(token_id) = target else {
            panic!("an eviction closes by token, not {target:?}");
        };
        closed.push(token_id);
    }
    assert_eq!(sorted(closed), evicted);
}

#[tokio::test]
async fn no_cap_evicts_nothing() {
    let minter = Minter::new().await;
    let mut ids = Vec::new();
    for days_ago in 1..=i32::try_from(DEFAULT_MAX_TOKENS).expect("a small cap") {
        ids.push(minter.seed_token(days_ago).await);
    }

    let minted = minter
        .mint(minter.options())
        .await
        .expect("mint")
        .expect("a live account and session");

    ids.push(minted.id);
    assert_eq!(minter.token_ids().await, sorted(ids));
    minter.post_commit.drain().await;
    assert_eq!(minter.recorder.closed(), vec![]);
}

#[tokio::test]
async fn without_a_session_it_mints_nothing() {
    let minter = Minter::new().await;
    let minted = minter
        .mint(CreateCappedApiTokenOptions {
            session_hash: None,
            ..minter.options()
        })
        .await
        .expect("a refusal is no error");
    assert!(minted.is_none(), "{minted:?}");
    minter.assert_minted_nothing().await;
}

#[tokio::test]
async fn on_a_revoked_session_it_mints_nothing() {
    let minter = Minter::new().await;
    execute_sql(
        &minter.pool,
        "DELETE FROM auth_session WHERE id = $1",
        &[&minter.session_hash],
    )
    .await;
    let minted = minter
        .mint(minter.options())
        .await
        .expect("a refusal is no error");
    assert!(minted.is_none(), "{minted:?}");
    minter.assert_minted_nothing().await;
}

#[tokio::test]
async fn on_another_accounts_session_it_mints_nothing() {
    let minter = Minter::new().await;
    let other_id = seed_account(&minter.pool, "other", None).await;
    let other_session = seed_session(&minter.pool, &other_id).await;
    let minted = minter
        .mint(CreateCappedApiTokenOptions {
            session_hash: Some(&other_session),
            ..minter.options()
        })
        .await
        .expect("a refusal is no error");
    assert!(minted.is_none(), "{minted:?}");
    minter.assert_minted_nothing().await;
}

#[tokio::test]
async fn for_a_tombstoned_account_whose_session_stands_it_mints_nothing() {
    let minter = Minter::new().await;
    execute_sql(
        &minter.pool,
        "UPDATE account SET deleted_at = NOW() WHERE id = $1",
        &[&minter.account_id],
    )
    .await;
    let minted = minter
        .mint(minter.options())
        .await
        .expect("a refusal is no error");
    assert!(minted.is_none(), "{minted:?}");
    minter.assert_minted_nothing().await;
}

/// A scope document too large to store fails the mint with an internal error,
/// its cause logged and never on the wire, and stores nothing.
#[tokio::test]
async fn an_oversized_scope_fails_the_mint() {
    let minter = Minter::new().await;
    let scope = TokenScopeDocument::methods(["m".repeat(MAX_TOKEN_SCOPE_BYTES)].into());
    let log = LogCapture::start();
    let error = minter
        .mint(CreateCappedApiTokenOptions {
            scope: &scope,
            ..minter.options()
        })
        .await
        .expect_err("a document past the bound");
    assert_eq!(error.code, JsonrpcErrorCode::InternalError);
    assert_eq!(error.message, INTERNAL_ERROR_MESSAGE);
    assert_eq!(error.data, None);
    let errors = log.at(tracing::Level::ERROR);
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert_eq!(
        errors[0].field("context"),
        Some("token create scope serialize failed"),
        "{errors:#?}"
    );
    minter.assert_minted_nothing().await;
}

/// The audit row is the transaction's, so a refused one fails the mint.
#[tokio::test]
async fn a_refused_audit_row_fails_the_mint() {
    let minter = Minter::new().await;
    refuse_audit_rows(&minter.pool, &[AuditEventType::TokenCreate]).await;
    let result = minter.mint(minter.options()).await;
    assert!(result.is_err(), "{result:?}");
    minter.assert_minted_nothing().await;
}
