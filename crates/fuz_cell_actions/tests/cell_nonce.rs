//! A `cell_create` or `cell_clone` resent with its nonce, when the checks that
//! let the first one through would refuse it now: a repeat is found before any of
//! them, and answered as an ordinary read of the cell. And what every clone is
//! stored as: private.
//!
//! The states no verb makes are set by SQL: a holder row gone, and a cell handed
//! to another owner. Two requests in flight at once are pinned on `PostgreSQL` by
//! `fuz_app`'s cross-backend lock pins. Twin of `fuz_app`'s
//! `src/test/auth/cell_actions.nonce.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::future::BoxFuture;
use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::{AUTH_MIGRATIONS, CredentialType, ROLE_ADMIN, RequestActorContext, RoleRegistry};
use fuz_cell::CELL_MIGRATIONS;
use fuz_cell_actions::{
    CellCreateAuthorize, CellCreateAuthorizeInput, CellCreateVerdict, CellDataValidator,
    CellSpecSetOptions, build_cell_spec_set,
};
use fuz_db::{ActionDb, Pool};
use fuz_fact::{FACT_MIGRATIONS, FactStore, PgFactStore, PutOptions};
use fuz_http::JsonrpcError;
use fuz_testing::{
    RpcResult, TestDb, TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, execute_sql,
    grant_role, perform_as, query_scalar, rpc_refusal, seed_account_actor,
};
use serde_json::{Value, json};
use uuid::Uuid;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_cell_actions",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS, FACT_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

const NONCE: &str = "1a2b3c4d5e6f708192a3b4c5d6e7f809";
const UNUSED_NONCE: &str = "1a2b3c4d5e6f708192a3b4c5d6e7f80a";

/// A creation policy a test can close.
struct Gate(Arc<AtomicBool>);

impl CellCreateAuthorize for Gate {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a CellCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellCreateVerdict, JsonrpcError>> {
        let open = self.0.load(Ordering::SeqCst);
        Box::pin(async move {
            Ok(if open {
                CellCreateVerdict::Allow
            } else {
                CellCreateVerdict::Deny
            })
        })
    }
}

#[derive(Clone, Copy)]
struct Person {
    account: Uuid,
    actor: Uuid,
}

/// The cell verbs, with a create gate and a validator a test can close.
struct Fixture {
    pool: TestDb,
    options: PerformActionOptions,
    create_open: Arc<AtomicBool>,
    data_valid: Arc<AtomicBool>,
    maker: Person,
    other: Person,
}

impl Fixture {
    async fn new() -> Self {
        let pool = DB.open().await;
        let create_open = Arc::new(AtomicBool::new(true));
        let data_valid = Arc::new(AtomicBool::new(true));
        let valid = Arc::clone(&data_valid);
        let validator: CellDataValidator = Arc::new(move |_kind, _data| {
            if valid.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(fuz_http::invalid_params("closed", Some("data_closed")))
            }
        });
        let options = dispatch_options(
            &pool,
            build_cell_spec_set(CellSpecSetOptions {
                validator: Some(validator),
                create_authorizer: Some(Arc::new(Gate(Arc::clone(&create_open)))),
                ..CellSpecSetOptions::new(
                    Arc::new(RoleRegistry::new(vec![]).expect("valid registry")),
                    None,
                )
            }),
        );
        let maker = person(&pool, "nonce_maker").await;
        let other = person(&pool, "nonce_other").await;
        Self {
            pool,
            options,
            create_open,
            data_valid,
            maker,
            other,
        }
    }

    async fn call(&self, method: &str, params: &Value, who: Person) -> RpcResult {
        perform_as(
            &self.options,
            method,
            params.clone(),
            who.account,
            CredentialType::Session,
        )
        .await
    }

    /// `params` sent with `nonce`.
    async fn send(&self, method: &str, params: &Value, nonce: &str, who: Person) -> RpcResult {
        let mut params = params.clone();
        params["nonce"] = json!(nonce);
        self.call(method, &params, who).await
    }

    async fn sql(
        &self,
        sql: &str,
        params: &[&(dyn deadpool_postgres::tokio_postgres::types::ToSql + Sync)],
    ) {
        execute_sql(&self.pool, sql, params).await;
    }

    /// The rows of `cell` and of `audit_log`.
    async fn written(&self) -> (i64, i64) {
        (
            query_scalar(&self.pool, "SELECT count(*) FROM cell", &[]).await,
            query_scalar(&self.pool, "SELECT count(*) FROM audit_log", &[]).await,
        )
    }

    /// Put `bytes` as the maker, who then holds the fact.
    async fn held_fact(&self) -> String {
        PgFactStore::new(self.pool.clone())
            .put(
                b"held",
                PutOptions {
                    content_type: None,
                    refs: None,
                    holder: Some(self.maker.actor),
                },
            )
            .await
            .expect("put fact")
            .to_prefixed()
    }

    /// A gate has closed: a new nonce is refused with `reason`, and the first
    /// request's is answered `cell`, with nothing written by either.
    async fn assert_repeat_passes(&self, method: &str, params: &Value, cell: &Value, reason: &str) {
        let before = self.written().await;
        let fresh = self.send(method, params, UNUSED_NONCE, self.maker).await;
        assert_eq!(refused(&fresh).1, reason);
        let repeat = self.send(method, params, NONCE, self.maker).await;
        assert_eq!(&repeated(repeat), cell, "{reason}");
        assert_eq!(self.written().await, before, "{reason}: nothing written");
    }
}

async fn person(pool: &Pool, username: &str) -> Person {
    let (account, actor) = seed_account_actor(pool, username).await;
    Person { account, actor }
}

#[track_caller]
fn made(result: RpcResult) -> Value {
    let mut output = assert_rpc_ok(result);
    assert_eq!(output["created"], json!(true));
    output["cell"].take()
}

#[track_caller]
fn repeated(result: RpcResult) -> Value {
    let mut output = assert_rpc_ok(result);
    assert_eq!(output["created"], json!(false));
    output["cell"].take()
}

#[track_caller]
fn refused(result: &RpcResult) -> (u16, String) {
    let (status, reason) = rpc_refusal(result);
    (status.as_u16(), reason.unwrap_or("").to_owned())
}

fn id_of(cell: &Value) -> Uuid {
    cell["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test]
async fn a_create_is_answered_after_each_gate_that_let_it_through_closed() {
    let f = Fixture::new().await;
    let held = f.held_fact().await;
    let public = json!({"data": {}, "visibility": "public"});
    let parent = made(f.call("cell_create", &public, f.other).await);
    let mut under = public.clone();
    under["parent_id"] = parent["id"].clone();
    let middle = made(f.call("cell_create", &under, f.maker).await);
    let input = json!({"data": {"cover": held}, "parent_id": middle["id"]});
    let cell = made(f.send("cell_create", &input, NONCE, f.maker).await);
    assert_eq!(cell["root_id"], parent["id"]);

    // the last gate first, so that each closed is the one that refuses
    f.sql(
        "DELETE FROM fact_holder WHERE actor_id = $1",
        &[&f.maker.actor],
    )
    .await;
    f.assert_repeat_passes("cell_create", &input, &cell, "cell_ref_not_held")
        .await;
    f.create_open.store(false, Ordering::SeqCst);
    f.assert_repeat_passes("cell_create", &input, &cell, "cell_create_forbidden")
        .await;
    f.sql(
        "UPDATE cell SET deleted_at = now() WHERE id = $1",
        &[&id_of(&parent)],
    )
    .await;
    f.assert_repeat_passes("cell_create", &input, &cell, "cell_not_found")
        .await;
    f.sql(
        "UPDATE cell SET visibility = 'private', created_by = $2 WHERE id = $1",
        &[&id_of(&middle), &f.other.actor],
    )
    .await;
    f.assert_repeat_passes("cell_create", &input, &cell, "cell_not_found")
        .await;
    f.data_valid.store(false, Ordering::SeqCst);
    f.assert_repeat_passes("cell_create", &input, &cell, "data_closed")
        .await;
}

#[tokio::test]
async fn a_create_at_a_path_is_answered_to_an_admin_who_no_longer_is_one() {
    let f = Fixture::new().await;
    let admin = person(&f.pool, "nonce_admin").await;
    grant_role(&f.pool, admin.actor, ROLE_ADMIN).await;
    let input = json!({"data": {}, "path": "nonce/admin"});
    let cell = made(f.send("cell_create", &input, NONCE, admin).await);
    // its own path is taken by now, and no reason to refuse it
    assert_eq!(
        repeated(f.send("cell_create", &input, NONCE, admin).await),
        cell
    );
    f.sql(
        "UPDATE role_grant SET revoked_at = now() WHERE actor_id = $1",
        &[&admin.actor],
    )
    .await;
    let fresh = f.send("cell_create", &input, UNUSED_NONCE, admin).await;
    assert_eq!(refused(&fresh), (403, "cell_path_admin_only".to_owned()));
    let repeat = repeated(f.send("cell_create", &input, NONCE, admin).await);
    assert_eq!(repeat["id"], cell["id"]);
}

#[tokio::test]
async fn a_clone_is_answered_after_each_gate_that_let_it_through_closed() {
    let f = Fixture::new().await;
    let held = f.held_fact().await;
    let public = json!({"data": {}, "visibility": "public"});
    let source = made(f.call("cell_create", &public, f.other).await);
    let input = json!({"original_id": source["id"], "with_data_patch": {"cover": held}});
    let cell = made(f.send("cell_clone", &input, NONCE, f.maker).await);

    f.sql(
        "DELETE FROM fact_holder WHERE actor_id = $1",
        &[&f.maker.actor],
    )
    .await;
    f.assert_repeat_passes("cell_clone", &input, &cell, "cell_ref_not_held")
        .await;
    f.create_open.store(false, Ordering::SeqCst);
    f.assert_repeat_passes("cell_clone", &input, &cell, "cell_create_forbidden")
        .await;
    f.data_valid.store(false, Ordering::SeqCst);
    f.assert_repeat_passes("cell_clone", &input, &cell, "data_closed")
        .await;
    f.sql(
        "UPDATE cell SET visibility = 'private' WHERE id = $1",
        &[&id_of(&source)],
    )
    .await;
    f.assert_repeat_passes("cell_clone", &input, &cell, "cell_not_found")
        .await;
}

#[tokio::test]
async fn a_cell_handed_to_another_owner_is_answered_at_its_makers_level_or_is_spent() {
    let f = Fixture::new().await;
    let public = json!({"data": {}, "visibility": "public"});
    let source = made(f.call("cell_create", &public, f.other).await);
    for (method, input) in [
        ("cell_create", json!({"data": {}})),
        ("cell_clone", json!({"original_id": source["id"]})),
    ] {
        let cell = made(f.send(method, &input, NONCE, f.maker).await);
        let hand_over = "UPDATE cell SET created_by = $2, updated_by = $2, visibility = $3
             WHERE id = $1";
        f.sql(hand_over, &[&id_of(&cell), &f.other.actor, &"public"])
            .await;
        let mut expected = cell.clone();
        expected["created_by"] = json!(f.other.actor);
        expected["visibility"] = json!("public");
        // a viewer isn't told who edited it or how often it is shared
        expected["updated_by"] = Value::Null;
        expected["grant_count"] = Value::Null;
        let repeat = f.send(method, &input, NONCE, f.maker).await;
        assert_eq!(repeated(repeat), expected, "{method}");

        f.sql(hand_over, &[&id_of(&cell), &f.other.actor, &"private"])
            .await;
        let hidden = f.send(method, &input, NONCE, f.maker).await;
        assert_eq!(refused(&hidden), (409, "cell_nonce_spent".to_owned()));
        f.sql(
            "UPDATE cell SET created_by = $2, deleted_at = now() WHERE id = $1",
            &[&id_of(&cell), &f.maker.actor],
        )
        .await;
        let deleted = f.send(method, &input, NONCE, f.maker).await;
        // the refusal doesn't say which of the two it is
        match (&hidden, &deleted) {
            (Err(hidden), Err(deleted)) => assert_eq!(
                serde_json::to_value(hidden).unwrap(),
                serde_json::to_value(deleted).unwrap(),
                "{method}"
            ),
            _ => panic!("{method}: a spent nonce was answered"),
        }
    }
}

#[tokio::test]
async fn every_cell_a_clone_writes_is_private() {
    let f = Fixture::new().await;
    let public = json!({"data": {}, "visibility": "public"});
    let list = made(f.call("cell_create", &public, f.other).await);
    let item = made(f.call("cell_create", &public, f.other).await);
    assert_rpc_ok(
        f.call(
            "cell_item_insert",
            &json!({"list_id": list["id"], "position": "a", "item_id": item["id"]}),
            f.other,
        )
        .await,
    );
    let admin = person(&f.pool, "nonce_admin").await;
    grant_role(&f.pool, admin.actor, ROLE_ADMIN).await;
    // the source's own owner and a global admin get no other default
    for (who, public_cells) in [(f.maker, 0_i64), (f.other, 2), (admin, 0)] {
        for (deep, copies) in [(false, 1_i64), (true, 3)] {
            let clone = made(
                f.call(
                    "cell_clone",
                    &json!({"original_id": list["id"], "deep": deep}),
                    who,
                )
                .await,
            );
            assert_eq!(clone["visibility"], json!("private"), "deep: {deep}");
            for (visibility, expected) in [("private", copies), ("public", public_cells)] {
                let found: i64 = query_scalar(
                    &f.pool,
                    "SELECT count(*) FROM cell WHERE created_by = $1 AND visibility = $2",
                    &[&who.actor, &visibility],
                )
                .await;
                assert_eq!(found, expected, "{visibility}, deep: {deep}");
            }
        }
    }
}
