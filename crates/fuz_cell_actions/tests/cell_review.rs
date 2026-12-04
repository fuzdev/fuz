//! Dispatcher-driven tests for review: content revisions, decisions as
//! records, and reviewed edits staged as proposals.
//!
//! - **`revision` counts applied content writes.** A `cell_update` carrying
//!   `data` or `path`, a field set or a removing field delete on the cell,
//!   and an item insert, move, or removing delete under it each bump it by
//!   one; a visibility-only update, a review decision, a policy write, a
//!   grant, a no-op delete, and a soft delete don't. A create is born at 0.
//! - **A decision names the revision reviewed and is recorded.** `cell_review`
//!   past `expected_revision` is `409 cell_review_stale` for an admission and
//!   a rejection alike, after `cell_not_pending`; at it, a
//!   `cell_review_decision` row with its trimmed reason, answered and named
//!   on the audit row.
//! - **An edit on an admitted cell that needs review is staged.** A gated
//!   author's write (or one under a refusing verdict) opens or amends their
//!   proposal and leaves the live cell untouched; the root's manager, a
//!   global admin, and an ungated verdict write directly, as do writes on a
//!   pending or rejected cell. The authorizer is asked with `op: Edit`.
//! - **A proposal is reviewed as a whole.** Every op kind stages and an
//!   admission replays them with one revision bump; an amended proposal is
//!   `cell_proposal_stale`, a moved cell `cell_proposal_base_stale`; a
//!   failing op rolls everything back (`cell_proposal_conflict`, its index);
//!   a rejection leaves the cell; the author withdraws; one open proposal per
//!   author; the ops cap; the review-outcome seam.
//! - **Who sees what.** A proposal is its author's and its root reviewers';
//!   `cell_review_list` names reviewers to reviewers alone.
//! - **An editor grant admits pending, a viewer grant doesn't; review never
//!   touches visibility.** The cascade of a purge to the review record.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::{
    AUTH_MIGRATIONS, AccountRow, CredentialType, ROLE_ADMIN, RequestActorContext, RoleRegistry,
};
use fuz_cell::cell_queries::query_cell_create;
use fuz_cell::{
    CELL_MIGRATIONS, CELL_PROPOSAL_OPS_MAX, CellReviewState, CellReviewVerdict, CellVisibility,
    cell_review_outcome,
};
use fuz_cell_actions::{
    CellContributionAuthorize, CellContributionAuthorizeInput, CellContributionOp,
    CellContributionVerdict, CellReviewOutcomeInput, CellSpecSetOptions, build_cell_spec_set,
};
use fuz_db::{ActionDb, Pool};
use fuz_http::JsonrpcError;
use fuz_testing::{
    TestDb, TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, grant_role, perform_as,
    rpc_refusal, seed_account_actor,
};
use serde_json::{Value, json};
use uuid::Uuid;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "cell_review",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// One authorizer call, as recorded.
#[derive(Debug, Clone, PartialEq)]
struct Asked {
    op: CellContributionOp,
    kind: Option<String>,
    parent_id: Option<Uuid>,
    parent_kind: Option<String>,
    root_id: Option<Uuid>,
    root_policy: Option<Value>,
    data: Value,
}

/// The directory model's policy, answered for creates and edits alike: a
/// global admin and a root creation are admitted unreviewed; a contribution
/// reads `root_policy[kind]` — missing or `{"deny": true}` denies, else
/// `review_required` (default false) decides. Records every call.
///
/// `quorum` overrides the review outcome: past `1`, a target is admitted
/// only once that many distinct reviewer **accounts** have admitted it since
/// its latest rejection — each decision's actor resolved to its account
/// through the request's `db`, so one account's two actors are one reviewer.
#[derive(Default)]
struct PolicyAuthorize {
    asked: Mutex<Vec<Asked>>,
    quorum: usize,
}

impl PolicyAuthorize {
    fn take(&self) -> Vec<Asked> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

impl CellContributionAuthorize for PolicyAuthorize {
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        input: &'a CellContributionAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>> {
        self.asked.lock().unwrap().push(Asked {
            op: input.op,
            kind: input.kind.clone(),
            parent_id: input.parent_id,
            parent_kind: input.parent_kind.clone(),
            root_id: input.root_id,
            root_policy: input.root_policy.clone(),
            data: input.data.clone(),
        });
        let verdict = if auth.has_scoped_role(ROLE_ADMIN, None) || input.root_id.is_none() {
            CellContributionVerdict::Allow {
                review_required: false,
            }
        } else {
            let rule = input
                .root_policy
                .as_ref()
                .and_then(|p| p.get(input.kind.as_deref().unwrap_or_default()));
            match rule {
                Some(rule) if rule.get("deny") != Some(&json!(true)) => {
                    CellContributionVerdict::Allow {
                        review_required: rule
                            .get("review_required")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    }
                }
                _ => CellContributionVerdict::Deny,
            }
        };
        Box::pin(async move { Ok(verdict) })
    }

    fn validate_policy(&self, _policy: &Value) -> Result<(), JsonrpcError> {
        Ok(())
    }

    fn review_outcome<'a>(
        &'a self,
        input: &'a CellReviewOutcomeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellReviewState, JsonrpcError>> {
        Box::pin(async move {
            if self.quorum <= 1 {
                return Ok(cell_review_outcome(&input.decisions));
            }
            if input.decisions.last().map(|d| d.verdict) == Some(CellReviewVerdict::Reject) {
                return Ok(CellReviewState::Rejected);
            }
            let since_reject = input
                .decisions
                .iter()
                .rposition(|d| d.verdict == CellReviewVerdict::Reject)
                .map_or(0, |i| i + 1);
            let actors: Vec<Uuid> = input.decisions[since_reject..]
                .iter()
                .map(|d| d.decided_by)
                .collect();
            let row = db
                .query_opt(
                    "SELECT count(DISTINCT account_id)::int8 FROM actor WHERE id = ANY($1)",
                    &[&actors],
                )
                .await
                .map_err(|e| fuz_http::internal_error_with_source("quorum read", &e))?
                .expect("a count row");
            let accounts: i64 = row.get(0);
            Ok(if accounts >= i64::try_from(self.quorum).unwrap() {
                CellReviewState::Admitted
            } else {
                CellReviewState::Pending
            })
        })
    }
}

/// Posts are gated, reactions aren't, notes are refused.
fn forum_policy() -> Value {
    json!({
        "post": {"review_required": true},
        "reaction": {"review_required": false},
        "note": {"deny": true},
    })
}

struct World {
    pool: TestDb,
    options: PerformActionOptions,
    authorizer: Arc<PolicyAuthorize>,
    root: Uuid,
    root_owner: AccountRow,
    root_owner_actor: Uuid,
    author: AccountRow,
    author_actor: Uuid,
    admin: AccountRow,
    stranger: AccountRow,
}

async fn seed(pool: &Pool, username: &str) -> (AccountRow, Uuid) {
    let (account_id, actor_id) = seed_account_actor(pool, username).await;
    (
        AccountRow {
            id: account_id,
            username: username.to_owned(),
        },
        actor_id,
    )
}

/// A public forum root under [`forum_policy`], its owner, an author, a global
/// admin, and a stranger.
async fn world() -> World {
    world_with_quorum(1).await
}

/// [`world`] whose review outcome needs `quorum` distinct admitters.
async fn world_with_quorum(quorum: usize) -> World {
    let pool = DB.open().await;
    let authorizer = Arc::new(PolicyAuthorize {
        quorum,
        ..Default::default()
    });
    let contribution: Arc<dyn CellContributionAuthorize> =
        Arc::<PolicyAuthorize>::clone(&authorizer);
    let options = dispatch_options(
        &pool,
        build_cell_spec_set(CellSpecSetOptions::new(
            Arc::new(RoleRegistry::default()),
            Some(contribution),
        )),
    );
    let (root_owner, root_owner_actor) = seed(&pool, "root_owner").await;
    let (author, author_actor) = seed(&pool, "author").await;
    let (admin, admin_actor) = seed(&pool, "admin").await;
    grant_role(&pool, admin_actor, ROLE_ADMIN).await;
    let (stranger, _) = seed(&pool, "stranger").await;
    let root = {
        let client = pool.get().await.unwrap();
        query_cell_create(
            &client,
            &json!({"label": "forum"}),
            Some("forum"),
            Some(CellVisibility::Public),
            None,
            None,
            None,
            None,
            Some(&forum_policy()),
            Some(root_owner_actor),
        )
        .await
        .expect("seed root")
        .id
    };
    World {
        pool,
        options,
        authorizer,
        root,
        root_owner,
        root_owner_actor,
        author,
        author_actor,
        admin,
        stranger,
    }
}

impl World {
    async fn run(
        &self,
        method: &str,
        params: Value,
        account: &AccountRow,
    ) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
        perform_as(
            &self.options,
            method,
            params,
            account.id,
            CredentialType::Session,
        )
        .await
    }

    async fn ok(&self, method: &str, params: Value, account: &AccountRow) -> Value {
        assert_rpc_ok(self.run(method, params, account).await)
    }

    /// The author's contribution of `kind` under the root.
    async fn contribute(&self, kind: &str, visibility: &str) -> Uuid {
        let created = self
            .ok(
                "cell_create",
                json!({"kind": kind, "data": {"label": kind}, "parent_id": self.root,
                       "visibility": visibility}),
                &self.author,
            )
            .await;
        created["cell"]["id"].as_str().unwrap().parse().unwrap()
    }

    /// The author's post, admitted by the root owner at revision 0.
    async fn admitted_post(&self) -> Uuid {
        let post = self.contribute("post", "public").await;
        assert_rpc_ok(self.review(post, "admit", 0, &self.root_owner).await);
        post
    }

    /// A loose (unparented, unreviewed) public cell of the author's own.
    async fn loose(&self, label: &str) -> Uuid {
        let created = self
            .ok(
                "cell_create",
                json!({"data": {"label": label}, "visibility": "public"}),
                &self.author,
            )
            .await;
        created["cell"]["id"].as_str().unwrap().parse().unwrap()
    }

    async fn review(
        &self,
        cell: Uuid,
        verdict: &str,
        expected_revision: i64,
        account: &AccountRow,
    ) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
        self.run(
            "cell_review",
            json!({"cell_id": cell, "verdict": verdict, "expected_revision": expected_revision}),
            account,
        )
        .await
    }

    async fn review_proposal(
        &self,
        proposal: Uuid,
        verdict: &str,
        expected_revision: i64,
        account: &AccountRow,
    ) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
        self.run(
            "cell_proposal_review",
            json!({"proposal_id": proposal, "verdict": verdict,
                   "expected_revision": expected_revision}),
            account,
        )
        .await
    }

    /// `(revision, review_state, visibility, data)` off the row, an
    /// unreviewed cell's `review_state` read as `"unreviewed"`.
    async fn state(&self, cell: Uuid) -> (i32, String, String, Value) {
        let row = self
            .pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT revision, COALESCE(review_state, 'unreviewed'), visibility::text,
                        data::text
                 FROM cell WHERE id = $1",
                &[&cell],
            )
            .await
            .unwrap();
        (
            row.get(0),
            row.get(1),
            row.get(2),
            serde_json::from_str(&row.get::<_, String>(3)).unwrap(),
        )
    }

    /// The cell's fields `(name, target)` and items `(position, child)`,
    /// ordered.
    async fn relations(&self, cell: Uuid) -> (Vec<(String, Uuid)>, Vec<(String, Uuid)>) {
        let client = self.pool.get().await.unwrap();
        let fields = client
            .query(
                "SELECT name, target_id FROM cell_field WHERE source_id = $1 ORDER BY name",
                &[&cell],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        let items = client
            .query(
                "SELECT position, child_id FROM cell_item WHERE parent_id = $1 ORDER BY position",
                &[&cell],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        (fields, items)
    }

    /// The count of rows in `table` (`cell_proposal` / `cell_review_decision`).
    async fn count(&self, table: &str) -> i64 {
        self.pool
            .get()
            .await
            .unwrap()
            .query_one(&format!("SELECT COUNT(*)::bigint FROM {table}"), &[])
            .await
            .unwrap()
            .get(0)
    }

    /// The metadata of every audit row of `event_type`, oldest first.
    async fn audit_metadata(&self, event_type: &str) -> Vec<Value> {
        self.pool
            .get()
            .await
            .unwrap()
            .query(
                "SELECT metadata::text FROM audit_log WHERE event_type = $1 ORDER BY seq",
                &[&event_type],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| serde_json::from_str(&row.get::<_, String>(0)).unwrap())
            .collect()
    }
}

#[track_caller]
fn refusal(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> (u16, String) {
    let (status, reason) = rpc_refusal(result);
    (status.as_u16(), reason.unwrap_or("").to_owned())
}

/// The `id` of a JSON row, as a [`Uuid`].
fn id_of(value: &Value) -> Uuid {
    value["id"].as_str().unwrap().parse().unwrap()
}

/// Each applied content write bumps `revision` by one; the writes that
/// aren't content bump nothing.
#[tokio::test]
async fn revision_bumps_on_content_writes_only() {
    let w = world().await;
    // a reaction is admitted at birth and ungated, so its writes are direct
    let post = w.contribute("reaction", "public").await;
    let other = w.contribute("reaction", "public").await;
    assert_eq!(w.state(post).await.0, 0, "born at 0");

    let mut expected = 0;
    let mut check = async |label: &str, bumps: bool| {
        if bumps {
            expected += 1;
        }
        assert_eq!(w.state(post).await.0, expected, "{label}");
    };

    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "x"}}),
        &w.author,
    )
    .await;
    check("update data", true).await;
    w.ok(
        "cell_update",
        json!({"cell_id": post, "visibility": "private"}),
        &w.author,
    )
    .await;
    check("update visibility only", false).await;
    w.ok("cell_update", json!({"cell_id": post}), &w.author)
        .await;
    check("empty update", false).await;
    w.ok(
        "cell_update",
        json!({"cell_id": post, "path": "/p"}),
        &w.admin,
    )
    .await;
    check("update path", true).await;
    w.ok(
        "cell_field_set",
        json!({"source_id": post, "name": "link", "target_id": other}),
        &w.author,
    )
    .await;
    check("field set", true).await;
    w.ok(
        "cell_field_delete",
        json!({"source_id": post, "name": "link"}),
        &w.author,
    )
    .await;
    check("field delete", true).await;
    w.ok(
        "cell_field_delete",
        json!({"source_id": post, "name": "link"}),
        &w.author,
    )
    .await;
    check("field delete of nothing", false).await;
    w.ok(
        "cell_item_insert",
        json!({"parent_id": post, "child_id": other, "position": "a0"}),
        &w.author,
    )
    .await;
    check("item insert", true).await;
    assert_eq!(
        w.state(other).await.0,
        0,
        "the child's revision is not the parent's"
    );
    w.ok(
        "cell_item_move",
        json!({"parent_id": post, "position": "a0", "new_position": "a1"}),
        &w.author,
    )
    .await;
    check("item move", true).await;
    w.ok(
        "cell_item_delete",
        json!({"parent_id": post, "position": "a1"}),
        &w.author,
    )
    .await;
    check("item delete", true).await;
    w.ok(
        "cell_item_delete",
        json!({"parent_id": post, "position": "a1"}),
        &w.author,
    )
    .await;
    check("item delete of nothing", false).await;
    w.ok(
        "cell_grant_create",
        json!({"cell_id": post, "level": "viewer",
               "principal": {"kind": "actor", "actor_id": w.root_owner_actor}}),
        &w.author,
    )
    .await;
    check("grant", false).await;
    let rev = i64::from(w.state(post).await.0);
    assert_rpc_ok(w.review(post, "reject", rev, &w.root_owner).await);
    check("review decision", false).await;
    w.ok("cell_delete", json!({"cell_id": post}), &w.author)
        .await;
    check("soft delete", false).await;

    let root_revision = w.state(w.root).await.0;
    w.ok(
        "cell_policy_set",
        json!({"cell_id": w.root, "policy": forum_policy()}),
        &w.root_owner,
    )
    .await;
    assert_eq!(w.state(w.root).await.0, root_revision, "policy set");
}

/// A decision past `expected_revision` is 409 `cell_review_stale`, for an
/// admission and a rejection; `cell_not_pending` answers first; at the
/// revision, the decision is recorded with its trimmed reason, answered, and
/// named on the audit row.
#[tokio::test]
async fn a_stale_decision_is_refused_and_a_fresh_one_is_recorded() {
    let w = world().await;
    let stale = (409, "cell_review_stale".to_owned());
    let post = w.contribute("post", "public").await;
    assert_eq!(w.state(post).await.0, 0);
    // a pending cell's edit is direct
    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "v1"}}),
        &w.author,
    )
    .await;
    assert_eq!(w.state(post).await.0, 1);

    for verdict in ["admit", "reject"] {
        let refused = w.review(post, verdict, 0, &w.root_owner).await;
        assert_eq!(refusal(&refused), stale, "{verdict}");
        let refused = w.review(post, verdict, 2, &w.root_owner).await;
        assert_eq!(refusal(&refused), stale, "{verdict} ahead");
    }
    assert_eq!(w.state(post).await.1, "pending");
    assert!(w.audit_metadata("cell_review").await.is_empty());
    assert_eq!(w.count("cell_review_decision").await, 0);

    let decided = w
        .ok(
            "cell_review",
            json!({"cell_id": post, "verdict": "admit", "expected_revision": 1,
                   "reason": "  on topic \n"}),
            &w.root_owner,
        )
        .await;
    assert_eq!(decided["cell"]["revision"], json!(1));
    assert_eq!(decided["cell"]["review_state"], json!("admitted"));
    assert!(
        decided.get("decision").is_none(),
        "the answer is the cell alone"
    );
    let decisions = w
        .ok("cell_review_list", json!({"cell_id": post}), &w.root_owner)
        .await;
    let decision = &decisions["decisions"][0];
    assert_eq!(decision["cell_id"], json!(post));
    assert_eq!(decision["proposal_id"], Value::Null);
    assert_eq!(decision["decided_by"], json!(w.root_owner_actor));
    assert_eq!(decision["verdict"], json!("admit"));
    assert_eq!(decision["reason"], json!("on topic"));
    assert_eq!(decision["decided_revision"], json!(1));
    assert_eq!(
        w.audit_metadata("cell_review").await,
        vec![json!({
            "cell_id": post,
            "root_id": w.root,
            "verdict": "admit",
            "review_state": "admitted",
            "revision": 1,
            "decision_id": decision["id"],
        })]
    );

    // the transition rule answers before the revision
    let again = w.review(post, "admit", 0, &w.root_owner).await;
    assert_eq!(refusal(&again), (400, "cell_not_pending".to_owned()));

    // a takedown at a stale revision, then at the current one; an empty
    // reason is recorded as none
    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "v2"}}),
        &w.admin,
    )
    .await;
    assert_eq!(w.state(post).await.0, 2);
    let refused = w.review(post, "reject", 1, &w.root_owner).await;
    assert_eq!(refusal(&refused), stale, "takedown");
    let taken_down = w
        .ok(
            "cell_review",
            json!({"cell_id": post, "verdict": "reject", "expected_revision": 2,
                   "reason": "   "}),
            &w.root_owner,
        )
        .await;
    assert_eq!(taken_down["cell"]["review_state"], json!("rejected"));
    let decisions = w
        .ok("cell_review_list", json!({"cell_id": post}), &w.root_owner)
        .await;
    assert_eq!(decisions["decisions"][0]["reason"], Value::Null);
    assert_eq!(w.count("cell_review_decision").await, 2);

    // a reason past the bound is the schema's invalid params, ahead of the mask
    let long = "x".repeat(2001);
    let refused = w
        .run(
            "cell_review",
            json!({"cell_id": Uuid::nil(), "verdict": "reject", "expected_revision": 0,
                   "reason": long}),
            &w.root_owner,
        )
        .await;
    assert_eq!(refusal(&refused), (400, String::new()));
}

/// An edit on an admitted cell by an author whose create would be gated is
/// staged: the verb answers the proposal, the live cell keeps its data,
/// revision and marker, the audit row names the proposal, and the authorizer
/// is asked with `op: Edit` over the cell's kind, parent, root policy, and
/// the data as the edit leaves it. A second edit amends the same proposal.
#[tokio::test]
async fn a_gated_authors_edit_is_staged() {
    let w = world().await;
    let post = w.admitted_post().await;
    w.authorizer.take();

    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "edited"}}),
            &w.author,
        )
        .await;
    assert_eq!(
        staged["cell"]["data"],
        json!({"label": "post"}),
        "live data"
    );
    let proposal = &staged["proposal"];
    assert_eq!(proposal["cell_id"], json!(post));
    assert_eq!(proposal["root_id"], json!(w.root));
    assert_eq!(proposal["created_by"], json!(w.author_actor));
    assert_eq!(proposal["base_revision"], json!(0));
    assert_eq!(proposal["revision"], json!(0));
    assert_eq!(proposal["state"], json!("open"));
    assert_eq!(
        proposal["ops"],
        json!([{"op": "cell_update", "input": {"data": {"label": "edited"}}}])
    );
    assert_eq!(
        w.state(post).await,
        (
            0,
            "admitted".into(),
            "public".into(),
            json!({"label": "post"})
        ),
        "the live cell is untouched"
    );
    assert_eq!(
        w.authorizer.take(),
        vec![Asked {
            op: CellContributionOp::Edit,
            kind: Some("post".to_owned()),
            parent_id: Some(w.root),
            parent_kind: Some("forum".to_owned()),
            root_id: Some(w.root),
            root_policy: Some(forum_policy()),
            data: json!({"label": "edited"}),
        }]
    );
    let audits = w.audit_metadata("cell_update").await;
    assert_eq!(audits.last().unwrap()["proposal_id"], proposal["id"]);
    // the audience still reads the admitted content
    let read = w.ok("cell_get", json!({"id": post}), &w.stranger).await;
    assert_eq!(read["cell"]["data"], json!({"label": "post"}));

    // a second staged write amends the one proposal
    let amended = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "again"}, "visibility": "private"}),
            &w.author,
        )
        .await;
    assert_eq!(amended["proposal"]["id"], proposal["id"]);
    assert_eq!(amended["proposal"]["revision"], json!(1));
    assert_eq!(amended["proposal"]["ops"].as_array().unwrap().len(), 2);
    // the visibility change is not content: it applied at once
    assert_eq!(amended["cell"]["visibility"], json!("private"));
    assert_eq!(w.state(post).await.0, 0, "no revision moved");
    assert_eq!(w.count("cell_proposal").await, 1);
}

/// The root's manager, a global admin, and an ungated verdict write an
/// admitted cell directly; neither of the first two asks the authorizer.
#[tokio::test]
async fn managers_admins_and_ungated_edits_are_direct() {
    let w = world().await;
    let post = w.admitted_post().await;
    // the root owner edits through an editor grant the author gave
    w.ok(
        "cell_grant_create",
        json!({"cell_id": post, "level": "editor",
               "principal": {"kind": "actor", "actor_id": w.root_owner_actor}}),
        &w.author,
    )
    .await;
    w.authorizer.take();

    let by_manager = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "by root owner"}}),
            &w.root_owner,
        )
        .await;
    assert!(by_manager.get("proposal").is_none(), "root manager");
    assert_eq!(w.state(post).await.0, 1);
    w.ok(
        "cell_item_insert",
        json!({"parent_id": post, "child_id": w.root, "position": "a0"}),
        &w.admin,
    )
    .await;
    assert_eq!(w.state(post).await.0, 2, "admin");
    assert!(
        w.authorizer.take().is_empty(),
        "neither asks the authorizer"
    );

    let reaction = w.contribute("reaction", "public").await;
    let by_author = w
        .ok(
            "cell_update",
            json!({"cell_id": reaction, "data": {"label": "edited"}}),
            &w.author,
        )
        .await;
    assert!(by_author.get("proposal").is_none(), "ungated verdict");
    assert_eq!(
        w.state(reaction).await,
        (
            1,
            "admitted".into(),
            "public".into(),
            json!({"label": "edited"})
        )
    );
    assert_eq!(w.count("cell_proposal").await, 0);
}

/// A refusing verdict on an edit stages it (fail closed) — the edit itself is
/// still `can_edit_cell`'s to admit.
#[tokio::test]
async fn a_refusing_verdict_stages() {
    let w = world().await;
    let reaction = w.contribute("reaction", "public").await;
    w.ok(
        "cell_policy_set",
        json!({"cell_id": w.root, "policy": {"reaction": {"deny": true}}}),
        &w.root_owner,
    )
    .await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": reaction, "data": {"label": "edited"}}),
            &w.author,
        )
        .await;
    assert_eq!(staged["proposal"]["state"], json!("open"));
    assert_eq!(w.state(reaction).await.0, 0);
}

/// Writes on a pending or rejected contribution stay direct: the marker is
/// unchanged and the revision moves.
#[tokio::test]
async fn pending_and_rejected_cells_are_written_directly() {
    let w = world().await;
    let pending = w.contribute("post", "public").await;
    let rejected = w.contribute("post", "public").await;
    assert_rpc_ok(w.review(rejected, "reject", 0, &w.root_owner).await);
    for (cell, marker) in [(pending, "pending"), (rejected, "rejected")] {
        let written = w
            .ok(
                "cell_update",
                json!({"cell_id": cell, "data": {"label": "edited"}}),
                &w.author,
            )
            .await;
        assert!(written.get("proposal").is_none(), "{marker}");
        assert_eq!(
            w.state(cell).await,
            (
                1,
                marker.into(),
                "public".into(),
                json!({"label": "edited"})
            )
        );
    }
    assert_eq!(w.count("cell_proposal").await, 0);
}
/// Every op kind stages, each answered with the proposal in its verb's own
/// shape, and an admission replays them in order through the direct verbs'
/// queries, moving the cell's revision once for the whole apply.
#[tokio::test]
async fn each_op_kind_stages_and_an_admission_replays_them() {
    let w = world().await;
    let post = w.contribute("post", "public").await;
    let kept = w.loose("kept").await;
    let linked = w.loose("linked").await;
    // while pending, the author's writes are direct: a field and an item to
    // remove later
    w.ok(
        "cell_field_set",
        json!({"source_id": post, "name": "keep", "target_id": kept}),
        &w.author,
    )
    .await;
    w.ok(
        "cell_item_insert",
        json!({"parent_id": post, "child_id": kept, "position": "b0"}),
        &w.author,
    )
    .await;
    assert_rpc_ok(w.review(post, "admit", 2, &w.root_owner).await);

    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "v2"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    let set = w
        .ok(
            "cell_field_set",
            json!({"source_id": post, "name": "link", "target_id": linked}),
            &w.author,
        )
        .await;
    assert!(set.get("field").is_none(), "a staged set has no field yet");
    assert_eq!(id_of(&set["proposal"]), proposal);
    let deleted = w
        .ok(
            "cell_field_delete",
            json!({"source_id": post, "name": "keep"}),
            &w.author,
        )
        .await;
    assert_eq!(deleted["deleted"], json!(false));
    assert_eq!(id_of(&deleted["proposal"]), proposal);
    // a delete stages as asked, whether or not a row is there: the replay
    // decides, and a row already gone is the delete's end state
    let nothing = w
        .ok(
            "cell_field_delete",
            json!({"source_id": post, "name": "absent"}),
            &w.author,
        )
        .await;
    assert_eq!(nothing["deleted"], json!(false));
    assert_eq!(id_of(&nothing["proposal"]), proposal);
    let inserted = w
        .ok(
            "cell_item_insert",
            json!({"parent_id": post, "child_id": linked, "position": "a0"}),
            &w.author,
        )
        .await;
    assert!(inserted.get("item").is_none());
    w.ok(
        "cell_item_move",
        json!({"parent_id": post, "position": "a0", "new_position": "a1"}),
        &w.author,
    )
    .await;
    let removed = w
        .ok(
            "cell_item_delete",
            json!({"parent_id": post, "position": "b0"}),
            &w.author,
        )
        .await;
    assert_eq!(removed["deleted"], json!(false));
    let ops = removed["proposal"]["ops"].clone();
    assert_eq!(removed["proposal"]["revision"], json!(6));
    assert_eq!(
        ops,
        json!([
            {"op": "cell_update", "input": {"data": {"label": "v2"}}},
            {"op": "cell_field_set", "input": {"name": "link", "target_id": linked}},
            {"op": "cell_field_delete", "input": {"name": "keep"}},
            {"op": "cell_field_delete", "input": {"name": "absent"}},
            {"op": "cell_item_insert", "input": {"position": "a0", "child_id": linked}},
            {"op": "cell_item_move", "input": {"position": "a0", "new_position": "a1"}},
            {"op": "cell_item_delete", "input": {"position": "b0"}},
        ])
    );
    // nothing reached the live cell
    assert_eq!(w.state(post).await.0, 2);
    assert_eq!(
        w.relations(post).await,
        (vec![("keep".into(), kept)], vec![("b0".into(), kept)])
    );
    for event in [
        "cell_field_set",
        "cell_field_delete",
        "cell_item_insert",
        "cell_item_move",
        "cell_item_delete",
    ] {
        assert_eq!(
            w.audit_metadata(event).await.last().unwrap()["proposal_id"],
            json!(proposal),
            "{event}"
        );
    }

    let reviewed = w
        .ok(
            "cell_proposal_review",
            json!({"proposal_id": proposal, "verdict": "admit", "expected_revision": 6,
                   "reason": "fine"}),
            &w.root_owner,
        )
        .await;
    assert_eq!(reviewed["proposal"]["state"], json!("applied"));
    assert!(reviewed.get("decision").is_none());
    let decisions = w
        .ok("cell_review_list", json!({"cell_id": post}), &w.root_owner)
        .await;
    let decision = &decisions["decisions"][0];
    assert_eq!(decision["proposal_id"], json!(proposal));
    assert_eq!(decision["decided_revision"], json!(6));
    assert_eq!(reviewed["cell"]["revision"], json!(3), "one bump");
    assert_eq!(
        w.state(post).await,
        (
            3,
            "admitted".into(),
            "public".into(),
            json!({"label": "v2"})
        )
    );
    assert_eq!(
        w.relations(post).await,
        (vec![("link".into(), linked)], vec![("a1".into(), linked)])
    );
    assert_eq!(
        w.audit_metadata("cell_proposal_review").await,
        vec![json!({
            "proposal_id": proposal,
            "cell_id": post,
            "root_id": w.root,
            "verdict": "admit",
            "state": "applied",
            "revision": 6,
            "decision_id": decision["id"],
        })]
    );
    // applied is final
    let again = w.review_proposal(proposal, "admit", 6, &w.root_owner).await;
    assert_eq!(refusal(&again), (409, "cell_proposal_not_open".to_owned()));
}

/// A review bound to an amended proposal is 409 `cell_proposal_stale`; an
/// admission after the live cell moved is 409 `cell_proposal_base_stale`
/// (strict), while a rejection still closes it, the cell untouched.
#[tokio::test]
async fn stale_revision_and_stale_base_are_refused() {
    let w = world().await;
    let post = w.admitted_post().await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "proposed"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    for verdict in ["admit", "reject"] {
        let refused = w.review_proposal(proposal, verdict, 1, &w.root_owner).await;
        assert_eq!(
            refusal(&refused),
            (409, "cell_proposal_stale".to_owned()),
            "{verdict}"
        );
    }
    // the live cell moves under the proposal
    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "by admin"}}),
        &w.admin,
    )
    .await;
    let refused = w.review_proposal(proposal, "admit", 0, &w.root_owner).await;
    assert_eq!(
        refusal(&refused),
        (409, "cell_proposal_base_stale".to_owned())
    );
    assert_eq!(
        w.count("cell_review_decision").await,
        1,
        "the create's only"
    );
    let rejected = assert_rpc_ok(
        w.review_proposal(proposal, "reject", 0, &w.root_owner)
            .await,
    );
    assert_eq!(rejected["proposal"]["state"], json!("rejected"));
    assert_eq!(
        w.state(post).await,
        (
            1,
            "admitted".into(),
            "public".into(),
            json!({"label": "by admin"})
        )
    );
    // the author opens a fresh proposal on the cell as it is
    let fresh = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "proposed again"}}),
            &w.author,
        )
        .await;
    assert_ne!(id_of(&fresh["proposal"]), proposal);
    assert_eq!(fresh["proposal"]["base_revision"], json!(1));
}

/// An op that no longer applies rolls the whole apply back: 409
/// `cell_proposal_conflict` naming the op's index and its own refusal, the
/// cell, the proposal, and the decisions as they were.
#[tokio::test]
async fn a_failing_op_rolls_the_apply_back() {
    let w = world().await;
    let post = w.admitted_post().await;
    let child = w.loose("child").await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "proposed"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    w.ok(
        "cell_item_insert",
        json!({"parent_id": post, "child_id": child, "position": "a0"}),
        &w.author,
    )
    .await;
    // the child goes away before the review (no revision of the post moves)
    w.ok("cell_delete", json!({"cell_id": child}), &w.author)
        .await;
    let refused = w
        .review_proposal(proposal, "admit", 1, &w.root_owner)
        .await
        .expect_err("a conflict");
    assert_eq!(
        refused.data,
        Some(json!({
            "reason": "cell_proposal_conflict",
            "op_index": 1,
            "op_reason": "cell_not_found",
        }))
    );
    assert_eq!(
        fuz_http::error_code_to_http_status(refused.code).as_u16(),
        409
    );
    assert_eq!(
        w.state(post).await,
        (
            0,
            "admitted".into(),
            "public".into(),
            json!({"label": "post"})
        )
    );
    assert_eq!(w.relations(post).await, (vec![], vec![]));
    let listed = w
        .ok("cell_proposal_list", json!({"cell_id": post}), &w.author)
        .await;
    assert_eq!(listed["proposals"][0]["state"], json!("open"));
    assert_eq!(
        w.count("cell_review_decision").await,
        1,
        "the create's only"
    );
}

/// A rejection leaves the cell untouched and records its reason; a closed
/// proposal takes no decision; the author withdraws an open one, and no one
/// else can.
#[tokio::test]
async fn reject_and_withdraw() {
    let w = world().await;
    let post = w.admitted_post().await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "proposed"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    let rejected = w
        .ok(
            "cell_proposal_review",
            json!({"proposal_id": proposal, "verdict": "reject", "expected_revision": 0,
                   "reason": "off topic"}),
            &w.root_owner,
        )
        .await;
    assert_eq!(rejected["proposal"]["state"], json!("rejected"));
    let decisions = w
        .ok("cell_review_list", json!({"cell_id": post}), &w.root_owner)
        .await;
    assert_eq!(decisions["decisions"][0]["reason"], json!("off topic"));
    assert_eq!(w.state(post).await.3, json!({"label": "post"}));
    let again = w.review_proposal(proposal, "admit", 0, &w.root_owner).await;
    assert_eq!(refusal(&again), (409, "cell_proposal_not_open".to_owned()));
    let withdraw_closed = w
        .run(
            "cell_proposal_withdraw",
            json!({"proposal_id": proposal}),
            &w.author,
        )
        .await;
    assert_eq!(
        refusal(&withdraw_closed),
        (409, "cell_proposal_not_open".to_owned())
    );

    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "second"}}),
            &w.author,
        )
        .await;
    let second = id_of(&staged["proposal"]);
    assert_ne!(second, proposal);
    for account in [&w.root_owner, &w.stranger, &w.admin] {
        let refused = w
            .run(
                "cell_proposal_withdraw",
                json!({"proposal_id": second}),
                account,
            )
            .await;
        assert_eq!(
            refusal(&refused),
            (404, "cell_proposal_not_found".to_owned()),
            "{}",
            account.username
        );
    }
    let withdrawn = w
        .ok(
            "cell_proposal_withdraw",
            json!({"proposal_id": second}),
            &w.author,
        )
        .await;
    assert_eq!(withdrawn["proposal"]["state"], json!("withdrawn"));
    assert_eq!(
        w.audit_metadata("cell_proposal_withdraw").await,
        vec![json!({"proposal_id": second, "cell_id": post})]
    );
    let review_withdrawn = w.review_proposal(second, "admit", 0, &w.root_owner).await;
    assert_eq!(
        refusal(&review_withdrawn),
        (409, "cell_proposal_not_open".to_owned())
    );
}

/// One open proposal per author per cell: two authors stage two proposals,
/// one author's writes amend one.
#[tokio::test]
async fn one_open_proposal_per_author() {
    let w = world().await;
    let (editor, editor_actor) = seed(&w.pool, "editor").await;
    let post = w.admitted_post().await;
    w.ok(
        "cell_grant_create",
        json!({"cell_id": post, "level": "editor",
               "principal": {"kind": "actor", "actor_id": editor_actor}}),
        &w.author,
    )
    .await;
    let mut ids = Vec::new();
    for (account, label) in [
        (&w.author, "a1"),
        (&editor, "e1"),
        (&w.author, "a2"),
        (&editor, "e2"),
    ] {
        let staged = w
            .ok(
                "cell_update",
                json!({"cell_id": post, "data": {"label": label}}),
                account,
            )
            .await;
        ids.push(id_of(&staged["proposal"]));
    }
    assert_eq!(ids[0], ids[2]);
    assert_eq!(ids[1], ids[3]);
    assert_ne!(ids[0], ids[1]);
    assert_eq!(w.count("cell_proposal").await, 2);
}

/// Who sees a proposal: its author (by acting actor), a reviewer under its
/// root, a global admin. Anyone else lists nothing and gets the 404 mask by
/// id; its author is refused the review itself, 403.
#[tokio::test]
async fn a_proposal_is_masked_from_everyone_but_its_author_and_reviewers() {
    let w = world().await;
    let post = w.admitted_post().await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "proposed"}}),
            &w.author,
        )
        .await;
    let proposal = staged["proposal"]["id"].clone();
    let list_len = async |params: Value, account: &AccountRow| {
        w.ok("cell_proposal_list", params, account).await["proposals"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(list_len(json!({}), &w.author).await, 1, "author");
    assert_eq!(
        list_len(json!({"root_id": w.root}), &w.root_owner).await,
        1,
        "the root's reviewer queue"
    );
    assert_eq!(list_len(json!({}), &w.admin).await, 1, "admin");
    assert_eq!(list_len(json!({}), &w.stranger).await, 0, "stranger");
    assert_eq!(
        list_len(json!({"state": "applied"}), &w.author).await,
        0,
        "the state filter"
    );
    let masked = w
        .run(
            "cell_proposal_review",
            json!({"proposal_id": proposal, "verdict": "admit", "expected_revision": 0}),
            &w.stranger,
        )
        .await;
    assert_eq!(
        refusal(&masked),
        (404, "cell_proposal_not_found".to_owned())
    );
    let own = w
        .run(
            "cell_proposal_review",
            json!({"proposal_id": proposal, "verdict": "admit", "expected_revision": 0}),
            &w.author,
        )
        .await;
    assert_eq!(refusal(&own), (403, "cell_review_forbidden".to_owned()));
    // an admin reviews any
    assert_rpc_ok(
        w.review_proposal(id_of(&staged["proposal"]), "admit", 0, &w.admin)
            .await,
    );
}

/// `cell_review_list`: the cell's owner and the root's reviewers read every
/// decision, any other reader of the cell those on the proposals it authored
/// (none for a stranger who merely views it); `decided_by` names the reviewer
/// to reviewers alone.
#[tokio::test]
async fn the_review_list_is_scoped_and_reviewers_are_pseudonymous() {
    let w = world().await;
    let (editor, editor_actor) = seed(&w.pool, "editor").await;
    let post = w.admitted_post().await;
    w.ok(
        "cell_grant_create",
        json!({"cell_id": post, "level": "editor",
               "principal": {"kind": "actor", "actor_id": editor_actor}}),
        &w.author,
    )
    .await;
    let by_editor = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "editor's"}}),
            &editor,
        )
        .await;
    let by_author = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "author's"}}),
            &w.author,
        )
        .await;
    assert_rpc_ok(
        w.review_proposal(id_of(&by_editor["proposal"]), "reject", 0, &w.root_owner)
            .await,
    );
    assert_rpc_ok(
        w.review_proposal(id_of(&by_author["proposal"]), "reject", 0, &w.root_owner)
            .await,
    );
    let list = async |account: &AccountRow| {
        w.run("cell_review_list", json!({"cell_id": post}), account)
            .await
    };
    // newest first: the author's proposal, the editor's, the create
    let reviewer_view = assert_rpc_ok(list(&w.root_owner).await);
    let decisions = reviewer_view["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 3);
    assert_eq!(decisions[0]["proposal_id"], by_author["proposal"]["id"]);
    assert_eq!(decisions[2]["proposal_id"], Value::Null);
    assert!(
        decisions
            .iter()
            .all(|d| d["decided_by"] == json!(w.root_owner_actor)),
        "a reviewer sees reviewers"
    );
    assert_eq!(
        assert_rpc_ok(list(&w.admin).await)["decisions"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let owner_view = assert_rpc_ok(list(&w.author).await);
    let decisions = owner_view["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 3, "the owner reads every decision");
    assert!(
        decisions.iter().all(|d| d["decided_by"].is_null()),
        "the owner reads no reviewer"
    );
    assert_eq!(decisions[1]["verdict"], json!("reject"));
    let editor_view = assert_rpc_ok(list(&editor).await);
    let decisions = editor_view["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 1, "the editor's own proposal only");
    assert_eq!(decisions[0]["proposal_id"], by_editor["proposal"]["id"]);
    assert!(decisions[0]["decided_by"].is_null());
    assert_eq!(
        assert_rpc_ok(list(&w.stranger).await),
        json!({"decisions": []}),
        "a reader of the public post who authored nothing reads nothing"
    );
    // paging
    let page = w
        .ok(
            "cell_review_list",
            json!({"cell_id": post, "limit": 1, "offset": 2}),
            &w.root_owner,
        )
        .await;
    assert_eq!(page["decisions"][0]["proposal_id"], Value::Null);
}

/// A proposal holds at most `CELL_PROPOSAL_OPS_MAX` ops; the next staged
/// write is 409 `cell_proposal_ops_limit`.
#[tokio::test]
async fn the_ops_cap_refuses_the_next_write() {
    let w = world().await;
    let post = w.admitted_post().await;
    for i in 0..CELL_PROPOSAL_OPS_MAX {
        w.ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": format!("v{i}")}}),
            &w.author,
        )
        .await;
    }
    let refused = w
        .run(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "one too many"}}),
            &w.author,
        )
        .await;
    assert_eq!(
        refusal(&refused),
        (409, "cell_proposal_ops_limit".to_owned())
    );
    let listed = w
        .ok("cell_proposal_list", json!({"cell_id": post}), &w.author)
        .await;
    assert_eq!(
        listed["proposals"][0]["ops"].as_array().unwrap().len(),
        CELL_PROPOSAL_OPS_MAX
    );
}

/// The review-outcome seam: an override needing two admits holds a proposal
/// open after one, and applies it on the second (a different reviewer).
#[tokio::test]
async fn an_outcome_override_holds_a_proposal_open() {
    let w = world_with_quorum(2).await;
    let post = w.contribute("post", "public").await;
    // the create review needs two admits as well
    let one = assert_rpc_ok(w.review(post, "admit", 0, &w.root_owner).await);
    assert_eq!(one["cell"]["review_state"], json!("pending"));
    assert_rpc_ok(w.review(post, "admit", 0, &w.admin).await);
    assert_eq!(w.state(post).await.1, "admitted");

    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "proposed"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    let first = assert_rpc_ok(w.review_proposal(proposal, "admit", 0, &w.root_owner).await);
    assert_eq!(first["proposal"]["state"], json!("open"));
    assert_eq!(w.state(post).await.3, json!({"label": "post"}));
    let second = assert_rpc_ok(w.review_proposal(proposal, "admit", 0, &w.admin).await);
    assert_eq!(second["proposal"]["state"], json!("applied"));
    assert_eq!(w.state(post).await.3, json!({"label": "proposed"}));
}

/// A cell's purge cascades to its proposals and decisions.
#[tokio::test]
async fn a_purge_cascades_to_the_review_record() {
    let w = world().await;
    let post = w.admitted_post().await;
    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "proposed"}}),
        &w.author,
    )
    .await;
    assert_eq!(w.count("cell_proposal").await, 1);
    assert_eq!(w.count("cell_review_decision").await, 1);
    w.pool
        .get()
        .await
        .unwrap()
        .execute("DELETE FROM cell WHERE id = $1", &[&post])
        .await
        .unwrap();
    assert_eq!(w.count("cell_proposal").await, 0);
    assert_eq!(w.count("cell_review_decision").await, 0);
}

/// An editor grant edits and reads a pending cell — `cell_get`, `cell_list`,
/// and `shared_with: "me"` alike — and a viewer grant reads none of it.
#[tokio::test]
async fn an_editor_grant_admits_pending_and_a_viewer_grant_does_not() {
    let w = world().await;
    let (editor, editor_actor) = seed(&w.pool, "editor").await;
    let (viewer, viewer_actor) = seed(&w.pool, "viewer").await;
    let post = w.admitted_post().await;
    for (actor, level) in [(editor_actor, "editor"), (viewer_actor, "viewer")] {
        w.ok(
            "cell_grant_create",
            json!({"cell_id": post, "level": level,
                   "principal": {"kind": "actor", "actor_id": actor}}),
            &w.author,
        )
        .await;
    }
    // grants are minted only on admitted cells; mark the post pending again
    // by hand, as a consumer's own review flow might
    w.pool
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE cell SET review_state = 'pending' WHERE id = $1",
            &[&post],
        )
        .await
        .unwrap();

    let got = w.ok("cell_get", json!({"id": post}), &editor).await;
    assert_eq!(got["can_edit"], json!(true));
    let written = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "by editor"}}),
            &editor,
        )
        .await;
    assert!(written.get("proposal").is_none(), "pending: direct");
    for params in [json!({"ids": [post]}), json!({"shared_with": "me"})] {
        let listed = w.ok("cell_list", params.clone(), &editor).await;
        assert_eq!(
            listed["cells"].as_array().unwrap().len(),
            1,
            "editor {params}"
        );
        let listed = w.ok("cell_list", params.clone(), &viewer).await;
        assert!(
            listed["cells"].as_array().unwrap().is_empty(),
            "viewer {params}"
        );
    }
    let hidden = w.run("cell_get", json!({"id": post}), &viewer).await;
    assert_eq!(refusal(&hidden), (404, "cell_not_found".to_owned()));
    let refused = w
        .run(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "no"}}),
            &viewer,
        )
        .await;
    assert_eq!(refusal(&refused), (404, "cell_not_found".to_owned()));
}

/// A gated create keeps the visibility its author asked for, hidden by the
/// `pending` marker alone; an admission keeps it too, so the audience reads
/// the post only once it is admitted.
#[tokio::test]
async fn review_never_touches_visibility() {
    let w = world().await;
    let public = w.contribute("post", "public").await;
    let private = w.contribute("post", "private").await;
    assert_eq!(w.state(public).await.1, "pending");
    assert_eq!(w.state(public).await.2, "public");
    assert_eq!(w.state(private).await.2, "private");
    let hidden = w.run("cell_get", json!({"id": public}), &w.stranger).await;
    assert_eq!(refusal(&hidden), (404, "cell_not_found".to_owned()));

    for cell in [public, private] {
        assert_rpc_ok(w.review(cell, "admit", 0, &w.root_owner).await);
    }
    assert_eq!(w.state(public).await.2, "public");
    assert_eq!(w.state(private).await.2, "private");
    w.ok("cell_get", json!({"id": public}), &w.stranger).await;
    let still_private = w.run("cell_get", json!({"id": private}), &w.stranger).await;
    assert_eq!(refusal(&still_private), (404, "cell_not_found".to_owned()));
}

/// The outcome seam sees only the decisions at the target's current
/// revision: an admit made before the target changed counts toward no
/// quorum, for a create review and a proposal alike.
#[tokio::test]
async fn an_admit_at_an_older_revision_counts_toward_nothing() {
    let w = world_with_quorum(2).await;
    let post = w.contribute("post", "public").await;
    assert_rpc_ok(w.review(post, "admit", 0, &w.root_owner).await);
    // a pending cell takes its author's write directly, moving its revision
    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "revised"}}),
        &w.author,
    )
    .await;
    assert_eq!(w.state(post).await.0, 1);
    let one = assert_rpc_ok(w.review(post, "admit", 1, &w.admin).await);
    assert_eq!(
        one["cell"]["review_state"],
        json!("pending"),
        "the admit at revision 0 no longer counts"
    );
    assert_rpc_ok(w.review(post, "admit", 1, &w.root_owner).await);
    assert_eq!(w.state(post).await.1, "admitted");

    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "v1"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    assert_rpc_ok(w.review_proposal(proposal, "admit", 0, &w.root_owner).await);
    // the author amends: the proposal's revision moves on
    w.ok(
        "cell_update",
        json!({"cell_id": post, "data": {"label": "v2"}}),
        &w.author,
    )
    .await;
    let held = assert_rpc_ok(w.review_proposal(proposal, "admit", 1, &w.admin).await);
    assert_eq!(held["proposal"]["state"], json!("open"));
    let applied = assert_rpc_ok(w.review_proposal(proposal, "admit", 1, &w.root_owner).await);
    assert_eq!(applied["proposal"]["state"], json!("applied"));
    assert_eq!(w.state(post).await.3, json!({"label": "v2"}));
}

/// An admit replays only while the proposal's author still edits the cell:
/// an editor whose grant was revoked after staging is 409
/// `cell_proposal_author_forbidden`, nothing applies, the proposal stays open,
/// and a reject still decides it.
#[tokio::test]
async fn an_author_who_lost_edit_authority_blocks_the_admit() {
    let w = world().await;
    let (editor, editor_actor) = seed(&w.pool, "editor").await;
    let post = w.admitted_post().await;
    let grant = w
        .ok(
            "cell_grant_create",
            json!({"cell_id": post, "level": "editor",
                   "principal": {"kind": "actor", "actor_id": editor_actor}}),
            &w.author,
        )
        .await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "editor's"}}),
            &editor,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    w.ok(
        "cell_grant_revoke",
        json!({"grant_id": grant["grant"]["id"]}),
        &w.author,
    )
    .await;
    let refused = w.review_proposal(proposal, "admit", 0, &w.root_owner).await;
    assert_eq!(
        refusal(&refused),
        (409, "cell_proposal_author_forbidden".to_owned())
    );
    assert_eq!(w.state(post).await.3, json!({"label": "post"}));
    assert_eq!(
        w.count("cell_review_decision").await,
        1,
        "the create's only"
    );
    let rejected = assert_rpc_ok(
        w.review_proposal(proposal, "reject", 0, &w.root_owner)
            .await,
    );
    assert_eq!(rejected["proposal"]["state"], json!("rejected"));
}

/// A reviewer stays pseudonymous to the cell's owner on every channel: a
/// marker write leaves `updated_by` alone, and the owner's audit timeline
/// reads a review row's `actor_id` as `null` where a global admin reads it.
#[tokio::test]
async fn a_review_names_no_reviewer_to_the_owner() {
    let w = world().await;
    let post = w.admitted_post().await;
    let updated_by: Option<Uuid> = w
        .pool
        .get()
        .await
        .unwrap()
        .query_one("SELECT updated_by FROM cell WHERE id = $1", &[&post])
        .await
        .unwrap()
        .get(0);
    assert_eq!(updated_by, None, "the admit stamps no updated_by");
    let review_actors = |events: &Value| -> Vec<Value> {
        events["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["event_type"] == json!("cell_review"))
            .map(|e| e["actor_id"].clone())
            .collect()
    };
    let owner_view = w
        .ok("cell_audit_list", json!({"cell_id": post}), &w.author)
        .await;
    assert_eq!(review_actors(&owner_view), vec![Value::Null]);
    let admin_view = w
        .ok("cell_audit_list", json!({"cell_id": post}), &w.admin)
        .await;
    assert_eq!(review_actors(&admin_view), vec![json!(w.root_owner_actor)]);
}

/// A review answer carries the cell only when its reviewer reads it: the
/// root owner rejecting a proposal on an admitted contribution its author
/// narrowed to private gets no `cell`; a pending or rejected one is in the
/// steward arm, so a takedown's answer carries it.
#[tokio::test]
async fn a_review_answer_omits_a_cell_the_reviewer_does_not_read() {
    let w = world().await;
    let post = w.admitted_post().await;
    w.ok(
        "cell_update",
        json!({"cell_id": post, "visibility": "private"}),
        &w.author,
    )
    .await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "narrowed"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    let rejected = assert_rpc_ok(
        w.review_proposal(proposal, "reject", 0, &w.root_owner)
            .await,
    );
    assert_eq!(rejected["proposal"]["state"], json!("rejected"));
    assert!(rejected.get("cell").is_none(), "{rejected}");
    let revision = w.state(post).await.0;
    let taken_down = assert_rpc_ok(
        w.review(post, "reject", i64::from(revision), &w.root_owner)
            .await,
    );
    // rejected, the contribution is back in the steward arm, so the takedown's
    // answer carries it
    assert_eq!(taken_down["cell"]["review_state"], json!("rejected"));
    assert_eq!(w.state(post).await.1, "rejected");
}

/// A proposal's apply stamps its author as the cell's `updated_by` (and
/// moves `updated_at`) with its one revision bump, a relation-only proposal
/// included.
#[tokio::test]
async fn a_field_only_apply_stamps_its_author() {
    let w = world().await;
    let (editor, editor_actor) = seed(&w.pool, "editor").await;
    let post = w.admitted_post().await;
    let target = w.loose("target").await;
    w.ok(
        "cell_grant_create",
        json!({"cell_id": post, "level": "editor",
               "principal": {"kind": "actor", "actor_id": editor_actor}}),
        &w.author,
    )
    .await;
    // the target must be one the editor views: the loose cell is public
    let staged = w
        .ok(
            "cell_field_set",
            json!({"source_id": post, "name": "link", "target_id": target}),
            &editor,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    let stamp = async || -> (Option<Uuid>, Option<String>) {
        let row = w
            .pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT updated_by, updated_at::text FROM cell WHERE id = $1",
                &[&post],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    let before = stamp().await;
    assert_ne!(before.0, Some(editor_actor));
    let applied = assert_rpc_ok(w.review_proposal(proposal, "admit", 0, &w.root_owner).await);
    assert_eq!(applied["proposal"]["state"], json!("applied"));
    let after = stamp().await;
    assert_eq!(after.0, Some(editor_actor), "the author is stamped");
    assert!(after.1.is_some() && after.1 != before.1, "updated_at moves");
    assert_eq!(w.state(post).await.0, 1, "one revision bump");
}

/// The quorum fixture counts accounts, not actors: two admits by one
/// account's two actors are one reviewer.
#[tokio::test]
async fn a_quorum_counts_one_accounts_two_actors_once() {
    let w = world_with_quorum(2).await;
    let post = w.contribute("post", "public").await;
    let first_actor: Uuid = w
        .pool
        .get()
        .await
        .unwrap()
        .query_one("SELECT id FROM actor WHERE account_id = $1", &[&w.admin.id])
        .await
        .unwrap()
        .get(0);
    let second_actor: Uuid = w
        .pool
        .get()
        .await
        .unwrap()
        .query_one(
            "INSERT INTO actor (account_id, name) VALUES ($1, 'admin_two') RETURNING id",
            &[&w.admin.id],
        )
        .await
        .unwrap()
        .get(0);
    grant_role(&w.pool, second_actor, ROLE_ADMIN).await;
    for actor in [first_actor, second_actor] {
        let one = w
            .ok(
                "cell_review",
                json!({"cell_id": post, "verdict": "admit", "expected_revision": 0,
                       "acting": actor}),
                &w.admin,
            )
            .await;
        assert_eq!(one["cell"]["review_state"], json!("pending"), "{actor}");
    }
    assert_rpc_ok(w.review(post, "admit", 0, &w.root_owner).await);
    assert_eq!(w.state(post).await.1, "admitted");
}

/// A staged `cell_update` that names the cell's current visibility leaves
/// the live row alone: no `updated_by` or `updated_at` stamp.
#[tokio::test]
async fn a_staged_update_with_unchanged_visibility_stamps_nothing() {
    let w = world().await;
    let post = w.admitted_post().await;
    let stamp = async || -> (Option<Uuid>, Option<String>) {
        let row = w
            .pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT updated_by, updated_at::text FROM cell WHERE id = $1",
                &[&post],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    let before = stamp().await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "v1"}, "visibility": "public"}),
            &w.author,
        )
        .await;
    assert!(staged["proposal"].is_object());
    assert_eq!(stamp().await, before);
}

/// A stored op that no longer decodes is that op's 409
/// `cell_proposal_conflict` with `op_reason: "invalid_params"` at review,
/// and never fails a read of the proposal.
#[tokio::test]
async fn a_malformed_stored_op_is_a_conflict_not_a_failure() {
    let w = world().await;
    let post = w.admitted_post().await;
    let staged = w
        .ok(
            "cell_update",
            json!({"cell_id": post, "data": {"label": "v1"}}),
            &w.author,
        )
        .await;
    let proposal = id_of(&staged["proposal"]);
    w.pool
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE cell_proposal SET ops = '[{\"op\": \"cell_update\", \"input\": {\"data\": {\"label\": \"v1\"}}}, {\"op\": \"cell_explode\", \"input\": {}}]'::jsonb WHERE id = $1",
            &[&proposal],
        )
        .await
        .unwrap();
    let listed = w
        .ok("cell_proposal_list", json!({"cell_id": post}), &w.author)
        .await;
    assert_eq!(
        listed["proposals"][0]["ops"][1]["op"],
        json!("cell_explode")
    );
    let refused = w.review_proposal(proposal, "admit", 0, &w.root_owner).await;
    assert_eq!(
        refusal(&refused),
        (409, "cell_proposal_conflict".to_owned())
    );
    let data = refused.unwrap_err().data.unwrap();
    assert_eq!(data["op_index"], json!(1));
    assert_eq!(data["op_reason"], json!("invalid_params"));
    assert_eq!(w.state(post).await.3, json!({"label": "post"}));
    let withdrawn = w
        .ok(
            "cell_proposal_withdraw",
            json!({"proposal_id": proposal}),
            &w.author,
        )
        .await;
    assert_eq!(withdrawn["proposal"]["state"], json!("withdrawn"));
}
