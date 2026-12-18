//! Dispatcher-driven tests for a root's moderator — an active grant of a
//! [`ScopeAuthority::Moderator`] role scoped to the root.
//!
//! A moderator reviews the contributions under the root: decides them and
//! their proposals, reads pending and rejected ones (`cell_get`, the review
//! verbs' outputs), lists both review queues and sees `decided_by`. It holds
//! no manage power, and decides nothing its own account authored (403
//! `cell_review_own_contribution`). A grant at another root, a global grant
//! row, and a revoked or expired grant confer nothing. A review across a
//! revoke of the moderator's grant, a teardown of the root, or a delete of the
//! reviewer's account is refused, nothing decided. Mirrors the TS
//! `src/test/auth/cell_moderator.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::{
    AUTH_MIGRATIONS, AccountRow, CredentialType, GrantPath, ROLE_ADMIN, RequestActorContext,
    RoleRegistry, RoleSpec, ScopeAuthority, ScopeKindRegistry, ScopeKindSpec,
};
use fuz_cell::cell_queries::query_cell_create;
use fuz_cell::{CELL_MIGRATIONS, CellScopeExists, CellVisibility};
use fuz_cell_actions::{
    CellContributionAuthorize, CellContributionAuthorizeInput, CellContributionVerdict,
    CellSpecSetOptions, ERROR_CELL_NOT_FOUND, ERROR_CELL_REVIEW_FORBIDDEN,
    ERROR_CELL_REVIEW_OWN_CONTRIBUTION, build_cell_spec_set,
};
use fuz_db::{ActionDb, Pool};
use fuz_http::JsonrpcError;
use fuz_testing::{
    TestDb, TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, grant_role,
    grant_scoped_role, perform_as, rpc_refusal, seed_account_actor, seed_extra_actor,
};
use serde_json::{Value, json};
use uuid::Uuid;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "cell_moderator",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

const MODERATOR_ROLE: &str = "moderator";
const SCOPE_KIND: &str = "space";
const ROOT_KIND: &str = "forum";

/// A `post` under a root is reviewed on create and on edit; anything else is
/// open.
struct GatePosts;

impl CellContributionAuthorize for GatePosts {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a CellContributionAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>> {
        let review_required = input.root_id.is_some() && input.kind.as_deref() == Some("post");
        Box::pin(async move { Ok(CellContributionVerdict::Allow { review_required }) })
    }

    fn validate_policy(&self, _policy: &Value) -> Result<(), JsonrpcError> {
        Ok(())
    }
}

fn roles() -> RoleRegistry {
    RoleRegistry::with_scope_kinds(
        vec![
            RoleSpec::new(MODERATOR_ROLE, vec![GrantPath::Admin])
                .applicable_scope_kinds([SCOPE_KIND])
                .scope_authority(ScopeAuthority::Moderator),
        ],
        ScopeKindRegistry::new(vec![ScopeKindSpec::new(
            SCOPE_KIND,
            CellScopeExists::new(ROOT_KIND),
        )])
        .expect("valid kinds"),
    )
    .expect("valid registry")
}

struct Account {
    account: AccountRow,
    actor: Uuid,
}

struct World {
    pool: TestDb,
    options: PerformActionOptions,
    root: Uuid,
    other_root: Uuid,
    root_owner: Account,
    author: Account,
    moderator: Account,
    /// `moderator`'s grant at `root`.
    moderator_grant: Uuid,
    stranger: Account,
}

async fn seed(pool: &Pool, username: &str) -> Account {
    let (account_id, actor) = seed_account_actor(pool, username).await;
    Account {
        account: AccountRow {
            id: account_id,
            username: username.to_owned(),
        },
        actor,
    }
}

async fn seed_root(pool: &Pool, owner: Option<Uuid>) -> Uuid {
    let client = pool.get().await.unwrap();
    query_cell_create(
        &client,
        &json!({}),
        Some(ROOT_KIND),
        Some(CellVisibility::Public),
        None,
        None,
        None,
        None,
        None,
        owner,
    )
    .await
    .expect("seed root")
    .id
}

/// Two public roots owned by `root_owner`; `moderator` moderates the first.
async fn world() -> World {
    world_on(DB.open().await).await
}

/// [`world`] on `pool`, for a test that names its own engine.
async fn world_on(pool: TestDb) -> World {
    let options = dispatch_options(
        &pool,
        build_cell_spec_set(CellSpecSetOptions::new(
            Arc::new(roles()),
            Some(Arc::new(GatePosts)),
        )),
    );
    let root_owner = seed(&pool, "root_owner").await;
    let author = seed(&pool, "author").await;
    let moderator = seed(&pool, "moderator").await;
    let stranger = seed(&pool, "stranger").await;
    let root = seed_root(&pool, Some(root_owner.actor)).await;
    let other_root = seed_root(&pool, Some(root_owner.actor)).await;
    let moderator_grant =
        grant_scoped_role(&pool, moderator.actor, MODERATOR_ROLE, SCOPE_KIND, root).await;
    World {
        pool,
        options,
        root,
        other_root,
        root_owner,
        author,
        moderator,
        moderator_grant,
        stranger,
    }
}

/// The HTTP status and `data.reason` of a refused call.
fn refusal(result: &Result<fuz_actions::ActionOutput, JsonrpcError>) -> (u16, Option<&str>) {
    let (status, reason) = rpc_refusal(result);
    (status.as_u16(), reason)
}

fn id_of(value: &Value) -> Uuid {
    value.as_str().unwrap().parse().unwrap()
}

impl World {
    async fn run(
        &self,
        method: &str,
        params: Value,
        who: &Account,
    ) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
        perform_as(
            &self.options,
            method,
            params,
            who.account.id,
            CredentialType::Session,
        )
        .await
    }

    async fn ok(&self, method: &str, params: Value, who: &Account) -> Value {
        assert_rpc_ok(self.run(method, params, who).await)
    }

    /// A post by `who` under `root`, pending review.
    async fn post(&self, who: &Account, root: Uuid, visibility: &str) -> Uuid {
        let created = self
            .ok(
                "cell_create",
                json!({"kind": "post", "data": {}, "parent_id": root, "visibility": visibility}),
                who,
            )
            .await;
        assert_eq!(created["cell"]["review_state"], "pending");
        id_of(&created["cell"]["id"])
    }

    async fn review(
        &self,
        cell_id: Uuid,
        verdict: &str,
        who: &Account,
    ) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
        self.run(
            "cell_review",
            json!({"cell_id": cell_id, "verdict": verdict, "expected_revision": 0}),
            who,
        )
        .await
    }

    /// A public post by `who` under the moderated root, admitted by its owner.
    async fn admitted_post(&self, who: &Account) -> Uuid {
        self.admitted_post_under(who, self.root).await
    }

    /// A public post by `who` under `root`, admitted by the roots' owner.
    async fn admitted_post_under(&self, who: &Account, root: Uuid) -> Uuid {
        let post = self.post(who, root, "public").await;
        assert_rpc_ok(self.review(post, "admit", &self.root_owner).await);
        post
    }

    /// The ids `cell_list`'s pending review queue answers `who`, sorted.
    async fn queue(&self, who: &Account) -> Vec<Uuid> {
        let listed = self
            .ok("cell_list", json!({"review_state": "pending"}), who)
            .await;
        let mut ids: Vec<Uuid> = listed["cells"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| id_of(&c["id"]))
            .collect();
        ids.sort();
        ids
    }

    /// The ids of the open proposals `cell_proposal_list` answers `who`,
    /// sorted.
    async fn proposals(&self, who: &Account) -> Vec<Uuid> {
        let listed = self.ok("cell_proposal_list", json!({}), who).await;
        let mut ids: Vec<Uuid> = listed["proposals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| id_of(&p["id"]))
            .collect();
        ids.sort();
        ids
    }

    /// Stage `who`'s edit of an admitted post, returning the proposal.
    async fn stage(&self, cell_id: Uuid, who: &Account) -> Value {
        let staged = self
            .ok(
                "cell_update",
                json!({"cell_id": cell_id, "data": {"label": "edited"}}),
                who,
            )
            .await;
        assert!(staged["proposal"].is_object(), "the edit is staged");
        staged["proposal"].clone()
    }

    async fn review_proposal(
        &self,
        proposal: &Value,
        verdict: &str,
        who: &Account,
    ) -> Result<fuz_actions::ActionOutput, JsonrpcError> {
        self.run(
            "cell_proposal_review",
            json!({"proposal_id": proposal["id"], "verdict": verdict,
                   "expected_revision": proposal["revision"]}),
            who,
        )
        .await
    }
}

#[tokio::test]
async fn a_moderator_admits_and_takes_down() {
    let w = world().await;
    let first = w.post(&w.author, w.root, "private").await;
    let second = w.post(&w.author, w.root, "private").await;

    let admitted = assert_rpc_ok(w.review(first, "admit", &w.moderator).await);
    // an admitted private post is no moderator's to read: the output omits it
    assert!(
        admitted.get("cell").is_none(),
        "review authority is no read"
    );

    let rejected = assert_rpc_ok(w.review(second, "reject", &w.moderator).await);
    // a rejected post is the steward's to read, the moderator among them
    assert_eq!(rejected["cell"]["review_state"], "rejected");
}

#[tokio::test]
async fn a_moderator_reads_a_pending_post() {
    let w = world().await;
    let post = w.post(&w.author, w.root, "private").await;
    let got = w.ok("cell_get", json!({"id": post}), &w.moderator).await;
    assert_eq!(id_of(&got["cell"]["id"]), post);
    assert_eq!(got["can_edit"], false, "a steward edits nothing");
    assert_eq!(got["can_grant"], false, "a steward manages nothing");
    assert!(
        w.run("cell_get", json!({"id": post}), &w.stranger)
            .await
            .is_err(),
        "a stranger is masked"
    );
}

#[tokio::test]
async fn an_ownerless_root_is_moderatable() {
    let w = world().await;
    let post = w.post(&w.author, w.root, "private").await;
    let client = w.pool.get().await.unwrap();
    client
        .execute(
            "UPDATE cell SET created_by = NULL WHERE id = $1",
            &[&w.root],
        )
        .await
        .unwrap();
    assert_rpc_ok(w.review(post, "admit", &w.moderator).await);
}

#[tokio::test]
async fn a_moderator_decides_a_proposal_and_sees_who_decided() {
    let w = world().await;
    let post = w.admitted_post(&w.author).await;
    let proposal = w.stage(post, &w.author).await;
    let decided = assert_rpc_ok(w.review_proposal(&proposal, "admit", &w.moderator).await);
    assert_eq!(decided["proposal"]["state"], "applied");
    assert_eq!(decided["cell"]["data"]["label"], "edited");

    let as_moderator = w
        .ok("cell_review_list", json!({"cell_id": post}), &w.moderator)
        .await;
    let named: Vec<&Value> = as_moderator["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["decided_by"])
        .collect();
    assert!(
        named.contains(&&json!(w.moderator.actor)),
        "its own decision named"
    );
    assert!(
        named.contains(&&json!(w.root_owner.actor)),
        "and the root owner's"
    );
    let as_author = w
        .ok("cell_review_list", json!({"cell_id": post}), &w.author)
        .await;
    let decisions = as_author["decisions"].as_array().unwrap();
    assert!(!decisions.is_empty());
    assert!(
        decisions.iter().all(|d| d["decided_by"].is_null()),
        "reviewers stay pseudonymous to the author"
    );
}

#[tokio::test]
async fn a_moderator_lists_both_review_queues() {
    let w = world().await;
    let pending = w.post(&w.author, w.root, "private").await;
    let elsewhere = w.post(&w.author, w.other_root, "private").await;
    let post = w.admitted_post(&w.author).await;
    let proposal = w.stage(post, &w.author).await;
    // a proposal under the other root, which the moderator must not list
    let other_post = w.admitted_post_under(&w.author, w.other_root).await;
    let other_proposal = w.stage(other_post, &w.author).await;

    assert_eq!(w.queue(&w.moderator).await, vec![pending], "its root only");
    assert!(
        w.queue(&w.stranger).await.is_empty(),
        "a stranger lists none"
    );
    let mut author_own = vec![pending, elsewhere];
    author_own.sort();
    assert_eq!(w.queue(&w.author).await, author_own, "the author its own");

    assert_eq!(
        w.proposals(&w.moderator).await,
        vec![id_of(&proposal["id"])],
        "its root only"
    );
    assert!(w.proposals(&w.stranger).await.is_empty());
    let mut both = vec![id_of(&proposal["id"]), id_of(&other_proposal["id"])];
    both.sort();
    assert_eq!(w.proposals(&w.root_owner).await, both);
    let admin = seed(&w.pool, "admin").await;
    grant_role(&w.pool, admin.actor, ROLE_ADMIN).await;
    assert_eq!(
        w.proposals(&admin).await,
        both,
        "an admin lists every live root's"
    );

    // a tombstoned root has no reviewer: it moderates nothing, and neither its
    // owner nor an admin lists a proposal under it
    w.pool
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE cell SET deleted_at = NOW() WHERE id = $1",
            &[&w.root],
        )
        .await
        .unwrap();
    assert!(
        w.queue(&w.moderator).await.is_empty(),
        "a deleted root: no queue"
    );
    assert!(
        w.proposals(&w.moderator).await.is_empty(),
        "a deleted root: no proposals"
    );
    let other_only = vec![id_of(&other_proposal["id"])];
    assert_eq!(
        w.proposals(&w.root_owner).await,
        other_only,
        "a deleted root: its owner lists none of its proposals"
    );
    assert_eq!(
        w.proposals(&admin).await,
        other_only,
        "a deleted root: an admin lists none of its proposals"
    );
    assert_eq!(
        w.proposals(&w.author).await,
        both,
        "a deleted root: the author still lists its own"
    );
}

#[tokio::test]
async fn a_moderator_sees_the_reviewer_on_its_own_post_as_no_plain_author_does() {
    let w = world().await;
    let reviewer_on = async |who: &Account, cell_id: Uuid| -> Value {
        let listed = w
            .ok("cell_audit_list", json!({"cell_id": cell_id}), who)
            .await;
        let reviews: Vec<&Value> = listed["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["event_type"] == "cell_review")
            .collect();
        assert_eq!(reviews.len(), 1);
        reviews[0]["actor_id"].clone()
    };
    // the timeline is its owner's to read; the moderator owns this post
    let own = w.admitted_post(&w.moderator).await;
    assert_eq!(
        reviewer_on(&w.moderator, own).await,
        json!(w.root_owner.actor),
        "moderator"
    );
    let theirs = w.admitted_post(&w.author).await;
    assert!(
        reviewer_on(&w.author, theirs).await.is_null(),
        "a plain author"
    );
}

#[tokio::test]
async fn a_moderator_decides_no_contribution_of_its_own_account() {
    let w = world().await;
    let own = w.post(&w.moderator, w.root, "private").await;
    assert_eq!(
        refusal(&w.review(own, "admit", &w.moderator).await),
        (403, Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION)),
        "own post"
    );

    // a second actor of the moderator's account is no way around it
    let second = seed_extra_actor(&w.pool, w.moderator.account.id, "moderator_alt").await;
    let by_alt = {
        let client = w.pool.get().await.unwrap();
        query_cell_create(
            &client,
            &json!({}),
            Some("post"),
            Some(CellVisibility::Private),
            None,
            Some(w.root),
            Some(w.root),
            Some("pending"),
            None,
            Some(second),
        )
        .await
        .expect("seed post")
        .id
    };
    let refused = w
        .run(
            "cell_review",
            json!({"cell_id": by_alt, "verdict": "reject", "expected_revision": 0,
                   "acting": w.moderator.actor}),
            &w.moderator,
        )
        .await;
    assert_eq!(
        refusal(&refused),
        (403, Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION)),
        "its other actor's post"
    );

    // the root owner, a manager, decides it
    assert_rpc_ok(w.review(own, "admit", &w.root_owner).await);
}

#[tokio::test]
async fn the_refusal_precedes_the_from_state_and_revision_checks() {
    let w = world().await;
    let own = w.admitted_post(&w.moderator).await;
    // admitting an admitted post would be 400 `cell_not_pending`
    assert_eq!(
        refusal(&w.review(own, "admit", &w.moderator).await),
        (403, Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION)),
        "admit an admitted own post"
    );
    // a revision the post never had would be 409 `cell_review_stale`
    let stale = w
        .run(
            "cell_review",
            json!({"cell_id": own, "verdict": "reject", "expected_revision": 99}),
            &w.moderator,
        )
        .await;
    assert_eq!(
        refusal(&stale),
        (403, Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION)),
        "reject at a stale revision"
    );
}

#[tokio::test]
async fn a_root_owner_who_also_moderates_decides_its_own_post() {
    let w = world().await;
    grant_scoped_role(
        &w.pool,
        w.root_owner.actor,
        MODERATOR_ROLE,
        SCOPE_KIND,
        w.root,
    )
    .await;
    let own = w.post(&w.root_owner, w.root, "private").await;
    assert_rpc_ok(w.review(own, "admit", &w.root_owner).await);
}

#[tokio::test]
async fn the_authority_follows_the_acting_actor() {
    let w = world().await;
    let post = w.post(&w.author, w.root, "private").await;
    // a sibling actor of the moderator's account holds no grant
    let sibling = seed_extra_actor(&w.pool, w.moderator.account.id, "moderator_sib").await;
    let as_sibling = w
        .run(
            "cell_review",
            json!({"cell_id": post, "verdict": "admit", "expected_revision": 0,
                   "acting": sibling}),
            &w.moderator,
        )
        .await;
    assert_eq!(refusal(&as_sibling).0, 404, "the sibling");
    assert_rpc_ok(
        w.run(
            "cell_review",
            json!({"cell_id": post, "verdict": "admit", "expected_revision": 0,
                   "acting": w.moderator.actor}),
            &w.moderator,
        )
        .await,
    );
}

#[tokio::test]
async fn a_moderator_decides_no_proposal_changing_its_own_post() {
    let w = world().await;
    let own = w.admitted_post(&w.moderator).await;
    // own edits are still reviewed
    let own_proposal = w.stage(own, &w.moderator).await;
    assert_eq!(
        refusal(
            &w.review_proposal(&own_proposal, "admit", &w.moderator)
                .await
        ),
        (403, Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION)),
        "own proposal"
    );

    w.ok(
        "cell_grant_create",
        json!({"cell_id": own, "level": "editor",
               "principal": {"kind": "actor", "actor_id": w.author.actor}}),
        &w.moderator,
    )
    .await;
    let theirs = w.stage(own, &w.author).await;
    assert_eq!(
        refusal(&w.review_proposal(&theirs, "reject", &w.moderator).await),
        (403, Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION)),
        "someone else's proposal on its post"
    );

    assert_rpc_ok(w.review_proposal(&theirs, "admit", &w.root_owner).await);
}

#[tokio::test]
async fn no_grant_but_a_live_scoped_one_confers_review() {
    let w = world().await;
    let post = w.post(&w.author, w.root, "private").await;
    // an open proposal under the root, for the proposal queue
    let visible = w.admitted_post(&w.author).await;
    w.stage(visible, &w.author).await;

    let elsewhere = seed(&w.pool, "elsewhere").await;
    grant_scoped_role(
        &w.pool,
        elsewhere.actor,
        MODERATOR_ROLE,
        SCOPE_KIND,
        w.other_root,
    )
    .await;
    let global = seed(&w.pool, "global").await;
    grant_role(&w.pool, global.actor, MODERATOR_ROLE).await;
    let revoked = seed(&w.pool, "revoked").await;
    let revoked_grant =
        grant_scoped_role(&w.pool, revoked.actor, MODERATOR_ROLE, SCOPE_KIND, w.root).await;
    let expired = seed(&w.pool, "expired").await;
    let expired_grant =
        grant_scoped_role(&w.pool, expired.actor, MODERATOR_ROLE, SCOPE_KIND, w.root).await;
    {
        let client = w.pool.get().await.unwrap();
        client
            .execute(
                "UPDATE role_grant SET revoked_at = NOW(), revoked_by = $2 WHERE id = $1",
                &[&revoked_grant, &w.root_owner.actor],
            )
            .await
            .unwrap();
        client
            .execute(
                "UPDATE role_grant SET created_at = NOW() - INTERVAL '2 hours', \
                 expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
                &[&expired_grant],
            )
            .await
            .unwrap();
    }

    for (label, who) in [
        ("another root", &elsewhere),
        ("a global grant row", &global),
        ("a revoked grant", &revoked),
        ("an expired grant", &expired),
    ] {
        // the pending post is unreadable to them, so the review masks
        assert_eq!(
            refusal(&w.review(post, "admit", who).await).0,
            404,
            "{label}"
        );
        assert!(
            w.run("cell_get", json!({"id": post}), who).await.is_err(),
            "{label}: read"
        );
        // the grants come through the request's loader, and neither queue
        // lists the root's pending post or proposal
        assert!(w.queue(who).await.is_empty(), "{label}: review queue");
        assert!(w.proposals(who).await.is_empty(), "{label}: proposal queue");
    }

    // a public admitted post they read: the review answers 403
    assert_eq!(
        refusal(&w.review(visible, "reject", &elsewhere).await),
        (403, Some(ERROR_CELL_REVIEW_FORBIDDEN)),
        "another root, a visible post"
    );
}

#[tokio::test]
async fn a_moderator_holds_no_manage_power() {
    let w = world().await;
    let post = w.post(&w.author, w.root, "private").await;
    assert_eq!(
        refusal(
            &w.run(
                "cell_policy_set",
                json!({"cell_id": w.root, "policy": null}),
                &w.moderator
            )
            .await
        ),
        (404, Some(ERROR_CELL_NOT_FOUND)),
        "policy set: the manage mask"
    );
    assert_eq!(
        refusal(
            &w.run(
                "cell_grant_create",
                json!({"cell_id": post, "level": "viewer",
                       "principal": {"kind": "actor", "actor_id": w.moderator.actor}}),
                &w.moderator,
            )
            .await
        ),
        (404, Some(ERROR_CELL_NOT_FOUND)),
        "grant create"
    );
    assert_eq!(
        refusal(
            &w.run("cell_delete", json!({"cell_id": post}), &w.moderator)
                .await
        ),
        (404, Some(ERROR_CELL_NOT_FOUND)),
        "delete"
    );
    assert_eq!(
        refusal(
            &w.run("cell_audit_list", json!({"cell_id": post}), &w.moderator)
                .await
        )
        .0,
        404,
        "audit list"
    );
}

/// A review by a moderator whose grant is revoked before the review commits is
/// refused 403 `role_revoked`, and the contribution stays pending: the
/// dispatcher reconfirms the request's role snapshot, `FOR SHARE`, just before
/// the commit. Twin of the TS lock pin in
/// `src/test/cross_backend/lock_pins.cross.test.ts`.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait"]
async fn a_review_across_a_revoke_of_the_moderators_grant_is_refused() {
    let w = world_on(DB.postgres_only().open().await).await;
    let post = w.post(&w.author, w.root, "private").await;
    let (played, reviewed, _) = fuz_testing::race!(
        &w.pool,
        first: |tx| async {
            // a revoke as both spines write one: the revokee's account row,
            // then the grant, stamped with its revoker
            tx.query(
                "SELECT id FROM account WHERE id = $1 FOR NO KEY UPDATE",
                &[&w.moderator.account.id],
            )
            .await?;
            tx.execute(
                "UPDATE role_grant SET revoked_at = NOW(), revoked_by = $2 WHERE id = $1",
                &[&w.moderator_grant, &w.root_owner.actor],
            )
            .await
        },
        second: w.review(post, "admit", &w.moderator).await
    );
    played.unwrap();
    assert_eq!(
        refusal(&reviewed),
        (403, Some(fuz_http::ROLE_REVOKED_REASON)),
        "{reviewed:?}"
    );
    let state: Option<String> = w
        .pool
        .get()
        .await
        .unwrap()
        .query_one("SELECT review_state FROM cell WHERE id = $1", &[&post])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        state.as_deref(),
        Some("pending"),
        "the post is still pending"
    );
    // the success row rolled back with the verdict; the refusal's one row is
    // written on the pool
    w.options.audit.drain_inflight().await;
    let rows: Vec<(String, Option<Uuid>, String)> = w
        .pool
        .get()
        .await
        .unwrap()
        .query(
            "SELECT event_type, account_id, metadata::text FROM audit_log
             WHERE outcome = 'failure' OR event_type = 'cell_review' ORDER BY seq",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "role_snapshot_refused");
    assert_eq!(rows[0].1, Some(w.moderator.account.id));
    assert_eq!(
        serde_json::from_str::<Value>(&rows[0].2).unwrap(),
        json!({
            "surface": "action",
            "name": "cell_review",
            "revoked_grant_ids": [w.moderator_grant.to_string()],
        })
    );
}

/// The post's row held, as a content write in flight holds it, beside another
/// writer in `tx`: the review reads its authority before that writer commits
/// and, once it has the row, writes after — the window the review verbs'
/// re-read under the root's scope lock and the caller's account row closes.
async fn hold_post(
    tx: &deadpool_postgres::Transaction<'_>,
    post: Uuid,
) -> Result<(), deadpool_postgres::tokio_postgres::Error> {
    tx.execute("SELECT id FROM cell WHERE id = $1 FOR UPDATE", &[&post])
        .await
        .map(drop)
}

/// A delete of `who`'s account as both spines write one: the tombstone first,
/// its grants left as they were.
async fn delete_account(
    tx: &deadpool_postgres::Transaction<'_>,
    who: &Account,
) -> Result<(), deadpool_postgres::tokio_postgres::Error> {
    tx.execute(
        "UPDATE account SET deleted_at = NOW() WHERE id = $1",
        &[&who.account.id],
    )
    .await?;
    tx.execute(
        "UPDATE actor SET deleted_at = NOW() WHERE account_id = $1",
        &[&who.account.id],
    )
    .await
    .map(drop)
}

impl World {
    /// The decisions recorded on `column` = `id`.
    async fn decisions(&self, column: &str, id: Uuid) -> i64 {
        self.pool
            .get()
            .await
            .unwrap()
            .query_one(
                &format!("SELECT count(*) FROM cell_review_decision WHERE {column} = $1"),
                &[&id],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// The failure rows, as `(event_type, account_id, metadata)`, once the
    /// pool writes have landed.
    async fn failure_rows(&self) -> Vec<(String, Option<Uuid>, Value)> {
        self.options.audit.drain_inflight().await;
        self.pool
            .get()
            .await
            .unwrap()
            .query(
                "SELECT event_type, account_id, metadata::text FROM audit_log
                 WHERE outcome = 'failure' ORDER BY seq",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| {
                let metadata: String = row.get(2);
                (
                    row.get(0),
                    row.get(1),
                    serde_json::from_str(&metadata).unwrap(),
                )
            })
            .collect()
    }
}

/// A review by the root's owner across a teardown of the root is refused 403
/// `role_revoked`, nothing decided, its one failure row naming no grant. The
/// owner's authority is no grant, so the pre-commit reconfirm holds nothing
/// here; the review takes the root's scope lock shared before any row, which
/// the teardown holds exclusive, and finds the root gone. Twin of the TS lock
/// pin in `src/test/cross_backend/lock_pins.cross.test.ts`.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait"]
async fn a_review_by_the_owner_across_a_teardown_of_the_root_is_refused() {
    let w = world_on(DB.postgres_only().open().await).await;
    let post = w.post(&w.author, w.root, "public").await;
    let (class, key) = fuz_auth::scope_advisory_lock_key(w.root);
    let (played, reviewed, _) = fuz_testing::race!(
        &w.pool,
        first: |tx| async {
            // a teardown as `cell_delete` writes one: the scope lock
            // exclusive, the grants at it revoked, then the root's tombstone
            tx.query("SELECT pg_advisory_xact_lock($1, $2)", &[&class, &key])
                .await?;
            tx.execute(
                "UPDATE role_grant SET revoked_at = NOW() WHERE scope_id = $1",
                &[&w.root],
            )
            .await?;
            tx.execute("UPDATE cell SET deleted_at = NOW() WHERE id = $1", &[&w.root])
                .await?;
            hold_post(&tx, post).await
        },
        second: w.review(post, "admit", &w.root_owner).await
    );
    played.unwrap();
    assert_eq!(
        refusal(&reviewed),
        (403, Some(fuz_http::ROLE_REVOKED_REASON)),
        "{reviewed:?}"
    );
    assert_eq!(w.decisions("cell_id", post).await, 0, "nothing decided");
    assert_eq!(
        w.failure_rows().await,
        vec![(
            "role_snapshot_refused".to_owned(),
            Some(w.root_owner.account.id),
            json!({"surface": "action", "name": "cell_review", "revoked_grant_ids": []}),
        )]
    );
}

/// A review by a moderator whose account is deleted while it runs is refused
/// 403 `role_revoked`, nothing decided: a delete leaves the grant as it was,
/// so the pre-commit reconfirm passes it; the review takes the caller's
/// account row `FOR SHARE` and reads its authority again under it. Its one
/// failure row names no grant.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait"]
async fn a_review_by_a_moderator_whose_account_is_deleted_in_flight_is_refused() {
    let w = world_on(DB.postgres_only().open().await).await;
    let post = w.post(&w.author, w.root, "public").await;
    let (played, reviewed, _) = fuz_testing::race!(
        &w.pool,
        first: |tx| async {
            hold_post(&tx, post).await?;
            delete_account(&tx, &w.moderator).await
        },
        second: w.review(post, "admit", &w.moderator).await
    );
    played.unwrap();
    assert_eq!(
        refusal(&reviewed),
        (403, Some(fuz_http::ROLE_REVOKED_REASON)),
        "{reviewed:?}"
    );
    assert_eq!(w.decisions("cell_id", post).await, 0, "nothing decided");
    assert_eq!(
        w.failure_rows().await,
        vec![(
            "role_snapshot_refused".to_owned(),
            Some(w.moderator.account.id),
            json!({"surface": "action", "name": "cell_review", "revoked_grant_ids": []}),
        )]
    );
}

/// The same for a proposal review: refused 403 `role_revoked` under the
/// caller's account row, nothing decided, its one failure row naming the
/// proposal verb and no grant.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait"]
async fn a_proposal_review_by_a_moderator_whose_account_is_deleted_in_flight_is_refused() {
    let w = world_on(DB.postgres_only().open().await).await;
    let post = w.admitted_post(&w.author).await;
    let proposal = w.stage(post, &w.author).await;
    let (played, reviewed, _) = fuz_testing::race!(
        &w.pool,
        first: |tx| async {
            hold_post(&tx, post).await?;
            delete_account(&tx, &w.moderator).await
        },
        second: w.review_proposal(&proposal, "admit", &w.moderator).await
    );
    played.unwrap();
    assert_eq!(
        refusal(&reviewed),
        (403, Some(fuz_http::ROLE_REVOKED_REASON)),
        "{reviewed:?}"
    );
    assert_eq!(
        w.decisions("proposal_id", id_of(&proposal["id"])).await,
        0,
        "nothing decided"
    );
    assert_eq!(
        w.failure_rows().await,
        vec![(
            "role_snapshot_refused".to_owned(),
            Some(w.moderator.account.id),
            json!({"surface": "action", "name": "cell_proposal_review", "revoked_grant_ids": []}),
        )]
    );
}
