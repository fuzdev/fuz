//! Cell RPC handlers + the self-contained [`build_cell_spec_set`].
//!
//! The generic verbs (`cell_create` / `cell_get` / `cell_update` /
//! `cell_delete` / `cell_list` / `cell_clone` / `cell_review` /
//! `cell_policy_set`) bound to canonical [`ActionSpec`]s. Consumers
//! concatenate [`build_cell_spec_set`] into their
//! [`fuz_actions::ActionRegistry`] exactly as they do
//! [`fuz_actions::auth_adapter::build_auth_spec_set`].
//!
//! Unlike the auth families (which live below `fuz_actions` and need the
//! `auth_adapter` lift), `fuz_cell` depends on `fuz_actions` directly and
//! builds its own specs — no adapter indirection.
//!
//! [`build_cell_spec_set`] also concatenates the `cell_grant_*`,
//! `cell_field_*`, and `cell_item_*` spec sets, and `cell_get` bundles the
//! forward fields + items (visibility-filtered, truncation-flagged).
//!
//! Cell write handlers emit their audit events in-tx (routing via
//! [`fuz_auth::AUDIT_EVENT_SPECS`]) atomically with the mutation. The wire
//! contract is the TS `cell_action_specs.ts` schemas.

use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_actions::action_context::ActionContext;
use fuz_actions::action_handler;
use fuz_actions::action_spec::ActionSpec;
use fuz_auth::{
    AuditEventType, AuditLogInput, AuthSpec, CredentialGate, IdAccess, ROLE_ADMIN,
    ROLE_GRANT_SCOPE_DESTROYED_REASON, RateLimitClass, RequestActorContext, RoleRegistry,
    emit_scope_teardown_audits, is_valid_fact_hash, query_role_grant_revoke_for_scope,
    query_scope_lock_exclusive, query_scope_lock_shared,
};
use fuz_db::ActionDb;
use fuz_db::is_pg_unique_violation;
use fuz_http::{
    InputShape, JsonrpcError, SAFE_INTEGER_MAX, parse_strict_params,
    parse_strict_params_allowing_null,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cell_grant_action_specs::{
    CellGrantCreateAuthorize, CellGrantRevokeAuthorize, grant_to_value,
};
use crate::cell_proposal_action_specs::{proposal_to_value, stage_proposal_op, with_proposal_id};
use crate::cell_ref_admission::require_new_refs_held;
use fuz_auth::account_queries::query_account_lock_live_parties;
use fuz_auth::actor_queries::query_actor_on_account;
use fuz_auth::role_grant_offer_queries::query_actor_authority_context;
use fuz_cell::cell_access_sql::{CellAccess, CellViewer, RootReviewer};
use fuz_cell::cell_field_queries::{query_cell_field_list_for_source, query_cell_field_set};
use fuz_cell::cell_grant_queries::query_cell_grants_for_caller_in_cells;
use fuz_cell::cell_item_queries::{query_cell_item_insert, query_cell_item_list_for_parent};
use fuz_cell::cell_proposal_schema::{CellProposalOp, CellProposalUpdateOp};
use fuz_cell::cell_queries::{
    CELL_LIST_LIMIT_DEFAULT, CELL_LIST_LIMIT_MAX, CellForViewer, CellForViewerWithReview,
    CellListParams, CellSetPolicyResult, query_cell_bump_revision, query_cell_create,
    query_cell_data_bytes, query_cell_delete, query_cell_for_viewer,
    query_cell_for_viewer_with_review, query_cell_get, query_cell_get_by_path, query_cell_list,
    query_cell_load_many_within, query_cell_lock_for_write, query_cell_set_policy,
    query_cell_set_review_state, query_cell_update, query_cell_visible_ids,
};
use fuz_cell::cell_review::{
    CELL_REVIEW_ADMITTED, CELL_REVIEW_PENDING, cell_review_is_decidable, cell_review_outcome,
};
use fuz_cell::cell_review_queries::{
    CellReviewDecisionCreate, query_cell_review_decision_create,
    query_cell_review_decisions_ending_with,
};
use fuz_cell::cell_review_schema::{
    CELL_REVIEW_REASON_LENGTH_MAX, CellReviewDecisionRow, normalize_review_reason,
};
use fuz_cell::cell_schema::{
    CellCloneInput, CellCreateInput, CellData, CellDeleteInput, CellGetInput, CellListInput,
    CellListOrderBy, CellListOrderDir, CellPolicy, CellPolicySetInput, CellReviewInput,
    CellReviewState, CellRow, CellUpdateInput,
};
use fuz_cell::error::CellError;

/// Consumer-injectable per-kind validator for cell `data` payloads.
///
/// The Rust twin of TS `CellActionDeps.validate_data`. Threaded into
/// [`build_cell_spec_set`] and called as `(kind, data)` — `kind` is the cell's
/// top-level `kind` column, so the validator dispatches on it:
///
/// - `cell_create`: the input's `kind` and `data`;
/// - `cell_update` (only when a `data` payload is present): the existing
///   cell's `kind` (write-once, so the update can't change it) and the new
///   `data`;
/// - `cell_clone`: the source's `kind` (a clone inherits it) and the
///   **post-merge** data, for the root and every cloned child.
///
/// It answers yes or no, never rewrites: the handler stores the caller's data
/// as sent. A shape failure maps to a `JsonrpcError` (the consumer returns
/// `fuz_http::invalid_params`). `None` = pass-through (no per-kind
/// validation). The check is pure (no DB / auth context), so it's a plain
/// `Arc<dyn Fn>`.
pub type CellDataValidator =
    Arc<dyn Fn(Option<&str>, &Value) -> Result<(), JsonrpcError> + Send + Sync>;

/// Which contribution write a [`CellContributionAuthorize`] is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellContributionOp {
    /// A `cell_create` (or each cell a `cell_clone` writes): the verdict
    /// decides whether the cell is born, and born `pending` or `admitted`.
    Create,
    /// A content write on an existing `admitted` contribution: the verdict
    /// decides only whether the write needs review (staged as a proposal) —
    /// edit authority itself stays the edit rule's.
    Edit,
}

impl CellContributionOp {
    /// The wire spelling — `"create"` / `"edit"`, the twin's `op` values.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Edit => "edit",
        }
    }
}

/// What a [`CellContributionAuthorize`] gates on.
///
/// Mirrors the input arg of TS `CellContributionAuthorize.authorize` (`op`,
/// `kind`, `data`, `parent_id`, `parent_kind`, `root_id`, `root_policy`).
/// Modeled on [`fuz_auth::role_grant_offer_action_specs::OfferCreateAuthorizeInput`].
#[derive(Debug, Clone)]
pub struct CellContributionAuthorizeInput {
    /// Whether this is a creation or an edit of an existing contribution.
    pub op: CellContributionOp,
    /// The cell's capability tag (the top-level `cell.kind` value, `Option`)
    /// — the input's on a create, the cell's own on an edit.
    pub kind: Option<String>,
    /// The `data` payload — the wire `data` on a create, the cell's `data` as
    /// the edit leaves it (a `cell_update`'s new `data`, else the stored one).
    pub data: Value,
    /// The immediate container. `None` = a root creation (parentless);
    /// `Some` = a contribution under that parent — on an edit, the cell's
    /// parent.
    pub parent_id: Option<Uuid>,
    /// The immediate container's `kind` column, read by the handler with the
    /// parent — so an authorizer checks the parent → child edge (which kinds
    /// may sit under which) without a read of its own. `None` for a root
    /// creation, for a parent that is typeless, and for an edit whose parent
    /// is gone.
    pub parent_kind: Option<String>,
    /// The governing root of the directory subtree, resolved by the handler
    /// from the parent (`parent.root_id ?? parent.id`) on a create, the cell's
    /// `root_id` on an edit. `None` for a root creation.
    pub root_id: Option<Uuid>,
    /// The governing root's contribution `policy` column — the handler reads
    /// the root in-tx and hands its policy over, so a directory-aware
    /// authorizer resolves `root_policy[kind]` **without a DB read of its
    /// own**. `None` for a root creation, and for a root that carries no
    /// policy (the authorizer's floor governs). A missing or soft-deleted root
    /// answers `cell_not_found` on a create, and needs review on an edit,
    /// before the authorizer runs.
    ///
    /// The policy is a manage-tier column, never the root's `data`: an editor
    /// grant can rewrite `data`, so a policy read from it would be the
    /// editor's to loosen.
    pub root_policy: Option<Value>,
}

/// A [`CellContributionAuthorize`]'s decision.
///
/// Folds the review outcome into the authority decision — one policy
/// resolution, not two. The Rust twin of the TS `CellContributionVerdict`
/// union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellContributionVerdict {
    /// On a create, refuse it: a **403** `cell_create_forbidden` (the parent
    /// was viewable, or it is a root creation — an unviewable parent is
    /// already 404-masked upstream, before the authorizer runs). On an edit,
    /// the write needs review (fail closed — the edit itself was already
    /// admitted by the edit gate).
    Deny,
    /// Admit the contribution. `review_required` decides review: on a
    /// create, `true` → born `pending` (awaits a `cell_review` admission) and
    /// `false` → born `admitted` at revision 0 (live immediately, e.g.
    /// reactions); on an edit of an `admitted` cell, `true` stages the write
    /// in the author's proposal and `false` writes it directly.
    Allow {
        /// Whether the contribution awaits a reviewer's decision.
        review_required: bool,
    },
}

/// Consumer-injectable authorization predicate for contributions — the Rust
/// twin of TS `CellContributionAuthorize`.
///
/// **Parent-aware**: on a create ([`CellContributionOp::Create`]) it gates
/// both roots (`parent_id = None`) and contributions (`parent_id = Some`),
/// returning a [`CellContributionVerdict`] that also carries the review
/// outcome. `cell_clone` consults it too: every cell a clone writes is a
/// parentless creation of the source's kind, asked as a root.
///
/// **Asked on edits** ([`CellContributionOp::Edit`]): a content write on an
/// `admitted` contribution — `cell_update` touching more than `visibility`,
/// a field or item write on it — asks whether the write needs review, unless
/// the caller is a global admin or manages the governing root. A reviewing
/// verdict (`Deny`, or `Allow` with `review_required`) stages the write in
/// the author's open proposal for the cell, leaving the live cell untouched;
/// an ungated one writes it directly. An authorizer answering edits as it
/// answers creates of the same kind under the same root is the common shape.
///
/// **Decides what decisions add up to** ([`Self::review_outcome`]): after
/// each review decision, the outcome of its target — a contribution's create
/// review, or a proposal — over every decision on it. The default is the
/// spine's [`cell_review_outcome`] (the latest verdict decides); a multi-step
/// policy (two reviewers must admit) overrides it.
///
/// **Object-safe** — dispatched as `Arc<dyn CellContributionAuthorize>` on the
/// cold contribution path (one DB-write request, vtable cost negligible).
/// Async via [`BoxFuture`] per the spine's dyn-trait carve-out.
///
/// On a create it runs AFTER the per-kind [`CellDataValidator`] (the
/// validator answers "is `data` well-formed?"; the authorizer answers "may
/// *this actor* create *this kind* here?") and AFTER the handler has resolved
/// `root_id` + `root_policy` from the parent (a `None` authorizer still
/// resolves `root_id` + 404-masks an unviewable parent or a missing or
/// soft-deleted root). Returns `CellContributionVerdict::Allow{..}` /
/// `CellContributionVerdict::Deny`, or `Err` for a hard error.
///
/// **The common path reads no database** — the governing root's policy arrives
/// in the input (`root_policy`), read in-tx by the handler. A policy needing
/// more (a content pre-screen, say) reads through `db`, the request's own
/// handle: every verb that asks has side effects, so it is the request
/// transaction, and the read sees the request's snapshot with no second pool
/// checkout. Run generic query functions over it with
/// [`fuz_db::action_db_dispatch!`]. **Read-only**: the authorizer decides, it
/// never writes — a write would commit or roll back with the contribution,
/// and nothing enforces this but the impl.
///
/// **The policy is opaque to the spine.** The authorizer that interprets a
/// root's `policy` is also what accepts one: [`Self::validate_policy`] runs on
/// every non-null policy write (a root's `cell_create`, `cell_policy_set`).
pub trait CellContributionAuthorize: Send + Sync {
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        input: &'a CellContributionAuthorizeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellContributionVerdict, JsonrpcError>>;

    /// Accept or refuse a root `policy` before it is written — the shape this
    /// authorizer's [`Self::authorize`] reads. Runs after the manage and
    /// root-only gates, so it decides validity alone, never authority; return
    /// `fuz_http::invalid_params` with [`ERROR_CELL_POLICY_INVALID`] (or a
    /// reason of the consumer's) for a policy it can't interpret.
    ///
    /// The default refuses every policy (`cell_policy_unsupported`, the answer
    /// given when no authorizer is mounted): an authorizer that reads no policy
    /// stores none, so a root never carries a policy nothing enforces.
    ///
    /// # Errors
    ///
    /// The refusal, as the `JsonrpcError` the write answers with.
    fn validate_policy(&self, policy: &Value) -> Result<(), JsonrpcError> {
        let _ = policy;
        Err(cell_policy_unsupported())
    }

    /// What a review target's decisions add up to — `Pending` (undecided; a
    /// proposal stays open), `Admitted`, or `Rejected` — after each new
    /// decision, in the reviewing transaction. Read-only, as
    /// [`Self::authorize`] is.
    ///
    /// The default is the spine's [`cell_review_outcome`]: the latest verdict
    /// decides.
    ///
    /// A rule counts distinct accounts, at the current revision: the input
    /// holds only the decisions made at the target's current revision (the
    /// cell's for a create review, the proposal's for a proposal review), so
    /// an admit made before the target changed counts toward nothing. One
    /// account's two actors are one reviewer.
    /// A decision names its acting actor (`decided_by`); resolve each to its
    /// account through `db` — the request transaction, as
    /// [`Self::authorize`]'s — before counting.
    ///
    /// # Errors
    ///
    /// A hard error, answered as the review verb's error (the decision rolls
    /// back with it).
    fn review_outcome<'a>(
        &'a self,
        input: &'a CellReviewOutcomeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<CellReviewState, JsonrpcError>> {
        let _ = db;
        Box::pin(async move { Ok(cell_review_outcome(&input.decisions)) })
    }
}

/// What a review decision decides: a contribution's own create review
/// (`cell_review`), or a proposal (`cell_proposal_review`). Twin of the TS
/// `CellReviewTarget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellReviewTarget {
    Create,
    Proposal,
}

/// The input [`CellContributionAuthorize::review_outcome`] decides on. Twin of
/// the TS `CellReviewOutcomeInput`.
#[derive(Debug, Clone)]
pub struct CellReviewOutcomeInput {
    /// What the decisions decide.
    pub target: CellReviewTarget,
    /// The governing root's contribution `policy` (`None` = none), read in-tx.
    pub root_policy: Option<Value>,
    /// The target's decisions at its current revision (`decided_revision` the
    /// cell's `revision` for a create review, the proposal's `revision` for a
    /// proposal review), oldest first, the new one last. A decision made at an
    /// earlier revision decided a target that has since changed, so none
    /// reaches the seam.
    pub decisions: Vec<CellReviewDecisionRow>,
}

/// A review target's outcome after a new decision: the mounted authorizer's
/// [`CellContributionAuthorize::review_outcome`], else the spine default
/// ([`cell_review_outcome`]). Twin of the TS `resolve_cell_review_outcome`.
pub(crate) async fn resolve_cell_review_outcome(
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
    input: &CellReviewOutcomeInput,
    db: &ActionDb<'_>,
) -> Result<CellReviewState, JsonrpcError> {
    match authorizer {
        Some(authorize) => authorize.review_outcome(input, db).await,
        None => Ok(cell_review_outcome(&input.decisions)),
    }
}

// -- Error reasons (mirror TS `cell_action_specs.ts`) -----------------------

/// Cell id/path did not resolve, or the caller can't view it (IDOR mask).
pub const ERROR_CELL_NOT_FOUND: &str = "cell_not_found";
/// Non-admin caller supplied a `path` write.
pub const ERROR_CELL_PATH_ADMIN_ONLY: &str = "cell_path_admin_only";
/// A `path` write collided with an existing active cell's path.
pub const ERROR_CELL_PATH_TAKEN: &str = "cell_path_taken";
/// Non-manage-tier caller tried to change `cell.visibility`.
pub const ERROR_CELL_VISIBILITY_MANAGE_ONLY: &str = "cell_visibility_manage_only";
/// `cell_get` input lacked both `id` and `path`.
pub const ERROR_CELL_GET_REQUIRES_ID_OR_PATH: &str = "cell_get_requires_id_or_path";
/// Null-auth `cell_list` caller passed a `created_by` filter.
pub const ERROR_CELL_LIST_CREATED_BY_REQUIRES_AUTH: &str = "cell_list_created_by_requires_auth";
/// Null-auth `cell_list` caller passed `shared_with: 'me'`.
pub const ERROR_CELL_LIST_SHARED_WITH_REQUIRES_AUTH: &str = "cell_list_shared_with_requires_auth";
/// Wire-supplied `data` carried a `"kind"` key.
///
/// `kind` is the top-level `cell.kind` column (single source of truth), so a
/// `kind` inside `data` is rejected fail-loud on `cell_create` /
/// `cell_update` / `cell_clone`.
pub const ERROR_CELL_KIND_IN_DATA: &str = "cell_kind_in_data";

/// `cell_create` was given an empty-string `kind`.
///
/// `kind` is a non-empty capability tag or absent — `None` is the typeless
/// state, so `""` (a tag that tags nothing) is rejected fail-loud, keeping
/// `kind` a clean `null | non-empty-string` on both spines.
pub const ERROR_CELL_KIND_EMPTY: &str = "cell_kind_empty";

/// The parent-aware [`CellContributionAuthorize`] returned
/// [`CellContributionVerdict::Deny`] on a create for a
/// **viewable** parent (or a root creation).
///
/// "You see it, you can't contribute here." A **403** `forbidden`, distinct
/// from the create-path **404** mask used when the parent itself isn't viewable.
pub const ERROR_CELL_CREATE_FORBIDDEN: &str = "cell_create_forbidden";

/// `cell_review` caller can view the contribution but lacks review
/// authority over its governing root (not admin, not the root's owner, not a
/// moderator of the root).
///
/// A **403** `forbidden`. The author can view their own pending contribution,
/// so they reach this gate — and are denied here, which is the anti-self-
/// admission guard (`review_state` is not author-writable). `cell_proposal_review`
/// answers it too, to a proposal's author.
pub const ERROR_CELL_REVIEW_FORBIDDEN: &str = "cell_review_forbidden";

/// A moderator of the governing root ([`RootReviewer::Moderator`]) deciding a
/// contribution or proposal one of their own account's actors authored.
///
/// A **403** `forbidden`, on `cell_review` (the contribution's `created_by`)
/// and `cell_proposal_review` (the proposal's `created_by`, or the
/// contribution's — a moderator decides nothing changing their own post).
/// Accounts are compared, so a moderator's second actor is no way around it;
/// a NULL author is no one's. A manager (a global admin or the root's owner)
/// is not refused. Mirrors TS `ERROR_CELL_REVIEW_OWN_CONTRIBUTION`.
pub const ERROR_CELL_REVIEW_OWN_CONTRIBUTION: &str = "cell_review_own_contribution";

/// A non-admin write's `data` introduces a fact ref the acting actor does not
/// hold.
///
/// A **403** `forbidden`. A ref is new when the write's derived refs carry a
/// hash its base doesn't — nothing on `cell_create`, the cell's current refs
/// on `cell_update`, the source row's refs on `cell_clone` — and held when the
/// acting actor has put the fact's bytes (a `fact_holder` row). The answer
/// reads holder rows only, so it is the same for a fact that is stored and one
/// that isn't. The gate is the `cell_ref_admission` module.
pub const ERROR_CELL_REF_NOT_HELD: &str = "cell_ref_not_held";

/// `cell_clone` would copy more than one call may.
///
/// A **400**. Past [`CELL_RELATIONS_BUNDLE_LIMIT`] fields or items, or
/// [`CELL_CLONE_DATA_BYTES_MAX`] of `data`, the patched root's included. Only what the
/// caller may view is counted, so the answer says nothing of hidden children.
pub const ERROR_CELL_CLONE_TOO_LARGE: &str = "cell_clone_too_large";

/// `cell_review` target has no governing root (`root_id` is null) — it is a
/// root or an unparented cell, not a gated contribution, so there is nothing to
/// review. A **400** `invalid_params`.
pub const ERROR_CELL_NOT_A_CONTRIBUTION: &str = "cell_not_a_contribution";

/// `cell_review` names a transition the target's `review_state` doesn't allow.
///
/// An admission of a contribution that is not `pending` (admitted or rejected
/// already, or never reviewed), or a rejection of one that is neither
/// `pending` nor `admitted` (rejected already, or never reviewed).
///
/// A **400** `invalid_params`, answered to a caller holding review
/// authority over the governing root (the 404 mask and the 403 come first),
/// ahead of [`ERROR_CELL_REVIEW_STALE`].
pub const ERROR_CELL_NOT_PENDING: &str = "cell_not_pending";

/// `cell_review`'s `expected_revision` is not the contribution's
/// `revision`: a content write landed after the reviewer read it, so the
/// decision would cover content they never reviewed.
///
/// A **409** `conflict`, answered when the transition itself is allowed (a
/// refused transition is [`ERROR_CELL_NOT_PENDING`] whatever the revision).
/// The reviewer re-reads the cell and decides on what it now holds.
pub const ERROR_CELL_REVIEW_STALE: &str = "cell_review_stale";

/// A policy write (a root `cell_create` carrying one, or `cell_policy_set`)
/// targeted a cell with a parent. Only a root carries a contribution policy.
/// A **400** `invalid_params`.
pub const ERROR_CELL_POLICY_ROOT_ONLY: &str = "cell_policy_root_only";

/// A non-null policy write found nothing to interpret it.
///
/// No contribution authorizer is mounted, or the mounted one's
/// [`CellContributionAuthorize::validate_policy`] keeps the default. The policy is
/// opaque to the spine, so with nothing to interpret it the write is refused
/// rather than stored inert. A **400** `invalid_params`.
pub const ERROR_CELL_POLICY_UNSUPPORTED: &str = "cell_policy_unsupported";

/// The conventional reason a [`CellContributionAuthorize::validate_policy`] refuses a
/// policy it can't interpret with. The spine never answers it itself.
pub const ERROR_CELL_POLICY_INVALID: &str = "cell_policy_invalid";

/// `cell_create` keys whose TS twin is `optional(nullable(…))`, so an
/// explicit `null` is a spelling of "absent" rather than a refusal.
///
/// Every other key on the input — `visibility` and `acting` included — is
/// `optional` alone, and `fuz_http::parse_strict_params_allowing_null` holds
/// those to the same `-32602` the twin gives.
const CELL_CREATE_NULLABLE: &[&str] = &["kind", "path", "parent_id", "policy"];

/// `cell_policy_set` keys whose TS twin is `nullable(...)` — `policy: null`
/// clears the root's policy.
const CELL_POLICY_SET_NULLABLE: &[&str] = &["policy"];

/// `cell_update` keys whose TS twin admits `null`. `path` is the tri-state
/// write (absent keeps, `null` clears, a string sets), so `null` is the
/// clearing spelling and not an absent value.
const CELL_UPDATE_NULLABLE: &[&str] = &["path"];

/// Upper bound on `cell.path` length (mirrors the TS `CellPath` brand:
/// `.min(1).max(256)`). The cell layer imposes no path *grammar* — only
/// non-empty + a sane ceiling.
pub const CELL_PATH_LENGTH_MAX: usize = 256;

/// Upper bound on a wire `kind`, in UTF-16 code units.
///
/// Applies on `cell_create` and to the `cell_list` filter (mirrors the TS
/// `CELL_KIND_LENGTH_MAX`). The cell layer imposes no `kind` *grammar*; the
/// tag is copied into every audit row the cell's mutations write, so it is
/// bounded where it enters. The same value as `fuz_cell`'s
/// `CELL_FIELD_NAME_LENGTH_MAX`.
pub const CELL_KIND_LENGTH_MAX: usize = 64;

/// Cap on the forward fields / items bundled into a `cell_get` response
/// (mirrors the TS `CELL_RELATIONS_BUNDLE_LIMIT`).
///
/// Beyond it the relation is `*_truncated: true` and the client paginates
/// via the explicit `cell_field_list` / `cell_item_list` verbs.
///
/// Also the most fields, and the most items, one `cell_clone` copies; past it
/// the clone is [`ERROR_CELL_CLONE_TOO_LARGE`].
pub const CELL_RELATIONS_BUNDLE_LIMIT: i64 = 500;

/// Bound on the `data` one `cell_clone` writes: the new root's, its patch
/// merged, and in a deep clone each item's child, in bytes of jsonb text
/// (mirrors the TS `CELL_CLONE_DATA_BYTES_MAX`).
///
/// About a request body ([`fuz_http::DEFAULT_BODY_LIMIT_BYTES`]), so a clone,
/// which spends the same budget as a create, can't write many times what a
/// create can, nor grow a cell one patch at a time. jsonb text can exceed the
/// body a cell was written from, so a cell near the limit may not clone. Past
/// it the clone is [`ERROR_CELL_CLONE_TOO_LARGE`].
pub const CELL_CLONE_DATA_BYTES_MAX: i64 = 1024 * 1024;

/// Cap on a `cell_field_list` / `cell_item_list` page, forward and reverse
/// alike (mirrors the TS `CELL_RELATION_LIST_LIMIT_MAX`).
pub const CELL_RELATION_LIST_LIMIT_MAX: i64 = 500;

/// The page size a `cell_field_list` / `cell_item_list` call omitting `limit` gets.
///
/// Forward and reverse alike (mirrors the TS
/// `CELL_RELATION_LIST_LIMIT_DEFAULT`). Both lists are public reads, so an
/// omitted limit never means unbounded.
pub const CELL_RELATION_LIST_LIMIT_DEFAULT: i64 = 50;

// -- Small shared helpers ---------------------------------------------------

/// The shared `cell_not_found` 404 (IDOR mask — miss and unauthorized
/// share one shape).
pub(crate) fn cell_not_found() -> JsonrpcError {
    fuz_http::not_found("cell", Some(ERROR_CELL_NOT_FOUND))
}

/// The `cell_review` refusal of a transition the contribution's state
/// doesn't allow.
fn cell_not_pending() -> JsonrpcError {
    fuz_http::invalid_params("cell is not pending review", Some(ERROR_CELL_NOT_PENDING))
}

/// The refusal of a policy write nothing can interpret.
fn cell_policy_unsupported() -> JsonrpcError {
    fuz_http::invalid_params(
        "cell.policy needs a create authorizer that accepts it",
        Some(ERROR_CELL_POLICY_UNSUPPORTED),
    )
}

/// The refusal of a policy write on a cell with a parent.
fn cell_policy_root_only() -> JsonrpcError {
    fuz_http::invalid_params(
        "cell.policy is set only on a root (a cell without a parent)",
        Some(ERROR_CELL_POLICY_ROOT_ONLY),
    )
}

/// Validate a non-null policy write through the mounted authorizer:
/// `cell_policy_unsupported` with none mounted, else its `validate_policy`.
fn validate_policy_write(
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
    policy: &CellPolicy,
) -> Result<(), JsonrpcError> {
    let Some(authorize) = authorizer else {
        return Err(cell_policy_unsupported());
    };
    authorize.validate_policy(policy.as_value())
}

/// Validate an optional list `limit` (`1..=max` when present) for the list
/// verb `method` — the relation lists, `cell_list` and `cell_audit_list` — the twin of its
/// `pipe(number, integer, min_value(1), max_value(max))`.
pub(crate) fn validate_list_limit(
    limit: Option<i64>,
    max: i64,
    method: &str,
) -> Result<(), JsonrpcError> {
    if let Some(n) = limit
        && !(1..=max).contains(&n)
    {
        return Err(fuz_http::invalid_input_params(
            &format!("{method} limit must be 1-{max}"),
            None,
        ));
    }
    Ok(())
}

/// Validate an optional list `offset` (`0..=SAFE_INTEGER_MAX` when present)
/// for the list verb `method`, the twin of its
/// `pipe(number, safe_integer, min_value(0))` — `safe_integer` refuses past
/// `Number.MAX_SAFE_INTEGER`.
pub(crate) fn validate_list_offset(offset: Option<i64>, method: &str) -> Result<(), JsonrpcError> {
    if offset.is_some_and(|n| !(0..=SAFE_INTEGER_MAX).contains(&n)) {
        return Err(fuz_http::invalid_input_params(
            &format!("{method} offset must be 0-{SAFE_INTEGER_MAX}"),
            None,
        ));
    }
    Ok(())
}

/// Whether a level reaches edit: `Edit` or `Manage`.
pub(crate) const fn access_edits(access: CellAccess) -> bool {
    matches!(access, CellAccess::Edit | CellAccess::Manage)
}

/// The one read and the gate every tier below shares: the cell at `cell_id`
/// with the caller's level on it, in one statement
/// ([`query_cell_for_viewer`]), refused with the same [`cell_not_found`] for
/// a miss (a missing or soft-deleted id) and for a level `admits` refuses.
/// The tier wrappers say why that mask is the point. Twin of the TS
/// `require_cell_access`.
async fn require_cell_access<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    cell_id: Uuid,
    admits: fn(CellAccess) -> bool,
) -> Result<CellForViewer, JsonrpcError> {
    let read = query_cell_for_viewer(client, auth, cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    match read {
        Some(read) if admits(read.access) => Ok(read),
        _ => Err(cell_not_found()),
    }
}

/// Load the cell at `cell_id` and gate the caller on edit
/// ([`CellAccess::Edit`] or [`CellAccess::Manage`]), 404-masking a miss and a
/// denial alike, in one query. Returns the loaded row and the level.
///
/// The write tier: `cell_update`, the `source` a `cell_field_set` /
/// `cell_field_delete` writes, and the `parent` every `cell_item_*` mutation
/// writes; `cell_delete` is the manage tier ([`require_manageable_cell`]).
/// Denial is [`cell_not_found`] rather than a 403 because a 403 confirms the
/// row exists — a caller with no authority could otherwise walk ids and read a
/// private cell's existence off the difference between the two answers, so
/// miss and deny carry one wire shape (the IDOR mask), as on the TS twin.
///
/// The row and level come back so a caller that needs them — `cell_update`'s
/// visibility check — doesn't re-read; a caller that wants only the gate
/// drops them.
pub(crate) async fn require_editable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForViewer, JsonrpcError> {
    require_cell_access(client, Some(auth), cell_id, access_edits).await
}

/// Load the cell at `cell_id` and gate an authenticated caller on view (a
/// level above [`CellAccess::None`]), 404-masking a miss and a denial alike,
/// in one query. Returns the loaded row and the level.
///
/// The read tier of the paths that already hold an actor: `cell_create`'s
/// parent, `cell_clone`'s source, `cell_policy_set`'s target, and the far
/// endpoint a write links to (`cell_field_set`'s `target`,
/// `cell_item_insert`'s `child`). That endpoint check is what keeps a link
/// from being an existence oracle — without it a caller could point a field at
/// any id and read the answer off whether the write succeeded. The denial
/// carries the same mask, for the reason [`require_editable_cell`] gives.
/// `cell_review`'s target goes through [`require_review_authority`] instead.
///
/// [`require_viewable_cell_optional_auth`] is this gate for the public reads,
/// which admit an unauthenticated caller.
pub(crate) async fn require_viewable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForViewer, JsonrpcError> {
    require_viewable_cell_optional_auth(client, Some(auth), cell_id).await
}

/// Load the cell at `cell_id` and gate a possibly-unauthenticated caller on
/// view, 404-masking a miss and a denial alike, in one query. Returns the
/// loaded row and the level.
///
/// The public-read call sites of this tier — the four bidirectional
/// endpoints of `cell_field_list` / `cell_item_list`, whose specs are
/// `optional_identity`. Not every `optional_identity` read routes here:
/// `cell_get` reads with the review answers too, for the steward arm and its
/// `can_edit` / `can_grant` flags, and `cell_list` has no per-id gate at all
/// (its visibility predicate lives in the query).
///
/// A missing id and a hidden one cost the same one query. The mask is
/// [`require_editable_cell`]'s, and it carries the most weight here — these
/// are the reads an anonymous prober can reach.
pub(crate) async fn require_viewable_cell_optional_auth<
    C: deadpool_postgres::GenericClient + ?Sized,
>(
    client: &C,
    auth: Option<&RequestActorContext>,
    cell_id: Uuid,
) -> Result<CellForViewer, JsonrpcError> {
    require_cell_access(client, auth, cell_id, |access| access != CellAccess::None).await
}

/// Whether a caller reads a cell it was read for
/// ([`query_cell_for_viewer_with_review`]): its view, or, where it has none,
/// the steward arm — a reviewer of the governing root reading a pending or
/// rejected contribution.
///
/// The read a reviewer reads through: `cell_get`, `cell_review`'s mask for a
/// caller without review authority, `cell_review_list`'s, and what the review
/// verbs' outputs show. It is **not** for `cell_clone`'s source, a
/// contribution's parent, the relation endpoint gates, or the grant paths —
/// those keep the view rule alone
/// ([`cell_steward_sql`](fuz_cell::cell_access_sql::cell_steward_sql) says
/// why), so a later sweep must not route them here. Twin of the TS
/// `cell_read_admits`.
pub(crate) fn cell_read_admits(read: &CellForViewerWithReview) -> bool {
    read.access != CellAccess::None || read.steward
}

/// Load the cell at `cell_id` and gate the caller on manage
/// ([`CellAccess::Manage`]: a global admin or the owner), 404-masking a miss
/// and a denial alike, in one query. Returns the loaded row and the level.
///
/// The manage tier — `cell_delete`, `cell_audit_list`, `cell_policy_set`,
/// and the `cell_grant_create` / `cell_grant_list` ACL surfaces. Manage is
/// not a grant level. A viewer or an editor gets the same [`cell_not_found`] mask a
/// stranger does, though either may read the cell: the 404 keeps one refusal
/// shape across the tier, so a manage verb's answer never differs by what
/// grant the caller holds, as on the TS twin.
pub(crate) async fn require_manageable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForViewer, JsonrpcError> {
    require_cell_access(client, Some(auth), cell_id, |access| {
        access == CellAccess::Manage
    })
    .await
}

/// Whether a content write by `auth` to an `admitted` contribution `cell`
/// must be reviewed first — staged in a proposal rather than written. Only an
/// admitted cell asks: a write on an unreviewed, `pending`, or `rejected`
/// cell is direct (`false` without asking).
///
/// In order:
///
/// 1. a global admin → no;
/// 2. no authorizer mounted → no (the open create admits unreviewed; the
///    same rule);
/// 3. a missing or soft-deleted governing root → yes (fail closed: there is
///    no policy to ask);
/// 4. a manager of the governing root (its [`CellAccess`] is `Manage`) → no;
/// 5. else the authorizer, asked with [`CellContributionOp::Edit`] over the
///    cell's kind, parent, and root policy, and `data` as the write leaves it:
///    `Allow` with `review_required` → yes, `Deny` → yes (fail closed —
///    edit authority itself stays the edit rule's, the verdict decides only
///    review), `Allow` without → no.
///
/// The root and the parent are read in-tx, as a create reads them; the
/// parent whether live or not, for its write-once `kind`. `cell` is the row
/// as [`query_cell_lock_for_write`] read it. Twin of TS
/// `cell_edit_needs_review`.
pub(crate) async fn cell_edit_needs_review<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    db: &ActionDb<'_>,
    auth: &RequestActorContext,
    cell: &CellRow,
    data: &Value,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<bool, JsonrpcError> {
    if cell.review_state.as_deref() != Some(CELL_REVIEW_ADMITTED) {
        return Ok(false);
    }
    if auth.has_scoped_role(ROLE_ADMIN, None) {
        return Ok(false);
    }
    let Some(authorize) = authorizer else {
        return Ok(false);
    };
    // a reviewed cell is a contribution, so it has a root; none is a missing one
    let read = match cell.root_id {
        Some(root_id) => query_cell_for_viewer(client, Some(auth), root_id)
            .await
            .map_err(|e| map_cell_error(e, false))?,
        None => None,
    };
    let Some(CellForViewer { cell: root, access }) = read else {
        return Ok(true);
    };
    if access == CellAccess::Manage {
        return Ok(false);
    }
    let parent_kind = match cell.parent_id {
        Some(parent_id) if parent_id == root.id => root.kind.clone(),
        Some(parent_id) => query_cell_kind_any(client, parent_id).await?,
        None => None,
    };
    let authz_input = CellContributionAuthorizeInput {
        op: CellContributionOp::Edit,
        kind: cell.kind.clone(),
        data: data.clone(),
        parent_id: cell.parent_id,
        parent_kind,
        root_id: Some(root.id),
        root_policy: root.policy,
    };
    Ok(match authorize.authorize(auth, &authz_input, db).await? {
        CellContributionVerdict::Deny => true,
        CellContributionVerdict::Allow { review_required } => review_required,
    })
}

/// A cell's `kind`, live or soft-deleted (`None` for a typeless cell or a
/// missing row) — an edit's `parent_kind`, which is write-once.
async fn query_cell_kind_any<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    id: Uuid,
) -> Result<Option<String>, JsonrpcError> {
    let row = client
        .query_opt("SELECT kind FROM cell WHERE id = $1", &[&id])
        .await
        .map_err(|e| fuz_http::internal_error_with_source("cell kind read failed", &e))?;
    Ok(row.and_then(|row| row.get(0)))
}

/// How a content verb goes on after [`begin_content_write`].
pub(crate) enum ContentWrite {
    /// Write the cell directly (and move its `revision`), under the lock.
    /// Carries the row as locked.
    Direct(Box<CellRow>),
    /// Stage the write in the caller's proposal ([`stage_proposal_op`]).
    /// Carries the row as locked.
    Stage(Box<CellRow>),
}

/// Lock the cell a write targets and gate the caller on edit again: the cell
/// row under [`query_cell_lock_for_write`] (a cell deleted since its gate is
/// the 404 mask), then the caller's level read again after the lock (a grant
/// revoked since the unlocked gate is the same 404 mask). Returns the locked
/// row and the level read under the lock, which every later decision of the
/// write reads.
///
/// Called after the verb's edit gate and its own input checks; the lock is
/// the write's first on the cell row, so a review decision and the write take
/// turns there and a write never lands unreviewed on a cell admitted under
/// it.
///
/// The level is a second statement after the lock ([`query_cell_for_viewer`]),
/// never a column of the locking `SELECT`: at READ COMMITTED a lock that
/// waited re-reads only the row it locked, while a subquery on `cell_grant`
/// keeps the statement's first snapshot, so a grant revoked during the wait
/// would still admit.
pub(crate) async fn lock_editable_cell<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
) -> Result<CellForViewer, JsonrpcError> {
    let cell = query_cell_lock_for_write(client, cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)?;
    let read = query_cell_for_viewer(client, Some(auth), cell.id)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    match read {
        Some(read) if access_edits(read.access) => Ok(CellForViewer {
            cell,
            access: read.access,
        }),
        _ => Err(cell_not_found()),
    }
}

/// Lock the cell a content write targets ([`lock_editable_cell`]) and decide
/// its path: [`cell_edit_needs_review`] over the locked row, with `data` the
/// cell's `data` once the write lands (`None` = unchanged).
pub(crate) async fn begin_content_write<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    db: &ActionDb<'_>,
    auth: &RequestActorContext,
    cell_id: Uuid,
    data: Option<&Value>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<ContentWrite, JsonrpcError> {
    let CellForViewer { cell, .. } = lock_editable_cell(client, auth, cell_id).await?;
    plan_content_write(client, db, auth, cell, data, authorizer).await
}

/// Decide where a content write on the locked `cell` goes:
/// [`cell_edit_needs_review`] over it, with `data` the cell's `data` once the
/// write lands (`None` = unchanged).
async fn plan_content_write<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    db: &ActionDb<'_>,
    auth: &RequestActorContext,
    cell: CellRow,
    data: Option<&Value>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<ContentWrite, JsonrpcError> {
    let data = data.unwrap_or(&cell.data);
    let needs_review = cell_edit_needs_review(client, db, auth, &cell, data, authorizer).await?;
    Ok(if needs_review {
        ContentWrite::Stage(Box::new(cell))
    } else {
        ContentWrite::Direct(Box::new(cell))
    })
}

/// Move a cell's `revision` on by one after a direct content write made
/// through a sibling table (a field on the cell, an item under it). A cell
/// deleted since its lock can't be — the lock holds — so a miss is the 404
/// mask.
pub(crate) async fn bump_cell_revision<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    cell_id: Uuid,
) -> Result<i32, JsonrpcError> {
    query_cell_bump_revision(client, cell_id, None)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)
}

/// Serialize a row to its `CellJson` wire value.
pub(crate) fn cell_to_value(row: &CellRow) -> Result<Value, JsonrpcError> {
    serde_json::to_value(row)
        .map_err(|e| fuz_http::internal_error_with_source("cell serialize failed", &e))
}

/// Emit a cell-domain audit event for the caller, routing per
/// [`fuz_auth::AUDIT_EVENT_SPECS`] (in-tx on success — atomic with the
/// mutation). Shared by the grant / field / item handlers too; `metadata`
/// is the per-event envelope (IDs, plus the policies `cell_policy_set`
/// records). `db` must be the handler's tx client so the audit row commits
/// with the state row.
pub(crate) async fn emit_cell_audit<C: deadpool_postgres::GenericClient + ?Sized>(
    ctx: &ActionContext<'_>,
    db: &C,
    auth: &RequestActorContext,
    event_type: AuditEventType,
    metadata: Value,
) -> Result<(), JsonrpcError> {
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(event_type)
            .actor(auth.actor.id)
            .account(auth.account.id)
            .ip(ctx.client_ip.clone())
            .metadata(metadata),
    )
    .await
}

/// Build the `{cell_id, kind?, path?}` envelope shared by `cell_create` /
/// `cell_update` / `cell_delete` audit rows (mirrors the TS
/// `CellAuditMetadata`). `kind` / `path` are omitted when absent.
fn cell_mutation_metadata(row: &CellRow) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("cell_id".to_owned(), json!(row.id));
    if let Some(kind) = &row.kind {
        map.insert("kind".to_owned(), json!(kind));
    }
    if let Some(path) = &row.path {
        map.insert("path".to_owned(), json!(path));
    }
    Value::Object(map)
}

/// Map a [`CellError`] to a JSON-RPC error. On a path-bearing write, a
/// unique violation is the `idx_cell_path_unique` collision → `conflict`
/// (409); everything else is an opaque internal error.
pub(crate) fn map_cell_error(err: CellError, path_write: bool) -> JsonrpcError {
    match err {
        CellError::Db(e) if path_write && is_pg_unique_violation(&e) => {
            fuz_http::conflict("cell.path is already taken", Some(ERROR_CELL_PATH_TAKEN))
        }
        CellError::Db(e) => fuz_http::internal_error_with_source("cell query failed", &e),
        decode @ (CellError::Decode(_) | CellError::DecodeJson { .. }) => {
            fuz_http::internal_error_with_source("cell row decode failed", &decode)
        }
    }
}

/// Reject a `path` write outside `[1, CELL_PATH_LENGTH_MAX]` characters
/// (mirrors the TS `CellPath` brand). The wire structs are duck-typed
/// (no schema layer on the Rust spine), so length is
/// enforced here in the handler. The count is UTF-16 code units, which is
/// what `String.length` — and so the brand's `bounded_string` — measures, so
/// an astral-plane character costs two on both spines.
fn validate_cell_path(path: &str) -> Result<(), JsonrpcError> {
    let len = path.encode_utf16().count();
    if len == 0 || len > CELL_PATH_LENGTH_MAX {
        return Err(fuz_http::invalid_input_params(
            "cell.path must be 1-256 characters",
            None,
        ));
    }
    Ok(())
}

/// Reject a wire `kind` longer than [`CELL_KIND_LENGTH_MAX`].
///
/// Mirrors the TS `bounded_string({max: CELL_KIND_LENGTH_MAX})` on `cell_create` and
/// the `cell_list` filter. Like [`validate_cell_path`], the count is UTF-16
/// code units, and the refusal is a schema-shaped `invalid_params` with no
/// reason. An empty `kind` passes here: `cell_create` refuses it separately
/// (`cell_kind_empty`), and as a `cell_list` filter it matches nothing.
fn validate_cell_kind_length(kind: &str) -> Result<(), JsonrpcError> {
    if kind.encode_utf16().count() > CELL_KIND_LENGTH_MAX {
        return Err(fuz_http::invalid_input_params(
            "cell.kind must be at most 64 characters",
            None,
        ));
    }
    Ok(())
}

/// Reject a `cell_list` `ref` filter that isn't a wire fact hash (mirrors the
/// TS `FactHashSchema`). The wire key is `ref` — `ref_hash` is the Rust field
/// name behind serde's rename — so the message names `ref`. Refusing here
/// rather than running the filter keeps an off-grammar address from reading
/// as an honest empty page on one spine and `invalid_params` on the other.
fn validate_cell_list_ref(ref_hash: &str) -> Result<(), JsonrpcError> {
    if !is_valid_fact_hash(ref_hash) {
        return Err(fuz_http::invalid_input_params(
            "cell_list ref must be a blake3 fact hash",
            None,
        ));
    }
    Ok(())
}

/// Reject a `"kind"` key inside a wire-supplied `data` object (single source
/// of truth — `kind` is the top-level `cell.kind` column). Fail-loud, applied
/// to `cell_create` / `cell_update` / `cell_clone` data inputs. A non-object
/// `data` (or one without the key) passes.
pub(crate) fn reject_kind_in_data(data: &Value) -> Result<(), JsonrpcError> {
    if data.get("kind").is_some() {
        return Err(fuz_http::invalid_params(
            "cell.data must not contain `kind` (it is a top-level field)",
            Some(ERROR_CELL_KIND_IN_DATA),
        ));
    }
    Ok(())
}

// -- Handlers (generic over the resolved client) ----------------------------

async fn handle_create<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellCreateInput,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<Value, JsonrpcError> {
    // Schema-level on the twin, so it answers ahead of every handler check.
    if let Some(kind) = &input.kind {
        validate_cell_kind_length(kind)?;
    }
    // Admin gate before path-length validation (matches TS precedence): a
    // non-admin supplying any `path` gets `cell_path_admin_only`, not a
    // length error — so the length rule never leaks to unauthorized callers.
    let path_write = input.path.is_some();
    if path_write && !auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(fuz_http::forbidden(
            "cell.path is admin-only",
            Some(ERROR_CELL_PATH_ADMIN_ONLY),
        ));
    }
    if let Some(path) = &input.path {
        validate_cell_path(path)?;
    }
    // Input-shape checks run AFTER the authz gate (matching TS + the clone
    // path): `kind` is the top-level column, so a `kind` inside `data` is a
    // single-source-of-truth violation, and an empty `kind` is rejected (a tag
    // tags nothing — `None` is the typeless state, keeping `kind` a clean
    // `null | non-empty-string`).
    reject_kind_in_data(input.data.as_value())?;
    if input.kind.as_deref() == Some("") {
        return Err(fuz_http::invalid_params(
            "cell.kind must not be empty (use null for a typeless cell)",
            Some(ERROR_CELL_KIND_EMPTY),
        ));
    }
    // Per-kind data-shape validation (TS `validate_data_or_throw` at create).
    if let Some(validate) = validator {
        validate(input.kind.as_deref(), input.data.as_value())?;
    }
    // A contribution policy is a root's alone, and the mounted authorizer —
    // what interprets it — must accept it (none mounted refuses it). The
    // authorizer does not gate it: a root's creator manages the root anyway.
    if let Some(policy) = &input.policy {
        if input.parent_id.is_some() {
            return Err(cell_policy_root_only());
        }
        validate_policy_write(authorizer, policy)?;
    }
    // Directory tree: resolve the governing `root_id` from the parent (and the
    // root's `policy` for the authorizer). This runs whether or not
    // an authorizer is mounted — `root_id` is written regardless, and an
    // unviewable parent 404-masks the attempt (the same IDOR mask the read path
    // uses; never reveals a hidden container). A root creation (`parent_id =
    // None`) has `root_id = None`. The root is read **in-tx**, reusing the
    // parent row when the parent *is* the root, else one read by `root_id` — so
    // the common authorizer needs no read of its own. A missing or soft-deleted
    // root answers `cell_not_found` like a missing parent (soft delete doesn't
    // cascade, so a live parent can sit under a tombstoned root): nothing is
    // written pointing at the tombstone, and an authorizer never sees a root id
    // it can't read.
    let (root_id, root_policy, parent_kind) = if let Some(parent_id) = input.parent_id {
        let parent = require_viewable_cell(client, auth, parent_id).await?.cell;
        let rid = parent.root_id.unwrap_or(parent.id);
        let root_policy = if rid == parent.id {
            parent.policy
        } else {
            query_cell_get(client, rid)
                .await
                .map_err(|e| map_cell_error(e, false))?
                .ok_or_else(cell_not_found)?
                .policy
        };
        (Some(rid), root_policy, parent.kind)
    } else {
        (None, None, None)
    };
    // Creation-capability gate — the opt-in parent-aware
    // `CellContributionAuthorize`. Runs after the validator (shape) and after
    // the parent-resolve (so a hidden parent already 404-masked). `Deny` for a
    // *viewable* parent / a root creation is a 403 `forbidden` (not the 404
    // mask); `Allow` folds the review outcome. The author's visibility
    // stands either way — a `pending` marker alone hides the contribution.
    // The marker defaults to open-create (`review_state = None`) when no
    // authorizer is mounted.
    let mut review_state: Option<&str> = None;
    if let Some(authorize) = authorizer {
        let authz_input = CellContributionAuthorizeInput {
            op: CellContributionOp::Create,
            kind: input.kind.clone(),
            data: input.data.as_value().clone(),
            parent_id: input.parent_id,
            parent_kind,
            root_id,
            root_policy,
        };
        match authorize.authorize(auth, &authz_input, &ctx.db).await? {
            CellContributionVerdict::Deny => {
                return Err(fuz_http::forbidden(
                    "cell creation is not permitted here",
                    Some(ERROR_CELL_CREATE_FORBIDDEN),
                ));
            }
            // Review is a *contribution* concept — only stamp it for a
            // create with a parent. A root / unparented create stays
            // `review_state = None` at the author's visibility even under a
            // mounted authorizer (there is no container to be reviewed under).
            CellContributionVerdict::Allow { review_required } if input.parent_id.is_some() => {
                review_state = Some(if review_required {
                    // Born pending: hidden from its audience until
                    // `cell_review` admits it.
                    CELL_REVIEW_PENDING
                } else {
                    // Born admitted, live immediately.
                    CELL_REVIEW_ADMITTED
                });
            }
            // Root / unparented allow: no review marker.
            CellContributionVerdict::Allow { .. } => {}
        }
    }
    // Possession-gated ref admission — every ref is new on a create.
    require_new_refs_held(client, auth, None, input.data.as_value()).await?;
    let row = query_cell_create(
        client,
        input.data.as_value(),
        input.kind.as_deref(),
        input.visibility,
        input.path.as_deref(),
        input.parent_id,
        root_id,
        review_state,
        input.policy.as_ref().map(CellPolicy::as_value),
        Some(auth.actor.id),
    )
    .await
    .map_err(|e| map_cell_error(e, path_write))?;
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellCreate,
        cell_mutation_metadata(&row),
    )
    .await?;
    Ok(json!({ "cell": cell_to_value(&row)? }))
}

async fn handle_get<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellGetInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    // The `path` lookup key takes the same `CellPath` grammar a `path` write
    // does — the twin declares one branded type for both, so an off-grammar
    // path must be `invalid_params` here rather than a guaranteed lookup miss.
    if let Some(path) = &input.path {
        validate_cell_path(path)?;
    }
    // `id` precedence; both absent ⇒ invalid_params, as the TS handler's
    // guard answers (its schema leaves both optional). A path resolves to its
    // live cell's id, then reads as an id does.
    let id = if let Some(id) = input.id {
        Some(id)
    } else if let Some(path) = &input.path {
        query_cell_get_by_path(client, path)
            .await
            .map_err(|e| map_cell_error(e, false))?
            .map(|row| row.id)
    } else {
        return Err(fuz_http::invalid_params(
            "cell_get requires id or path",
            Some(ERROR_CELL_GET_REQUIRES_ID_OR_PATH),
        ));
    };
    // One read: the cell, the caller's level on it, and the steward arm. A
    // miss and a cell the caller neither views nor stewards answer the same
    // 404, so a private cell's existence doesn't leak; a reviewer of the
    // governing root reads a pending or rejected contribution here, and
    // `can_edit` / `can_grant` follow the level alone, so a steward reads
    // `false` / `false`.
    let read = match id {
        Some(id) => query_cell_for_viewer_with_review(client, auth, id, roles.moderator_roles())
            .await
            .map_err(|e| map_cell_error(e, false))?,
        None => None,
    };
    let Some(read) = read.filter(cell_read_admits) else {
        return Err(cell_not_found());
    };
    let can_edit = access_edits(read.access);
    // `can_grant` gates the share UI — managing grants is a manage-tier
    // affordance (admin / owner), so it tracks `Manage` rather than the
    // broader `can_edit`.
    let can_grant = read.access == CellAccess::Manage;
    let row = read.cell;
    // Bundle the forward fields + items, one over the cap so truncation is
    // detectable without a count query. `*_truncated` reflects the raw
    // relation size before the visibility filter.
    let raw_fields = query_cell_field_list_for_source(
        client,
        &CellViewer::Unrestricted,
        row.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let raw_items = query_cell_item_list_for_parent(
        client,
        &CellViewer::Unrestricted,
        row.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap_or(usize::MAX);
    let fields_truncated = raw_fields.len() > cap;
    let items_truncated = raw_items.len() > cap;
    let fields_bundled = &raw_fields[..raw_fields.len().min(cap)];
    let items_bundled = &raw_items[..raw_items.len().min(cap)];
    // Strict target-visibility: drop bundled relations whose target the
    // caller can't view, so a viewer of this cell can't enumerate private
    // linked cells by id. One batched filter over both relation id-sets, in
    // SQL; `*_truncated` still reflects the raw relation size.
    let mut relation_ids: Vec<Uuid> =
        Vec::with_capacity(fields_bundled.len() + items_bundled.len());
    relation_ids.extend(fields_bundled.iter().map(|f| f.target_id));
    relation_ids.extend(items_bundled.iter().map(|i| i.child_id));
    let visible = query_cell_visible_ids(client, auth, &relation_ids)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let fields: Vec<Value> = fields_bundled
        .iter()
        .filter(|f| visible.contains(&f.target_id))
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell field serialize failed", &e))?;
    let items: Vec<Value> = items_bundled
        .iter()
        .filter(|i| visible.contains(&i.child_id))
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| fuz_http::internal_error_with_source("cell item serialize failed", &e))?;
    Ok(json!({
        "cell": cell_to_value(&row)?,
        "fields": fields,
        "fields_truncated": fields_truncated,
        "items": items,
        "items_truncated": items_truncated,
        "can_edit": can_edit,
        "can_grant": can_grant,
    }))
}

async fn handle_update<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellUpdateInput,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<Value, JsonrpcError> {
    // Validate a real path *value* write (not a clear-to-null).
    if let Some(Some(path)) = &input.path {
        validate_cell_path(path)?;
    }
    // Any present `path` (incl. explicit null) is admin-only. Check before
    // the fetch so non-admins can't probe existence by varying `path`.
    let path_provided = input.path.is_some();
    if path_provided && !auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(fuz_http::forbidden(
            "cell.path is admin-only",
            Some(ERROR_CELL_PATH_ADMIN_ONLY),
        ));
    }
    let CellForViewer {
        cell: existing,
        access,
    } = require_editable_cell(client, auth, input.cell_id).await?;
    // Visibility writes are manage-tier only — gated on an actual change so
    // a client round-tripping the unchanged value isn't rejected. Checked here
    // so a refused caller takes no lock, and again under it below.
    if let Some(new_visibility) = input.visibility
        && new_visibility != existing.visibility
        && access != CellAccess::Manage
    {
        return Err(fuz_http::forbidden(
            "cell.visibility is manage-tier only",
            Some(ERROR_CELL_VISIBILITY_MANAGE_ONLY),
        ));
    }
    // Input-shape checks run AFTER the authz gates (the can_edit 404 IDOR mask
    // fires first, so an unauthorized caller can't tell a malformed update from
    // a missing cell): a `kind` inside `data` is rejected (kind is the immutable
    // top-level column), then the per-kind data validator.
    let data = input.data.as_ref().map(CellData::as_value);
    if let Some(data) = data {
        reject_kind_in_data(data)?;
    }
    if let (Some(validate), Some(data)) = (validator, data) {
        validate(existing.kind.as_deref(), data)?;
    }
    // A path *value* (not a clear-to-null) is the only thing that can hit
    // the unique index.
    let path_value_write = matches!(input.path, Some(Some(_)));
    let path_arg = input.path.as_ref().map(Option::as_deref);
    // Every patch locks the cell and reads the caller's level again under the
    // lock, so a grant revoked while the write waited refuses it (the 404
    // mask), and the visibility check reads that level.
    let CellForViewer {
        cell: locked,
        access,
    } = lock_editable_cell(client, auth, input.cell_id).await?;
    if let Some(new_visibility) = input.visibility
        && new_visibility != locked.visibility
        && access != CellAccess::Manage
    {
        return Err(fuz_http::forbidden(
            "cell.visibility is manage-tier only",
            Some(ERROR_CELL_VISIBILITY_MANAGE_ONLY),
        ));
    }
    // A `data` or `path` write is a content write: decide whether it lands
    // directly or is staged for review. A visibility-only patch is neither. A
    // `path` write is admin-only, and an admin's write is never staged, so a
    // staged patch carries `data` alone.
    if data.is_some() || path_provided {
        let plan = plan_content_write(client, &ctx.db, auth, locked, data, authorizer).await?;
        // Possession-gated ref admission against the locked row's refs: refs
        // the cell already carries stay, whoever introduced them.
        if let Some(data) = data {
            let (ContentWrite::Direct(locked) | ContentWrite::Stage(locked)) = &plan;
            require_new_refs_held(client, auth, locked.refs.as_deref(), data).await?;
        }
        if let (ContentWrite::Stage(cell), Some(data)) = (plan, data) {
            // the owner's visibility control applies at once, and only when
            // it changes; the content waits
            let live = match input.visibility {
                Some(visibility) if visibility != cell.visibility => query_cell_update(
                    client,
                    cell.id,
                    None,
                    Some(visibility),
                    None,
                    Some(Some(auth.actor.id)),
                    true,
                )
                .await
                .map_err(|e| map_cell_error(e, false))?
                .ok_or_else(cell_not_found)?,
                _ => *cell,
            };
            let proposal = stage_proposal_op(
                client,
                auth,
                &live,
                CellProposalOp::CellUpdate(CellProposalUpdateOp { data: data.clone() }),
            )
            .await?;
            emit_cell_audit(
                ctx,
                client,
                auth,
                AuditEventType::CellUpdate,
                with_proposal_id(cell_mutation_metadata(&live), &proposal),
            )
            .await?;
            return Ok(json!({
                "cell": cell_to_value(&live)?,
                "proposal": proposal_to_value(&proposal)?,
            }));
        }
    }
    let updated = query_cell_update(
        client,
        input.cell_id,
        data,
        input.visibility,
        path_arg,
        Some(Some(auth.actor.id)),
        true,
    )
    .await
    .map_err(|e| map_cell_error(e, path_value_write))?;
    let Some(updated) = updated else {
        // The row is locked since `lock_editable_cell`, so no delete lands
        // first; the 404 mask if one ever does.
        return Err(cell_not_found());
    };
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellUpdate,
        cell_mutation_metadata(&updated),
    )
    .await?;
    Ok(json!({ "cell": cell_to_value(&updated)? }))
}

async fn handle_delete<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellDeleteInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let existing = require_manageable_cell(client, auth, input.cell_id)
        .await?
        .cell;
    // The cell may be a scope (`CellScopeExists`): take its scope lock
    // exclusive before the row, so a grant, an assign or an accept at it either
    // commits first or waits and reads it deleted. After the gate, so a
    // refused caller holds no lock; the read above locks no row.
    query_scope_lock_exclusive(client, input.cell_id)
        .await
        .map_err(|e| map_cell_error(e.into(), false))?;
    // A cell of a registered scope kind's cell kind is a scope: its delete is
    // the scope's teardown, every active grant at it revoked and every pending
    // offer superseded, in this transaction (the lock above is re-entrant). A
    // miss below throws, rolling it back.
    let teardown = match existing.kind.as_deref() {
        Some(kind) if roles.cell_kind_is_scope(kind) => Some(
            query_role_grant_revoke_for_scope(
                client,
                input.cell_id,
                Some(auth.actor.id),
                Some(ROLE_GRANT_SCOPE_DESTROYED_REASON),
            )
            .await
            .map_err(|e| map_cell_error(e.into(), false))?,
        ),
        _ => None,
    };
    let deleted = query_cell_delete(client, input.cell_id, Some(auth.actor.id))
        .await
        .map_err(|e| map_cell_error(e, false))?;
    if !deleted {
        return Err(cell_not_found());
    }
    if let Some(teardown) = &teardown {
        emit_scope_teardown_audits(
            ctx.audit,
            ctx.post_commit_effects,
            client,
            auth,
            ctx.client_ip.clone(),
            teardown,
            input.cell_id,
            ROLE_GRANT_SCOPE_DESTROYED_REASON,
        )
        .await?;
    }
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellDelete,
        cell_mutation_metadata(&existing),
    )
    .await?;
    Ok(json!({ "ok": true, "deleted": true }))
}

async fn handle_list<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: Option<&RequestActorContext>,
    input: CellListInput,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    if let Some(ref_hash) = &input.ref_hash {
        validate_cell_list_ref(ref_hash)?;
    }
    if let Some(kind) = &input.kind {
        validate_cell_kind_length(kind)?;
    }
    // The prefix filter is a `CellPath` on the twin, so it carries the same
    // grammar as a path write or a path lookup — an empty or over-long prefix
    // is refused rather than run as a `LIKE` that can never match.
    if let Some(prefix) = &input.path_prefix {
        validate_cell_path(prefix)?;
    }
    // Bound the batch-read set so a caller can't widen `id = ANY(...)`
    // past the page cap (mirrors the TS `ids.max(CELL_LIST_LIMIT_MAX)`).
    if input
        .ids
        .as_ref()
        .is_some_and(|ids| i64::try_from(ids.len()).map_or(true, |n| n > CELL_LIST_LIMIT_MAX))
    {
        return Err(fuz_http::invalid_input_params(
            "cell_list ids exceeds the maximum page size",
            None,
        ));
    }
    // An out-of-range page is refused, not clamped — the bounds of the TS
    // twin's `limit` (an integer in `[1, CELL_LIST_LIMIT_MAX]`) and `offset`
    // (a safe integer, at least 0), which carry no reason. Every schema-twin check
    // sits above the auth-reason checks below: the twin's schema refuses
    // before its handler runs.
    validate_list_limit(input.limit, CELL_LIST_LIMIT_MAX, "cell_list")?;
    validate_list_offset(input.offset, "cell_list")?;
    // The remaining value grammar the twin's schema holds — `shared_with` is
    // `literal('me')`, `order_by` / `order_direction` are `literals` — refused
    // here too, still ahead of the auth-reason checks and with no reason.
    if let Some(sw) = input.shared_with.as_deref()
        && sw != "me"
    {
        return Err(fuz_http::invalid_input_params(
            "cell_list shared_with must be \"me\"",
            None,
        ));
    }
    if let Some(order_by) = input.order_by.as_deref()
        && !matches!(order_by, "created_at" | "updated_at")
    {
        return Err(fuz_http::invalid_input_params(
            "cell_list order_by must be created_at or updated_at",
            None,
        ));
    }
    if let Some(direction) = input.order_direction.as_deref()
        && !matches!(direction, "asc" | "desc")
    {
        return Err(fuz_http::invalid_input_params(
            "cell_list order_direction must be asc or desc",
            None,
        ));
    }
    // `created_by` is a soft account-id enumeration probe; require auth.
    if auth.is_none() && input.created_by.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_list created_by requires authentication",
            Some(ERROR_CELL_LIST_CREATED_BY_REQUIRES_AUTH),
        ));
    }
    // `shared_with: 'me'` resolves to the caller's grants; no auth ⇒ no
    // caller.
    if auth.is_none() && input.shared_with.is_some() {
        return Err(fuz_http::invalid_params(
            "cell_list shared_with requires authentication",
            Some(ERROR_CELL_LIST_SHARED_WITH_REQUIRES_AUTH),
        ));
    }
    let shared_with_caller_only = input.shared_with.is_some();
    // The caller the visibility predicate binds — anonymous when there is
    // no auth, so the public arm alone admits.
    let viewer = CellViewer::new(auth);
    let limit = input.limit.unwrap_or(CELL_LIST_LIMIT_DEFAULT);
    let offset = input.offset.unwrap_or(0);
    let params = CellListParams {
        ids: input.ids.as_deref(),
        kind: input.kind.as_deref(),
        visibility: input.visibility,
        ref_hash: input.ref_hash.as_deref(),
        created_by: input.created_by,
        path_prefix: input.path_prefix.as_deref(),
        root_id: input.root_id,
        review_state: input.review_state.map(CellReviewState::as_str),
        viewer,
        moderator_roles: roles.moderator_roles(),
        shared_with_caller_only,
        order_by: if input.order_by.as_deref() == Some("updated_at") {
            CellListOrderBy::UpdatedAt
        } else {
            CellListOrderBy::CreatedAt
        },
        order_dir: if input.order_direction.as_deref() == Some("asc") {
            CellListOrderDir::Asc
        } else {
            CellListOrderDir::Desc
        },
        limit,
        offset,
    };
    let rows = query_cell_list(client, &params)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let cells = rows
        .iter()
        .map(cell_to_value)
        .collect::<Result<Vec<Value>, _>>()?;
    let mut response = serde_json::Map::new();
    response.insert("cells".to_owned(), Value::Array(cells));
    // On the `shared_with: 'me'` path, enrich with the caller's own admit
    // grants per cell so the UI can label each shared row. Omitted on every
    // other path (matches the optional `cell_grants` key in the TS output).
    if shared_with_caller_only && !rows.is_empty() && auth.is_some() {
        let cell_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
        let grant_rows = query_cell_grants_for_caller_in_cells(client, &cell_ids, &params.viewer)
            .await
            .map_err(|e| map_cell_error(e, false))?;
        let mut cell_grants = serde_json::Map::new();
        for g in &grant_rows {
            let entry = cell_grants
                .entry(g.cell_id.to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(arr) = entry {
                arr.push(grant_to_value(g)?);
            }
        }
        response.insert("cell_grants".to_owned(), Value::Object(cell_grants));
    }
    Ok(Value::Object(response))
}

/// Shallow-merge `patch` over `source_data` (patch-last). `kind` is not
/// in `data` — it is the top-level `cell.kind` column, copied verbatim from the
/// source by [`clone_one_cell_row`] (a clone can't re-kind) — so the only
/// `data` guard here is rejecting a stray `"kind"` key in the patch (handled by
/// the caller via [`reject_kind_in_data`] before the merge).
fn merge_clone_data(source_data: &Value, patch: Option<&Value>) -> Value {
    patch.map_or_else(
        || source_data.clone(),
        |patch| {
            let mut base = source_data.clone();
            if let (Value::Object(base_map), Value::Object(patch_map)) = (&mut base, patch) {
                for (k, v) in patch_map {
                    base_map.insert(k.clone(), v.clone());
                }
            }
            base
        },
    )
}

/// Clone one cell row: merged `data`, the source's `kind` (copied verbatim —
/// a clone can't re-kind) + `visibility`, `path` nulled (admin-only paths can't
/// auto-clone), `created_by` the caller, and zero grants. Only the root takes a
/// `patch`; children clone verbatim.
///
/// Each cloned row is a creation — a fresh, unparented cell of the source's
/// kind — so the mounted [`CellContributionAuthorize`] gates it exactly as it
/// gates a parentless `cell_create`: `CellContributionVerdict::Deny` is the same 403
/// `cell_create_forbidden`, and an allow stamps no review (a root has no
/// container to be reviewed under). So clone is no side door past the
/// creation policy: a caller denied a root `cell_create` of some kind can't
/// clone a viewable cell of that kind into one they own.
///
/// Each row then passes ref admission against **its own source row's** refs:
/// what the source already carries is cloned without holding it, and only a
/// ref the root's `patch` adds needs possession.
async fn clone_one_cell_row<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    db: &ActionDb<'_>,
    source: &CellRow,
    auth: &RequestActorContext,
    patch: Option<&Value>,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<CellRow, JsonrpcError> {
    let data = merge_clone_data(&source.data, patch);
    // Per-kind data-shape validation on the POST-merge data (matches TS,
    // which validates the merged clone payload). Covers the patched root and
    // verbatim-cloned children alike.
    if let Some(validate) = validator {
        validate(source.kind.as_deref(), &data)?;
    }
    // Creation-capability gate, after the shape check (the `cell_create`
    // order). The clone is parentless, so no `parent_kind` / `root_id` /
    // `root_policy`.
    if let Some(authorize) = authorizer {
        let authz_input = CellContributionAuthorizeInput {
            op: CellContributionOp::Create,
            kind: source.kind.clone(),
            data: data.clone(),
            parent_id: None,
            parent_kind: None,
            root_id: None,
            root_policy: None,
        };
        if authorize.authorize(auth, &authz_input, db).await? == CellContributionVerdict::Deny {
            return Err(fuz_http::forbidden(
                "cell creation is not permitted here",
                Some(ERROR_CELL_CREATE_FORBIDDEN),
            ));
        }
    }
    // Possession-gated ref admission against the source row's refs: a clone
    // carries what the source already serves to this viewer; a patch adding a
    // ref needs the caller to hold it.
    require_new_refs_held(client, auth, source.refs.as_deref(), &data).await?;
    // A clone is a fresh, unparented cell — the directory-tree and control
    // columns (`parent_id` / `root_id` / `review_state` / `policy`) are not
    // inherited from the source: a clone is born with no policy, so cloning a
    // root never copies its governance onto a cell the cloner owns.
    query_cell_create(
        client,
        &data,
        source.kind.as_deref(),
        Some(source.visibility),
        None,
        None,
        None,
        None,
        None,
        Some(auth.actor.id),
    )
    .await
    .map_err(|e| map_cell_error(e, false))
}

/// The refusal of a clone past its bounds.
fn cell_clone_too_large() -> JsonrpcError {
    fuz_http::invalid_params(
        "cell is too large to clone",
        Some(ERROR_CELL_CLONE_TOO_LARGE),
    )
}

async fn handle_clone<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellCloneInput,
    validator: Option<&CellDataValidator>,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<Value, JsonrpcError> {
    // 404 covers miss + unviewable so clones can't probe private existence.
    let source = require_viewable_cell(client, auth, input.source_id)
        .await?
        .cell;
    // A `kind` inside the clone patch is rejected — kind is the immutable
    // top-level column (copied verbatim from the source), never in `data`.
    let patch = input.with_data_patch.as_ref().map(CellData::as_value);
    if let Some(patch) = patch {
        reject_kind_in_data(patch)?;
    }
    let deep = input.deep == Some(true);

    // Strict target-visibility: only edges whose target the caller may view
    // are read, so clone isn't a side door to owning edges into private cells.
    // The bound is on those alone, one read past it: counting the raw edges
    // would leak that some are hidden.
    let viewer = CellViewer::new(Some(auth));
    let source_fields = query_cell_field_list_for_source(
        client,
        &viewer,
        source.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let source_items = query_cell_item_list_for_parent(
        client,
        &viewer,
        source.id,
        Some(CELL_RELATIONS_BUNDLE_LIMIT + 1),
        None,
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let cap = usize::try_from(CELL_RELATIONS_BUNDLE_LIMIT).unwrap_or(usize::MAX);
    if source_fields.len() > cap || source_items.len() > cap {
        return Err(cell_clone_too_large());
    }
    let root_bytes = query_cell_data_bytes(client, &merge_clone_data(&source.data, patch))
        .await
        .map_err(|e| map_cell_error(e, false))?;
    if root_bytes > CELL_CLONE_DATA_BYTES_MAX {
        return Err(cell_clone_too_large());
    }
    // Deep mode: bulk-load the children once (not a per-child get in the
    // loop). Every item weighs, not every distinct child, since a child held
    // at two positions is copied twice. Shallow mode copies edges and needs no
    // row loads.
    let children: std::collections::HashMap<Uuid, CellRow> = if deep {
        let ids: Vec<Uuid> = source_items.iter().map(|i| i.child_id).collect();
        query_cell_load_many_within(
            client,
            &viewer,
            &ids,
            CELL_CLONE_DATA_BYTES_MAX - root_bytes,
        )
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_clone_too_large)?
        .into_iter()
        .map(|c| (c.id, c))
        .collect()
    } else {
        std::collections::HashMap::new()
    };

    // Validate the patch and create the root before any relation copy — the
    // dispatcher wraps the whole handler in a transaction, so a later
    // failure rolls the root + its edges back together.
    let cloned_root =
        clone_one_cell_row(client, &ctx.db, &source, auth, patch, validator, authorizer).await?;

    // Outgoing fields copy shallowly — the clone points at the same targets
    // (fields are references, not contents).
    for f in &source_fields {
        query_cell_field_set(client, cloned_root.id, &f.name, f.target_id)
            .await
            .map_err(|e| map_cell_error(e, false))?;
    }

    // Items: deep clones each child and re-attaches at the source position
    // (the clone's slot is fresh, no collision); shallow copies the edge
    // sharing both `child_id` and `position`.
    // `item_count` mirrors the TS metadata: deep-cloned children (0 in shallow
    // mode, where edges are merely copied). No skipped-child count is tracked
    // — surfacing it would leak the source's hidden-child count to the cloner.
    let mut cloned_child_count: i64 = 0;
    for item in &source_items {
        let child_id = if deep {
            // Absent => deleted or turned private between the item read and
            // the bulk load; drop silently.
            let Some(child) = children.get(&item.child_id) else {
                continue;
            };
            let cloned =
                clone_one_cell_row(client, &ctx.db, child, auth, None, validator, authorizer)
                    .await?;
            cloned_child_count += 1;
            cloned.id
        } else {
            item.child_id
        };
        query_cell_item_insert(client, cloned_root.id, &item.position, child_id)
            .await
            .map_err(|e| map_cell_error(e, false))?;
    }

    // Clone audit envelope (richer than the standard cell-mutation one):
    // `{source_id, new_id, deep, item_count, kind?}` — no skipped-child count
    // (it would leak the source's hidden-child count to the cloner).
    let mut meta = serde_json::Map::new();
    meta.insert("source_id".to_owned(), json!(source.id));
    meta.insert("new_id".to_owned(), json!(cloned_root.id));
    meta.insert("deep".to_owned(), json!(deep));
    meta.insert(
        "item_count".to_owned(),
        json!(if deep { cloned_child_count } else { 0 }),
    );
    if let Some(kind) = &source.kind {
        meta.insert("kind".to_owned(), json!(kind));
    }
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellClone,
        Value::Object(meta),
    )
    .await?;

    Ok(json!({ "cell": cell_to_value(&cloned_root)? }))
}

/// `cell_review`'s method name — its spec's, and the one its refusal row names.
const CELL_REVIEW_METHOD: &str = "cell_review";

/// `cell_review` — a verdict on a contribution's create review (`pending →
/// admitted | rejected`, or the `admitted → rejected` takedown), gated on
/// review authority over the **governing root** (not the contribution), bound
/// to the revision reviewed and recorded as a `cell_review_decision`.
///
/// The gate is [`require_review_authority`], the one root-authority check
/// the proposal verbs share: a reviewer under the governing root (its
/// manager, or a moderator of it) reaches any contribution there (an admitted
/// one its author narrowed to private included, for the takedown); anyone
/// else gets the 404 mask unless they view or steward the cell, then **403**
/// `cell_review_forbidden` (this is where the author — who *can* view their
/// own pending cell — is denied, the anti-self-admission guard). A moderator
/// whose account authored the contribution is refused **403**
/// `cell_review_own_contribution`, before the lock.
///
/// The authority is judged again under the root's scope lock and the
/// caller's account row before any row lock ([`reconfirm_review_authority`]):
/// a teardown of the root or a removal of the caller in flight refuses it
/// **403** `role_revoked`.
///
/// Under the cell's row lock: a verdict the marker doesn't take (admitting a
/// contribution that is not pending, rejecting one already rejected or never
/// reviewed) → **400** `cell_not_pending`; a cell whose `revision` is no
/// longer `expected_revision` → **409** `cell_review_stale`. Then the decision
/// row, and the review outcome over the create-review decisions at the
/// cell's current revision ([`resolve_cell_review_outcome`] — by default the
/// verdict just recorded); `review_state` moves only when that outcome
/// decides (not `pending`) and differs, and never stamps `updated_by`.
/// `visibility` is untouched: the marker alone hides a contribution. The
/// answer is `{cell?}`, `cell` only when the reviewer reads it
/// ([`cell_if_readable`]); the audit row records the verdict, the resulting
/// `review_state`, the reviewed `revision` and the `decision_id`.
async fn handle_review<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellReviewInput,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let reason = review_reason(input.reason.as_deref())?;
    let (reviewed, admitted_root, _) =
        require_review_authority(client, auth, input.cell_id, roles).await?;
    // Judged again under the root's scope lock and the caller's account row,
    // before any row of the review: a teardown of the root or a removal of the
    // caller in flight is waited for and read ([`reconfirm_review_authority`])
    let (root, reviewer) = reconfirm_review_authority(
        client,
        ctx,
        auth,
        admitted_root.id,
        roles,
        CELL_REVIEW_METHOD,
    )
    .await?;
    // a moderator decides no contribution their own account authored; before
    // the row lock, so the lock order and the revision binding are untouched
    if reviewer == RootReviewer::Moderator
        && authored_by_caller_account(client, auth, reviewed.created_by).await?
    {
        return Err(cell_review_own_contribution());
    }
    let root_id = root.id;
    // Decide on the row under its lock, so a concurrent content write or
    // decision takes turns with this one: the transition first, then the
    // revision the reviewer read.
    let cell = query_cell_lock_for_write(client, input.cell_id)
        .await
        .map_err(|e| map_cell_error(e, false))?
        .ok_or_else(cell_not_found)?;
    if !cell_review_is_decidable(cell.review_state.as_deref(), input.verdict) {
        return Err(cell_not_pending());
    }
    if cell.revision != input.expected_revision.get() {
        return Err(fuz_http::conflict(
            "cell has changed since the revision reviewed",
            Some(ERROR_CELL_REVIEW_STALE),
        ));
    }
    let decision = query_cell_review_decision_create(
        client,
        CellReviewDecisionCreate {
            cell_id: cell.id,
            proposal_id: None,
            decided_by: auth.actor.id,
            verdict: input.verdict,
            reason: reason.as_deref(),
            decided_revision: cell.revision,
        },
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let decisions = query_cell_review_decisions_ending_with(client, &decision)
        .await
        .map_err(|e| map_cell_error(e, false))?;
    let outcome = resolve_cell_review_outcome(
        authorizer,
        &CellReviewOutcomeInput {
            target: CellReviewTarget::Create,
            root_policy: root.policy,
            decisions,
        },
        &ctx.db,
    )
    .await?;
    // the marker moves only when the outcome decides and differs from it
    let updated = if let Some(decided) = outcome.decided()
        && cell.review_state.as_deref() != Some(decided.as_str())
    {
        query_cell_set_review_state(client, cell.id, decided, cell.revision)
            .await
            .map_err(|e| map_cell_error(e, false))?
            // classified under the lock above, so the transition matches, as
            // the twin's
            .ok_or_else(cell_not_pending)?
    } else {
        cell
    };
    let review_state = updated
        .review_state
        .as_deref()
        .unwrap_or(CELL_REVIEW_PENDING)
        .to_owned();
    let mut meta = serde_json::Map::new();
    meta.insert("cell_id".to_owned(), json!(updated.id));
    meta.insert("root_id".to_owned(), json!(root_id));
    meta.insert("verdict".to_owned(), json!(input.verdict.as_str()));
    meta.insert("decision_id".to_owned(), json!(decision.id));
    meta.insert("revision".to_owned(), json!(updated.revision));
    meta.insert("review_state".to_owned(), json!(review_state));
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellReview,
        Value::Object(meta),
    )
    .await?;
    Ok(cell_if_readable(client, auth, &updated, roles)
        .await?
        .map_or_else(|| json!({}), |cell| json!({ "cell": cell })))
}

/// `cell`'s wire value when `auth` reads it ([`cell_read_admits`]: its
/// view, or the steward arm), read afresh, else `None`. The review verbs
/// answer with it: a reviewer's authority over the root reaches a
/// contribution narrowed out of their view, and the answer must not hand them
/// what a read would refuse. A takedown leaves the cell `rejected`, which the
/// steward arm then reads, as it reads any rejected contribution — so the
/// takedown's own answer carries it.
pub(crate) async fn cell_if_readable<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell: &CellRow,
    roles: &RoleRegistry,
) -> Result<Option<Value>, JsonrpcError> {
    let read =
        query_cell_for_viewer_with_review(client, Some(auth), cell.id, roles.moderator_roles())
            .await
            .map_err(|e| map_cell_error(e, false))?;
    if read.as_ref().is_some_and(cell_read_admits) {
        cell_to_value(cell).map(Some)
    } else {
        Ok(None)
    }
}

/// What [`cell_review_authority`] answers: the live governing root, and
/// whether the caller reviews under it. Twin of the TS `CellReviewAuthority`.
pub(crate) struct CellReviewAuthority {
    /// The cell's governing root when it is live; `None` for a root, or a
    /// soft-deleted or missing root.
    pub root: Option<CellRow>,
    /// How the caller reviews under `root`
    /// ([`root_reviewer_sql`](fuz_cell::cell_access_sql::root_reviewer_sql)):
    /// a manager (a global admin or the root's owner) or a moderator of the
    /// root; `None` when the caller doesn't review there.
    pub reviewer: Option<RootReviewer>,
}

/// The one root-authority check of the review verbs: whether, and how, `auth`
/// reviews contributions under `cell`'s governing root — read with the live
/// root in one query ([`query_cell_for_viewer_with_review`]). Any
/// contribution under it, whatever its `review_state` or `visibility`:
/// `cell_review` and the proposal verbs gate on this, never on the read
/// rule, so a reviewer reaches a takedown of an admitted contribution
/// narrowed to private. Twin of the TS `cell_review_authority`.
pub(crate) async fn cell_review_authority<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell: &CellRow,
    roles: &RoleRegistry,
) -> Result<CellReviewAuthority, JsonrpcError> {
    let read = match cell.root_id {
        Some(root_id) => {
            query_cell_for_viewer_with_review(client, Some(auth), root_id, roles.moderator_roles())
                .await
                .map_err(|e| map_cell_error(e, false))?
        }
        None => None,
    };
    Ok(match read {
        Some(read) => CellReviewAuthority {
            root: Some(read.cell),
            reviewer: read.reviewer,
        },
        None => CellReviewAuthority {
            root: None,
            reviewer: None,
        },
    })
}

/// Whether one of the caller's account's actors is `author` — the self-review
/// test a moderator's decision takes. A NULL author is no one's.
pub(crate) async fn authored_by_caller_account<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    author: Option<Uuid>,
) -> Result<bool, JsonrpcError> {
    let Some(author) = author else {
        return Ok(false);
    };
    query_actor_on_account(client, &author, &auth.account.id)
        .await
        .map_err(|e| fuz_http::internal_error_with_source("actor account lookup failed", &e))
}

/// The refusal of a moderator deciding their own account's contribution.
pub(crate) fn cell_review_own_contribution() -> JsonrpcError {
    fuz_http::forbidden(
        "a moderator does not decide their own contribution",
        Some(ERROR_CELL_REVIEW_OWN_CONTRIBUTION),
    )
}

/// `cell_review`'s gate: read the live cell at `cell_id` with the caller's
/// standing on it, and require review authority over its governing root
/// ([`cell_review_authority`]). Returns `(cell, root, reviewer)`.
///
/// A reviewer under the root passes whatever the cell's visibility or
/// marker — the takedown of an admitted contribution its author narrowed to
/// private included. Anyone else: a miss, or a cell they neither view nor
/// steward ([`cell_read_admits`]), is the 404 mask; a root cell is **400**
/// `cell_not_a_contribution`; a missing or soft-deleted root is the 404 mask;
/// else **403** `cell_review_forbidden`. Read paths keep the steward rule
/// alone: this reach is the review verbs'.
pub(crate) async fn require_review_authority<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    auth: &RequestActorContext,
    cell_id: Uuid,
    roles: &RoleRegistry,
) -> Result<(CellRow, CellRow, RootReviewer), JsonrpcError> {
    let read =
        query_cell_for_viewer_with_review(client, Some(auth), cell_id, roles.moderator_roles())
            .await
            .map_err(|e| map_cell_error(e, false))?
            .ok_or_else(cell_not_found)?;
    let admitted = cell_review_authority(client, auth, &read.cell, roles).await?;
    if admitted.reviewer.is_none() && !cell_read_admits(&read) {
        return Err(cell_not_found());
    }
    if read.cell.root_id.is_none() {
        return Err(fuz_http::invalid_params(
            "cell is not a contribution (no governing root to review under)",
            Some(ERROR_CELL_NOT_A_CONTRIBUTION),
        ));
    }
    let Some(root) = admitted.root else {
        return Err(cell_not_found());
    };
    let Some(reviewer) = admitted.reviewer else {
        return Err(fuz_http::forbidden(
            "cell_review requires review authority over the governing root",
            Some(ERROR_CELL_REVIEW_FORBIDDEN),
        ));
    };
    Ok((read.cell, root, reviewer))
}

/// Judge the review authority [`require_review_authority`] admitted again,
/// under the locks that order it against what can end it, before a review
/// verb writes anything: the governing root's scope lock shared
/// ([`fuz_auth::query_scope_lock_shared`]), then the caller's account row
/// `FOR SHARE` (`query_account_lock_live_parties`), then the root and the
/// caller's authority read afresh (`query_actor_authority_context`) and the
/// root's reviewer judged again for that context
/// ([`query_cell_for_viewer_with_review`]).
///
/// The admission read the request's role snapshot and the root before any
/// lock, so a removal committing while the verb runs would otherwise let its
/// decision commit after it. The dispatcher's pre-commit reconfirm holds the
/// snapshot's grants, which covers a revoke, but not what removes authority
/// without revoking a grant: a teardown of the root (`cell_delete` takes the
/// scope lock exclusive before it tombstones the root, and a root owner's
/// authority is no grant) and a delete of the caller's account (the
/// tombstone, its grants left as they were). Each of those takes a lock taken
/// here first — the teardown the scope lock, a delete or a purge or a revoke
/// the account row — so one in flight is waited for and then read, and one
/// still to come waits for the verb to commit.
///
/// Lock order: the scope lock first, holding no row; then the account, ahead
/// of the cell, proposal and decision rows the verb takes next and the grants
/// the reconfirm takes last — the class order, so neither a teardown, which
/// takes no account row, nor a removal, which takes the account first, waits
/// on the verb holding something it then needs. The root id comes from an
/// unlocked read of `root_id`, which a contribution keeps from its creation.
///
/// Whatever ended the authority — a revoke, a teardown, the caller's removal
/// — the verb is refused as the pre-commit reconfirm refuses, 403
/// `role_revoked` with its `role_snapshot_refused` row. Returns the live root
/// and how the caller reviews under it now. Twin of the TS
/// `reconfirm_review_authority`.
///
/// # Errors
///
/// 403 `role_revoked` with its `role_snapshot_refused` row
/// ([`fuz_auth::refuse_role_snapshot`], `method` naming the verb) when the
/// caller's account or actor is gone (no grant named), the root is gone, or
/// the caller's current grants no longer make it a reviewer of the root
/// (naming the snapshot's grants missing from its current ones, in id
/// order); a failed read.
pub(crate) async fn reconfirm_review_authority<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    root_id: Uuid,
    roles: &RoleRegistry,
    method: &str,
) -> Result<(CellRow, RootReviewer), JsonrpcError> {
    let refuse = |revoked_grant_ids: Vec<Uuid>| {
        fuz_auth::refuse_role_snapshot(
            ctx.audit,
            auth,
            ("action", method),
            revoked_grant_ids,
            ctx.client_ip.clone(),
        )
    };
    let reread_failed = |e: deadpool_postgres::tokio_postgres::Error| {
        fuz_http::internal_error_with_source("review authority re-read failed", &e)
    };
    query_scope_lock_shared(client, root_id)
        .await
        .map_err(reread_failed)?;
    let parties = query_account_lock_live_parties(client, &[auth.account.id], &[])
        .await
        .map_err(reread_failed)?;
    let current = if parties.actor_is_live(&auth.actor.id) {
        query_actor_authority_context(client, auth.actor.id)
            .await
            .map_err(reread_failed)?
    } else {
        None
    };
    let Some(current) = current else {
        return Err(refuse(Vec::new()));
    };
    let read =
        query_cell_for_viewer_with_review(client, Some(&current), root_id, roles.moderator_roles())
            .await
            .map_err(|e| map_cell_error(e, false))?;
    if let Some(read) = read
        && let Some(reviewer) = read.reviewer
    {
        return Ok((read.cell, reviewer));
    }
    let mut ended: Vec<Uuid> = auth
        .role_grants
        .iter()
        .map(|g| g.id)
        .filter(|id| !current.role_grants.iter().any(|g| g.id == *id))
        .collect();
    ended.sort_unstable();
    ended.dedup();
    Err(refuse(ended))
}

/// Check and normalize a review `reason`: at most
/// [`CELL_REVIEW_REASON_LENGTH_MAX`] UTF-16 units as sent (the twin's
/// `bounded_string`; past it the generic `invalid params`, the twin's schema
/// step), then trimmed, an empty one `None`.
pub(crate) fn review_reason(reason: Option<&str>) -> Result<Option<String>, JsonrpcError> {
    if reason.is_some_and(|r| r.encode_utf16().count() > CELL_REVIEW_REASON_LENGTH_MAX) {
        return Err(fuz_http::invalid_input_params(
            &format!("reason must be at most {CELL_REVIEW_REASON_LENGTH_MAX} characters"),
            None,
        ));
    }
    Ok(normalize_review_reason(reason))
}

/// Serialize a decision to its `CellReviewDecisionJson` wire value.
pub(crate) fn decision_to_value(row: &CellReviewDecisionRow) -> Result<Value, JsonrpcError> {
    serde_json::to_value(row)
        .map_err(|e| fuz_http::internal_error_with_source("decision serialize failed", &e))
}

/// `cell_policy_set` — replace (or clear) a root's contribution policy,
/// manage-tier on the root.
///
/// Order: the manage mask (**404** to a caller who doesn't manage the cell, as
/// the other manage verbs answer — an editor grant edits `data` but never the
/// policy that decides who may contribute), then root-only (**400**
/// `cell_policy_root_only`), then a non-null policy's validation through the
/// mounted authorizer (`cell_policy_unsupported` with none). Audited as
/// `cell_policy_set` with the policy written and the one it replaced.
async fn handle_policy_set<C: deadpool_postgres::GenericClient + ?Sized>(
    client: &C,
    ctx: &ActionContext<'_>,
    auth: &RequestActorContext,
    input: CellPolicySetInput,
    authorizer: Option<&Arc<dyn CellContributionAuthorize>>,
) -> Result<Value, JsonrpcError> {
    let root = require_manageable_cell(client, auth, input.cell_id)
        .await?
        .cell;
    if root.parent_id.is_some() {
        return Err(cell_policy_root_only());
    }
    if let Some(policy) = &input.policy {
        validate_policy_write(authorizer, policy)?;
    }
    let result = query_cell_set_policy(
        client,
        input.cell_id,
        input.policy.as_ref().map(CellPolicy::as_value),
        Some(auth.actor.id),
    )
    .await
    .map_err(|e| map_cell_error(e, false))?;
    let Some(CellSetPolicyResult {
        cell: updated,
        previous_policy,
    }) = result
    else {
        // Raced with a deleter between the gates and the UPDATE.
        return Err(cell_not_found());
    };
    let mut meta = serde_json::Map::new();
    meta.insert("cell_id".to_owned(), json!(updated.id));
    meta.insert(
        "policy".to_owned(),
        updated.policy.clone().unwrap_or(Value::Null),
    );
    // read under the UPDATE's row lock, not from `root`, which a set
    // racing past the gates may already have overwritten
    meta.insert(
        "previous_policy".to_owned(),
        previous_policy.unwrap_or(Value::Null),
    );
    emit_cell_audit(
        ctx,
        client,
        auth,
        AuditEventType::CellPolicySet,
        Value::Object(meta),
    )
    .await?;
    Ok(json!({ "cell": cell_to_value(&updated)? }))
}

// -- Spec construction ------------------------------------------------------

/// The consumer's seams into [`build_cell_spec_set`].
///
/// No `Default`: [`Self::new`] takes the role registry and the contribution
/// authorizer, so leaving the authorizer out is a compile error, never a
/// silently open layer (`None` must be written). The other seams start
/// `None`; set them with struct update syntax.
#[expect(
    missing_debug_implementations,
    reason = "Arc-of-dyn and closure fields carry no Debug"
)]
pub struct CellSpecSetOptions {
    /// The role registry `cell_grant_create` validates role-shaped principals
    /// against — the instance the auth surface is built over, so the two role
    /// vocabularies are one — and `cell_delete` reads for the scope kinds whose
    /// scopes are cells ([`RoleRegistry::cell_kind_is_scope`]): deleting one
    /// tears its scope down. Twin of the TS `roles` option.
    pub roles: Arc<RoleRegistry>,
    /// The per-kind `data` validator (`None` = pass-through).
    pub validator: Option<CellDataValidator>,
    /// The opt-in [`CellContributionAuthorize`]: gates cell creation by the
    /// actor's capabilities (per cell-kind), decides whether a content write
    /// on an admitted contribution needs review, and validates every root
    /// policy write; `None` = open create, no edit is ever staged, and every
    /// policy write refused `cell_policy_unsupported`. Each cell a clone
    /// writes is a parentless creation it gates.
    pub authorize_contribution: Option<Arc<dyn CellContributionAuthorize>>,
    /// The opt-in [`CellGrantCreateAuthorize`] the manager's
    /// `cell_grant_create` passes through; `None` = no gate past the spine's.
    pub grant_create_authorizer: Option<Arc<dyn CellGrantCreateAuthorize>>,
    /// The opt-in [`CellGrantRevokeAuthorize`] that admits a scope's steward
    /// to `cell_grant_revoke` a scoped role-shaped grant; `None` = revoke is
    /// the manager's and the self-closer's alone.
    pub grant_revoke_authorizer: Option<Arc<dyn CellGrantRevokeAuthorize>>,
}

impl CellSpecSetOptions {
    /// The options over `roles` and `authorize_contribution` (`None` = the
    /// open layer: open create, no edit staged), with no data validator and
    /// no grant authorizers.
    #[must_use]
    pub fn new(
        roles: Arc<RoleRegistry>,
        authorize_contribution: Option<Arc<dyn CellContributionAuthorize>>,
    ) -> Self {
        Self {
            roles,
            validator: None,
            authorize_contribution,
            grant_create_authorizer: None,
            grant_revoke_authorizer: None,
        }
    }
}

/// Build the canonical [`ActionSpec`] set for the cell layer.
///
/// Returns the cell layer's spec set — the core verbs plus the ACL / field /
/// item / audit verbs — each with its pinned rate-limit class, ready to
/// concatenate into a consumer's [`fuz_actions::ActionRegistry`]. Reads
/// (`cell_get` / `cell_list`) are `Public` (optional auth — per-row
/// view check runs in the handler); writes are `Authenticated`. The
/// consumer's seams arrive on [`CellSpecSetOptions`].
#[must_use]
pub fn build_cell_spec_set(options: CellSpecSetOptions) -> Vec<ActionSpec> {
    let CellSpecSetOptions {
        roles,
        validator,
        authorize_contribution: authorizer,
        grant_create_authorizer,
        grant_revoke_authorizer,
    } = options;
    let mut specs = vec![
        ActionSpec::with_side_effects(
            "cell_create",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.clone();
                let authorizer = authorizer.clone();
                action_handler(move |params, ctx| {
                    let validator = validator.clone();
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellCreateInput =
                            parse_strict_params_allowing_null(params, CELL_CREATE_NULLABLE)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_create(
                                &ctx,
                                auth,
                                input,
                                validator.as_ref(),
                                authorizer.as_ref()
                            )
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("parent_id", IdAccess::View)]),
        ActionSpec::read_only(
            "cell_get",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                let roles = Arc::clone(&roles);
                action_handler(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellGetInput = parse_strict_params(params)?;
                        fuz_db::action_db_call!(ctx, handle_get(ctx.auth.actor(), input, &roles))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        .with_id_access(&[("id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_update",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.clone();
                let authorizer = authorizer.clone();
                action_handler(move |params, ctx| {
                    let validator = validator.clone();
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellUpdateInput =
                            parse_strict_params_allowing_null(params, CELL_UPDATE_NULLABLE)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_update(
                                &ctx,
                                auth,
                                input,
                                validator.as_ref(),
                                authorizer.as_ref()
                            )
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("cell_id", IdAccess::Edit)]),
        ActionSpec::with_side_effects(
            "cell_delete",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let roles = Arc::clone(&roles);
                action_handler(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellDeleteInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(ctx, handle_delete(auth, input, &roles))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Mutation)
        .with_id_access(&[("cell_id", IdAccess::Manage)]),
        ActionSpec::read_only(
            "cell_list",
            AuthSpec::optional_identity(CredentialGate::Any),
            InputShape::Object,
            {
                let roles = Arc::clone(&roles);
                action_handler(move |params, ctx| {
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        // The wire schema is `with_default_fn(..., () => ({}))`, and
                        // `parse_strict_params` maps absent params (and a direct
                        // `Value::Null` caller) to `{}`, so this decodes to an
                        // empty filter.
                        let input: CellListInput = parse_strict_params(params)?;
                        fuz_db::action_db_call!(ctx, handle_list(ctx.auth.actor(), input, &roles))
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Ip)
        // the filters narrow a view-filtered set: `view`, not a kind of their own
        .with_id_access(&[
            ("ids[]", IdAccess::View),
            ("ref", IdAccess::View),
            ("created_by", IdAccess::View),
            ("root_id", IdAccess::View),
        ]),
        ActionSpec::with_side_effects(
            "cell_clone",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let validator = validator.clone();
                let authorizer = authorizer.clone();
                action_handler(move |params, ctx| {
                    let validator = validator.clone();
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellCloneInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call!(
                            ctx,
                            handle_clone(
                                &ctx,
                                auth,
                                input,
                                validator.as_ref(),
                                authorizer.as_ref()
                            )
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        .with_id_access(&[("source_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            CELL_REVIEW_METHOD,
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let authorizer = authorizer.clone();
                let roles = Arc::clone(&roles);
                action_handler(move |params, ctx| {
                    let authorizer = authorizer.clone();
                    let roles = Arc::clone(&roles);
                    Box::pin(async move {
                        let input: CellReviewInput = parse_strict_params(params)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(
                            ctx,
                            handle_review(auth, input, authorizer.as_ref(), &roles)
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        // `view` on the input cell; review authority on the root derived from it
        .with_id_access(&[("cell_id", IdAccess::View)]),
        ActionSpec::with_side_effects(
            "cell_policy_set",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            {
                let authorizer = authorizer.clone();
                action_handler(move |params, ctx| {
                    let authorizer = authorizer.clone();
                    Box::pin(async move {
                        let input: CellPolicySetInput =
                            parse_strict_params_allowing_null(params, CELL_POLICY_SET_NULLABLE)?;
                        let auth = ctx.auth.require_actor()?;
                        fuz_db::action_db_call_ctx!(
                            ctx,
                            handle_policy_set(auth, input, authorizer.as_ref())
                        )
                    })
                })
            },
        )
        .with_rate_limit(RateLimitClass::Account)
        // answers view-then-manage: past the view mask, a non-manager gets 403
        .with_id_access(&[("cell_id", IdAccess::Manage)]),
    ];
    // Grant / field / item / audit verbs concatenate their own spec sets.
    specs.extend(crate::cell_grant_action_specs::build_cell_grant_spec_set(
        Arc::clone(&roles),
        grant_create_authorizer,
        grant_revoke_authorizer,
    ));
    specs.extend(crate::cell_field_action_specs::build_cell_field_spec_set(
        authorizer.as_ref(),
    ));
    specs.extend(crate::cell_item_action_specs::build_cell_item_spec_set(
        authorizer.as_ref(),
    ));
    specs.extend(crate::cell_audit_action_specs::build_cell_audit_spec_set(
        Arc::clone(&roles),
    ));
    specs.extend(
        crate::cell_proposal_action_specs::build_cell_proposal_spec_set(
            validator.as_ref(),
            authorizer.as_ref(),
            roles,
        ),
    );
    specs
}

#[cfg(test)]
mod tests {
    use fuz_auth::RateLimitClass;

    use super::{
        CELL_KIND_LENGTH_MAX, CELL_PATH_LENGTH_MAX, CellSpecSetOptions, SAFE_INTEGER_MAX,
        build_cell_spec_set, validate_cell_kind_length, validate_cell_list_ref, validate_cell_path,
        validate_list_limit, validate_list_offset,
    };

    #[test]
    fn validate_list_limit_bounds() {
        for ok in [None, Some(1), Some(500)] {
            assert!(
                validate_list_limit(ok, 500, "cell_field_list").is_ok(),
                "{ok:?}"
            );
        }
        for (bad, method) in [
            (Some(0), "cell_field_list"),
            (Some(501), "cell_item_list"),
            (Some(-1), "cell_item_list"),
        ] {
            let error = validate_list_limit(bad, 500, method).unwrap_err();
            assert_eq!(error.code, fuz_http::JsonrpcErrorCode::InvalidParams);
            // the bound and the verb go to the debug log, not the wire
            assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE, "{bad:?}");
            assert!(error.data.is_none(), "{error:?}");
        }
    }

    #[test]
    fn validate_list_offset_bounds() {
        for ok in [None, Some(0), Some(1), Some(SAFE_INTEGER_MAX)] {
            assert!(validate_list_offset(ok, "cell_list").is_ok(), "{ok:?}");
        }
        for bad in [
            Some(-1),
            Some(i64::MIN),
            Some(SAFE_INTEGER_MAX + 1),
            Some(i64::MAX),
        ] {
            let error = validate_list_offset(bad, "cell_list").unwrap_err();
            assert_eq!(error.code, fuz_http::JsonrpcErrorCode::InvalidParams);
            // the bound and the verb go to the debug log, not the wire
            assert_eq!(error.message, fuz_http::INVALID_PARAMS_MESSAGE, "{bad:?}");
            assert!(error.data.is_none(), "{error:?}");
        }
    }

    /// Every mounted cell method with the rate-limit class its TS twin
    /// declares, in registration order.
    ///
    /// The sources are `auth/cell_action_specs.ts` and its siblings
    /// (`cell_grant_` / `cell_field_` / `cell_item_` / `cell_audit_` /
    /// `cell_proposal_`). A `None`
    /// row is a spec the twin declares no `rate_limit` on and is as
    /// load-bearing as a `Some` one — the dispatcher consults a bucket only
    /// when a class is declared, so an extra class throttles a method the twin
    /// does not.
    const EXPECTED_RATE_LIMITS: &[(&str, Option<RateLimitClass>)] = &[
        ("cell_create", Some(RateLimitClass::Account)),
        ("cell_get", Some(RateLimitClass::Ip)),
        ("cell_update", Some(RateLimitClass::Mutation)),
        ("cell_delete", Some(RateLimitClass::Mutation)),
        ("cell_list", Some(RateLimitClass::Ip)),
        ("cell_clone", Some(RateLimitClass::Account)),
        ("cell_review", Some(RateLimitClass::Account)),
        ("cell_policy_set", Some(RateLimitClass::Account)),
        ("cell_grant_create", Some(RateLimitClass::Mutation)),
        ("cell_grant_revoke", Some(RateLimitClass::Mutation)),
        ("cell_grant_list", None),
        ("cell_field_set", Some(RateLimitClass::Mutation)),
        ("cell_field_delete", Some(RateLimitClass::Mutation)),
        ("cell_field_list", Some(RateLimitClass::Ip)),
        ("cell_item_insert", Some(RateLimitClass::Mutation)),
        ("cell_item_move", Some(RateLimitClass::Mutation)),
        ("cell_item_delete", Some(RateLimitClass::Mutation)),
        ("cell_item_list", Some(RateLimitClass::Ip)),
        ("cell_audit_list", Some(RateLimitClass::Account)),
        ("cell_proposal_list", Some(RateLimitClass::Account)),
        ("cell_proposal_withdraw", Some(RateLimitClass::Mutation)),
        ("cell_proposal_review", Some(RateLimitClass::Account)),
        ("cell_review_list", Some(RateLimitClass::Account)),
    ];

    fn spec_set() -> Vec<fuz_actions::ActionSpec> {
        build_cell_spec_set(CellSpecSetOptions::new(
            std::sync::Arc::new(fuz_auth::RoleRegistry::default()),
            None,
        ))
    }

    #[test]
    fn rate_limit_classes_match_the_ts_twin() {
        let specs = spec_set();
        let actual: Vec<&str> = specs.iter().map(|s| s.method).collect();
        let expected: Vec<&str> = EXPECTED_RATE_LIMITS.iter().map(|(m, _)| *m).collect();
        assert_eq!(
            actual, expected,
            "EXPECTED_RATE_LIMITS must list every cell spec, in registration order"
        );
        for (method, class) in EXPECTED_RATE_LIMITS {
            let spec = specs
                .iter()
                .find(|s| s.method == *method)
                .unwrap_or_else(|| panic!("missing spec: {method}"));
            assert_eq!(spec.rate_limit, *class, "{method}: rate-limit class");
        }
    }

    /// The cell set passes every registry-time invariant, the rate-limit /
    /// account-axis one among them, without a database: a consumer that
    /// mounts it would otherwise learn of a violation only at boot.
    #[test]
    fn the_cell_spec_set_compiles_into_a_registry() {
        let registry = fuz_actions::ActionRegistry::compile(spec_set())
            .unwrap_or_else(|e| panic!("the cell spec set must compile: {e}"));
        assert_eq!(registry.len(), EXPECTED_RATE_LIMITS.len());
    }

    #[test]
    fn validate_cell_kind_length_bounds() {
        assert_eq!(CELL_KIND_LENGTH_MAX, 64);
        assert!(validate_cell_kind_length(&"a".repeat(CELL_KIND_LENGTH_MAX)).is_ok());
        let error = validate_cell_kind_length(&"a".repeat(CELL_KIND_LENGTH_MAX + 1))
            .expect_err("a kind one unit past the cap must be refused");
        assert_eq!(error.code, fuz_http::JsonrpcErrorCode::InvalidParams);
        assert!(error.data.is_none(), "the refusal carries no reason");
        // empty is another check's: `cell_kind_empty` on create, no match on list
        assert!(validate_cell_kind_length("").is_ok());
        // UTF-16 code units, as `String.length` counts: an astral character costs two.
        let astral_at_max = "\u{1F600}".repeat(CELL_KIND_LENGTH_MAX / 2);
        assert_eq!(astral_at_max.encode_utf16().count(), CELL_KIND_LENGTH_MAX);
        assert!(validate_cell_kind_length(&astral_at_max).is_ok());
        assert!(validate_cell_kind_length(&format!("{astral_at_max}a")).is_err());
    }

    #[test]
    fn validate_cell_path_bounds() {
        assert!(validate_cell_path("/map/main").is_ok());
        assert!(validate_cell_path("x").is_ok());
        assert!(validate_cell_path(&"a".repeat(CELL_PATH_LENGTH_MAX)).is_ok());
        // Empty and over-cap are rejected.
        assert!(validate_cell_path("").is_err());
        assert!(validate_cell_path(&"a".repeat(CELL_PATH_LENGTH_MAX + 1)).is_err());
        // Multibyte-but-BMP: `\u{00FC}` is two UTF-8 bytes and one UTF-16
        // code unit, so a full-length run of it is at the bound, not over.
        assert!(validate_cell_path(&"\u{00FC}".repeat(CELL_PATH_LENGTH_MAX)).is_ok());
        // Astral plane: U+1F600 is one `char` but two UTF-16 code units, so
        // the twin's `String.length` counts it twice. Half the bound in emoji
        // is exactly the bound; one more is over.
        let astral_at_max = "\u{1F600}".repeat(CELL_PATH_LENGTH_MAX / 2);
        assert_eq!(astral_at_max.encode_utf16().count(), CELL_PATH_LENGTH_MAX);
        assert!(validate_cell_path(&astral_at_max).is_ok());
        let astral_over = "\u{1F600}".repeat(CELL_PATH_LENGTH_MAX / 2 + 1);
        assert_eq!(astral_over.encode_utf16().count(), CELL_PATH_LENGTH_MAX + 2);
        assert!(validate_cell_path(&astral_over).is_err());
    }

    /// The `ref` filter takes the `FactHashSchema` grammar the twin declares,
    /// so an off-grammar address is `-32602` rather than an equality test
    /// that can never match. The wire key is `ref`; `ref_hash` is the Rust
    /// field name behind serde's rename.
    #[test]
    fn cell_list_ref_takes_the_fact_hash_grammar() {
        let hex = "abcdef0123456789".repeat(4);
        assert!(validate_cell_list_ref(&format!("blake3:{hex}")).is_ok());
        for refused in [
            // Missing prefix, wrong case, wrong algorithm — the three the
            // permissive parser normalizes rather than refusing.
            String::new(),
            hex.clone(),
            format!("blake3:{}", hex.to_uppercase()),
            format!("sha256:{hex}"),
            // Digest length, either side of the bound.
            format!("blake3:{}", "a".repeat(63)),
            format!("blake3:{}", "a".repeat(65)),
            // The shapes a confused client sends: a cell id, and a probe.
            "3f8a1c2e-1234-4abc-9def-0123456789ab".to_owned(),
            "' OR 1=1--".to_owned(),
        ] {
            assert!(validate_cell_list_ref(&refused).is_err(), "{refused}");
        }
    }
}

/// The `CredentialGate` census over the cell verb surface — the `fuz_cell`
/// half of the readable-in-one-place permissive surface (`fuz_auth`'s half is
/// `action_auth::any_credential_surface`).
///
/// The whole set is `Any` today, deliberately: cells are the content primitive,
/// and a consumer's automation writing cells over an API token is the expected
/// shape, not an anomaly. This test exists so that stays a *statement* rather
/// than an omission — and so a narrowing here is visible as the twin-edit it
/// requires (every method below is in the cross-backend action manifest, so
/// changing one without the matching `fuz_app` change fails the parity gate).
#[cfg(test)]
mod any_credential_surface {
    #[test]
    fn every_cell_verb_admits_any_credential() {
        let specs = super::build_cell_spec_set(super::CellSpecSetOptions::new(
            std::sync::Arc::new(fuz_auth::RoleRegistry::default()),
            None,
        ));
        let gated: Vec<&str> = specs
            .iter()
            .filter(|s| !s.auth.credentials.is_any())
            .map(|s| s.method)
            .collect();
        assert!(
            gated.is_empty(),
            "cell verbs are all Any by decision — narrowing {gated:?} needs a paired fuz_app edit \
             or the cross-backend action-manifest parity gate fails",
        );
    }
}
