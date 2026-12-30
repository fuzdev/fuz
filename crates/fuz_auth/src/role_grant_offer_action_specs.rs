//! Role-grant-offer action specs — consentful grant flow on the Rust
//! spine.
//!
//! Mirrors `fuz_app`'s `auth/role_grant_offer_actions.ts`. Ships the
//! full offer lifecycle (`_create` / `_accept` / `_decline` /
//! `_retract` / `_find` / `_history`) plus `role_grant_revoke` and
//! `role_grant_assign` (admin-only). Handlers emit audit events through
//! `ctx.audit_emit`
//! and fan out WS notifications to the affected counterparty through
//! the `ctx.notification_sender` capability, queued on the post-commit
//! drain (`queue_offer_notification`) so a rolled-back tx never leaks
//! a notification. `Noop` when the consumer wires no WS surface.
//!
//! Handler shape parallels `admin_action_specs.rs`:
//! `ROLE_GRANT_OFFER_ACTION_ENTRIES` static + `RoleGrantOfferActionSpecs`
//! dispatch + the shared
//! [`crate::auth_action_context::AuthenticatedActionContext`]. The
//! `fuz_actions` adapter (`build_role_grant_offer_specs`) reads the
//! entries and surfaces them on the unified registry, same as
//! `build_admin_specs`.

use serde::Serialize;
use serde_json::Value;

use crate::account_queries::{query_account_lock_for_revoke, query_account_lock_live_parties};
use crate::action_auth::AuthSpec;
use crate::action_rate_limit::RateLimitClass;
use crate::actor_queries::{
    CreateRoleGrantInput, query_account_has_active_global_role, query_account_has_global_role,
    query_count_active_accounts_with_global_role_locked, query_create_role_grant,
    query_role_grant_find_unrevoked_for_actor_roles,
};
use crate::admin_action_specs::void_unclaimed_invites;
use crate::audit_emitter::{
    AuditLogInput, AuditPostCommit, RoleGrantAuditGrant, role_grant_audit_metadata,
};
use crate::audit_event_type::AuditEventType;
use crate::auth_action_context::AuthenticatedActionContext;
use crate::auth_action_entry::AuthActionEntry;
use crate::credential_type::CredentialGate;
use crate::id_access::{IdAccess, IdAccessAdminGate, IdAccessGrain};
use crate::name_schema::is_valid_name;
use crate::notification_sender::NotificationSender;
use crate::params_helpers::{parse_pagination_params, parse_role_param};
use crate::request_context::RequestActorContext;
use crate::role::{
    ROLE_ADMIN, ROLE_GRANT_REVOKED_WITH_REASON, ROLE_KEEPER, RoleRegistry, is_builtin_role,
};
use crate::role_grant_offer_queries::{
    AcceptOfferInput, AcceptOfferResult, BuiltinOfferRefusal, CreateRoleGrantOfferInput,
    DeclineOfferInput, RevokeRoleGrantResult, RoleGrantOffer, RoleGrantOfferError, SupersededOffer,
    UnrevokedRoleGrantForActor, default_expiry_from_now, query_accept_offer,
    query_actor_authority_context, query_revoke_role_grant,
    query_role_grant_find_unrevoked_role_for_actor, query_role_grant_offer_create,
    query_role_grant_offer_decline, query_role_grant_offer_find,
    query_role_grant_offer_history_for_account, query_role_grant_offer_lock_for_revoke_cascade,
    query_role_grant_offer_retract, query_scope_lock_shared,
};
use futures::future::BoxFuture;
use fuz_db::{ActionDb, action_db_dispatch};
use fuz_http::{
    InputShape, JsonrpcError, forbidden, internal_error_with_source, invalid_input_params,
    invalid_params, invalid_request, method_not_found, not_found, parse_optional_str_param,
    parse_optional_uuid_param, parse_uuid_param, reject_unknown_keys, require_text_len,
    serialize_result, unauthenticated,
};

/// WS-notification methods for the consentful-grant lifecycle.
///
/// Each is pushed to the affected counterparty and mirrors a TS
/// notification method in
/// `fuz_app/src/lib/auth/role_grant_offer_notifications.ts`; the wire
/// params are `{ offer: RoleGrantOffer }` for the offer-lifecycle events
/// (received / retracted / accepted / declined), `{ offer, reason,
/// cause_id }` for supersede, and a flat `{ role_grant_id, role,
/// scope_kind, scope_id, reason }` for revoked.
///
/// `received` → recipient on create; `retracted` → recipient; `accepted`
/// / `declined` → grantor; `supersede` → each live party of an offer a
/// cascade ended but the one its answer or socket close covers
/// (`queue_supersede_notifications`); `revoked` → revokee, sent by the
/// admin `role_grant_revoke` action, whose method it doesn't share.
pub const ROLE_GRANT_OFFER_RECEIVED_METHOD: &str = "role_grant_offer_received";
pub const ROLE_GRANT_OFFER_RETRACTED_METHOD: &str = "role_grant_offer_retracted";
pub const ROLE_GRANT_OFFER_ACCEPTED_METHOD: &str = "role_grant_offer_accepted";
pub const ROLE_GRANT_OFFER_DECLINED_METHOD: &str = "role_grant_offer_declined";
pub const ROLE_GRANT_OFFER_SUPERSEDE_METHOD: &str = "role_grant_offer_supersede";
pub const ROLE_GRANT_REVOKED_METHOD: &str = "role_grant_revoked";

/// The `role_grant_offer_supersede` reason when a grant's revoke ends a pending
/// offer; the audit row's `cause_id` is the revoked grant.
pub(crate) const SUPERSEDE_REASON_ROLE_GRANT_REVOKED: &str = "role_grant_revoked";
/// The `role_grant_offer_supersede` reason when an accept ends the accepted
/// offer's pending siblings; the audit row's `cause_id` is the accepted offer.
pub(crate) const SUPERSEDE_REASON_SIBLING_ACCEPTED: &str = "sibling_accepted";
/// The `role_grant_offer_supersede` reason when an account's removal ends a
/// pending offer it made or one made to it; the audit row's `cause_id` is the
/// removed account.
pub(crate) const SUPERSEDE_REASON_ACCOUNT_DELETED: &str = "account_deleted";

/// Max length of the free-text `message` on `role_grant_offer_create` and of
/// the `reason` on `role_grant_offer_decline`. Mirrors the TS
/// `ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX`.
pub const ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX: usize = 500;

/// Max length of the free-text `reason` on `role_grant_revoke`, stamped on
/// `role_grant.revoked_reason`.
///
/// Mirrors the TS `ROLE_GRANT_REVOKED_REASON_LENGTH_MAX`. Same value as
/// [`ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX`] today, kept a separate constant
/// because the two are separate columns on separate tables — the twin names
/// them separately for the same reason.
pub const ROLE_GRANT_REVOKED_REASON_LENGTH_MAX: usize = 500;

/// `data.reason` on the offer-create role-not-grantable denial.
/// Mirrors `ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE` in
/// `fuz_app/src/lib/http/error_schemas.ts`.
pub const ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE: &str = "role_grant_offer_role_not_grantable";

/// `data.reason` when the grantor may not confer the role.
///
/// Offer-create and assign answer it for the caller, and an accept when its
/// re-check finds the grantor can no longer confer the offer. Mirrors
/// `ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED`.
pub const ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED: &str = "role_grant_offer_not_authorized";

/// `data.reason` on `query_role_grant_offer_create`'s self-target reject.
pub const ERROR_ROLE_GRANT_OFFER_SELF_TARGET: &str = "role_grant_offer_self_target";

/// `data.reason` when the `to_actor_id` given is no active actor of a live
/// `to_account_id`.
pub const ERROR_ROLE_GRANT_OFFER_ACTOR_ACCOUNT_MISMATCH: &str =
    "role_grant_offer_actor_account_mismatch";

/// `data.reason` when the offer id is missing or belongs to a
/// different recipient, or on retract a different grantor (IDOR mask).
pub const ERROR_ROLE_GRANT_OFFER_NOT_FOUND: &str = "role_grant_offer_not_found";

/// `data.reason` when the offer is in a terminal state on accept, decline or
/// retract.
pub const ERROR_ROLE_GRANT_OFFER_TERMINAL: &str = "role_grant_offer_terminal";

/// `data.reason` when the offer is pending but past `expires_at`.
pub const ERROR_ROLE_GRANT_OFFER_EXPIRED: &str = "role_grant_offer_expired";

/// `data.reason` when an actor-targeted offer is being accepted by a
/// different actor on the same account.
pub const ERROR_ROLE_GRANT_OFFER_ACTOR_MISMATCH: &str = "role_grant_offer_actor_mismatch";

/// `data.reason` when a `role_grant_revoke` target id is missing,
/// already revoked, or belongs to a different actor (IDOR mask).
/// Mirrors `ERROR_ROLE_GRANT_NOT_FOUND`.
pub const ERROR_ROLE_GRANT_NOT_FOUND: &str = "role_grant_not_found";

/// `data.reason` when `role_grant_revoke` or `role_grant_assign` rejects a role
/// whose `grant_paths` lacks `'admin'`, such as `keeper`. Mirrors
/// `ERROR_ROLE_NOT_WEB_GRANTABLE`.
pub const ERROR_ROLE_NOT_WEB_GRANTABLE: &str = "role_not_web_grantable";

/// `data.reason` when a grant path is asked to bind a builtin role to a scope.
///
/// Builtin roles (`admin` / `keeper`) are global-only: every builtin gate
/// reads the global grant, so a scoped one would confer nothing but a
/// misleading row — refused at `role_grant_assign`, `role_grant_offer_create`,
/// and `role_grant_offer_accept`.
pub const ERROR_ROLE_GRANT_BUILTIN_SCOPED: &str = "role_grant_builtin_scoped";

/// `data.reason` when a grant input names a scope kind its role doesn't apply
/// at.
///
/// The kind is one no registry declares, or one the role's
/// [`RoleSpec::applicable_scope_kinds`](crate::RoleSpec::applicable_scope_kinds)
/// doesn't list (any kind, for a global-only role).
///
/// A `-32602` (400), refused before any read by `role_grant_offer_create` and
/// `role_grant_assign` ([`RoleRegistry::scope_kind_applies`]); a pending offer
/// that no longer passes refuses at accept as its grantor no longer
/// authorizing it. Twin of TS `ERROR_ROLE_GRANT_SCOPE_KIND_NOT_APPLICABLE`.
pub const ERROR_ROLE_GRANT_SCOPE_KIND_NOT_APPLICABLE: &str = "role_grant_scope_kind_not_applicable";

/// `data.reason` when a scoped grant's scope doesn't exist.
///
/// Its kind's [`ScopeExists`](crate::ScopeExists) answered `false`
/// ([`RoleRegistry::scope_exists`]).
///
/// A `not_found` (404) on `role_grant_offer_create` and `role_grant_assign`,
/// after the caller's `authorize` admitted the grant, and on
/// `role_grant_offer_accept` for a pending offer whose scope is gone (the
/// offer stays pending). Twin of TS `ERROR_ROLE_GRANT_SCOPE_NOT_FOUND`.
pub const ERROR_ROLE_GRANT_SCOPE_NOT_FOUND: &str = "role_grant_scope_not_found";

/// `data.reason` when `role_grant_revoke` targets the **keeper** account's
/// global `admin` grant.
///
/// A **403**: the keeper would then depend on another admin to grant it back.
/// Mirrors TS `ERROR_CANNOT_REVOKE_KEEPER_ADMIN`.
pub const ERROR_CANNOT_REVOKE_KEEPER_ADMIN: &str = "cannot_revoke_keeper_admin";

/// `data.reason` when `role_grant_revoke` targets a global `admin` grant whose
/// revoke would leave no active admin account.
///
/// A **403**, counted as `account_delete`'s last-admin guard counts (active
/// accounts, active actors), less the grant being revoked, under the same row
/// locks. Mirrors TS
/// `ERROR_CANNOT_REVOKE_LAST_ADMIN`.
pub const ERROR_CANNOT_REVOKE_LAST_ADMIN: &str = "cannot_revoke_last_admin";

/// Admin role allowlist for the dispatcher-gated `role_grant_revoke` /
/// `role_grant_assign` methods.
const ADMIN_GATE_ROLES: &[&str] = &[ROLE_ADMIN];

/// Parsed `role_grant_offer_create` params an [`OfferCreateAuthorize`] gates on.
///
/// Mirrors the `input` arg of TS `RoleGrantOfferCreateAuthorize` (`role`,
/// `scope_id`, `to_account_id`), plus `scope_kind` for scope-typed offers.
#[derive(Debug, Clone)]
pub struct OfferCreateAuthorizeInput {
    pub role: String,
    pub scope_kind: Option<String>,
    pub scope_id: Option<uuid::Uuid>,
    pub to_account_id: uuid::Uuid,
}

/// Consumer-injectable authorization predicate for
/// `role_grant_offer_create` and `role_grant_assign` — the Rust twin of TS
/// `RoleGrantOfferCreateAuthorize`.
///
/// Assign — the global-admin path that confers a grant with no offer — runs
/// it too, so a policy over which grants may exist (a role that must be
/// scoped) holds on both paths. Whether the scope's kind applies to the role
/// and the scope exists is the spine's, not the predicate's: both verbs check
/// them whatever it answers ([`crate::scope_kind`]).
///
/// An offer authorized by a scoped grant must stay at that grant's scope: a
/// scope teardown
/// ([`crate::role_grant_offer_queries::query_role_grant_revoke_for_scope`])
/// supersedes only that scope's offers, so a revokee's offers elsewhere
/// survive it.
///
/// **Object-safe** — dispatched as `Arc<dyn OfferCreateAuthorize>` on the
/// cold offer-create path (one DB-write request, vtable cost negligible).
/// Async via [`BoxFuture`] per the spine's dyn-trait carve-out.
///
/// Invoked AFTER the admin-grantability gate (`roles.is_admin_grantable`), so
/// the predicate only ever sees admin-grantable roles — matching the TS
/// ordering where the callback runs after the grant-path filter. A builtin
/// role never reaches it unless the caller holds a **global** `admin`: the
/// spine decides builtin-role offers itself, so a predicate needs no builtin
/// handling of its own. Returns
/// `Ok(true)` to admit, `Ok(false)` to deny (→ `forbidden` /
/// `role_grant_offer_not_authorized`), or `Err` for a hard error (e.g. a
/// DB failure inside a read of the caller's standing).
///
/// `db` is the request's own handle — both verbs have side effects, so it is
/// the request transaction — and an impl that needs the database (a read of
/// the caller's standing in the scope, say) reads through it
/// with [`fuz_db::action_db_dispatch!`]: no second pool checkout, and the read
/// sees the request's own writes. **Read-only**: the predicate decides, it
/// never writes — a write would commit or roll back with the request, and
/// nothing enforces this but the impl.
///
/// **Runs under the scope lock** when the input is scoped: both verbs take
/// `scope_id`'s lock shared
/// ([`crate::role_grant_offer_queries::query_scope_lock_shared`]) before
/// calling it, so a scope-existence read sees every teardown that committed
/// first (READ COMMITTED's per-statement snapshot, which the server's boot
/// guard, `ensure_read_committed`, holds the database to) and a teardown
/// still to come waits for the request to commit. That holds only for a
/// consumer teardown that goes through
/// [`crate::role_grant_offer_queries::query_role_grant_revoke_for_scope`]
/// before it removes the scope row, or takes
/// [`crate::role_grant_offer_queries::query_scope_lock_exclusive`] first; one
/// that removes the row first leaves the window open, and one that locks the
/// row first deadlocks with a predicate that locks it.
///
/// **An offer carries its grantor's authority**: [`Self::reauthorize`]
/// re-checks it against the grantor's current grants when the offer is
/// accepted and after any revoke of one of the grantor's grants
/// ([`OfferGrantorCheck`]).
pub trait OfferCreateAuthorize: Send + Sync {
    /// Decide an offer or an assign the caller is making now. `auth` is the
    /// request's caller.
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        input: &'a OfferCreateAuthorizeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>>;

    /// Decide whether a pending offer's grantor may still confer it. `grantor`
    /// is built from the database — the grantor's live actor and account and
    /// its active grants, read in the transaction — not from a request, and
    /// `input` is the offer's own `role`, `scope_kind`, `scope_id` and
    /// `to_account_id`. Defaults to [`Self::authorize`]; override it when some
    /// offers are made outside `role_grant_offer_create` under an authority
    /// `authorize` doesn't admit (an offer a consumer verb mints directly
    /// through
    /// [`crate::role_grant_offer_queries::query_role_grant_offer_create`]),
    /// or every such offer is refused at accept and cancelled by the
    /// grantor's next revoke. Twin of the TS hook's `reauthorize`.
    ///
    /// Runs in two places, both read-only:
    ///
    /// - **accept** ([`crate::role_grant_offer_queries::query_accept_offer`]),
    ///   after the offer's claim, under the scoped offer's scope lock and the
    ///   grantor's account row (shared) — so a revoke or a removal of the
    ///   grantor that committed first is seen and one still to come waits;
    /// - **revoke** ([`crate::role_grant_offer_queries::query_revoke_role_grant`]),
    ///   for each of the revokee's outgoing pending offers, against the grants
    ///   it keeps. This call runs **without the scope lock**: the revoke holds
    ///   the offer rows by then, and a scope lock taken after them would
    ///   deadlock with a teardown (which takes the scope lock, then the
    ///   offers). The answer still converges: a teardown that committed first
    ///   left no pending offer at its scope to judge, and one in flight waits
    ///   on the offer rows this revoke holds, then supersedes whatever this
    ///   revoke left pending at its scope.
    fn reauthorize<'a>(
        &'a self,
        grantor: &'a RequestActorContext,
        input: &'a OfferCreateAuthorizeInput,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        self.authorize(grantor, input, db)
    }
}

/// What re-checks a pending offer's grantor.
///
/// The mounting's [`OfferCreateAuthorize`], its [`RoleRegistry`], and the
/// request's transaction.
/// [`crate::role_grant_offer_queries::query_accept_offer`] and
/// [`crate::role_grant_offer_queries::query_revoke_role_grant`] take one.
#[derive(Clone, Copy)]
pub struct OfferGrantorCheck<'a> {
    /// The mounting's offer policy; its [`OfferCreateAuthorize::reauthorize`]
    /// decides app roles.
    pub authorize: &'a dyn OfferCreateAuthorize,
    /// The role registry the offer verbs gate on.
    pub roles: &'a RoleRegistry,
    /// The request's transaction (the hook reads through it).
    pub db: &'a ActionDb<'a>,
}

impl std::fmt::Debug for OfferGrantorCheck<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfferGrantorCheck")
            .field("roles", self.roles)
            .field("db", self.db)
            .finish_non_exhaustive()
    }
}

impl OfferGrantorCheck<'_> {
    /// Whether `offer`'s grantor may still confer it — the spine's offer
    /// rules re-run against the grantor's current state: a role no longer
    /// admin-grantable fails, and so does a scoped builtin or a scope kind the
    /// role no longer applies at; a grantor whose actor or account is gone
    /// fails; a builtin role passes only on a global `admin` (the spine decides
    /// builtins itself, as create does); any other role is the mounting's
    /// [`OfferCreateAuthorize::reauthorize`].
    ///
    /// # Errors
    ///
    /// A [`JsonrpcError`] on a failed read or a hook's hard error.
    pub async fn admits(&self, offer: &RoleGrantOffer) -> Result<bool, JsonrpcError> {
        if !self.admits_shape(offer) {
            return Ok(false);
        }
        let grantor = action_db_dispatch!(self.db, client => {
            query_actor_authority_context(client, offer.from_actor_id).await
        })
        .map_err(|e| internal_error_with_source("offer grantor context read failed", &e))?;
        self.admits_with(grantor.as_ref(), offer).await
    }

    /// [`Self::admits`] against a grantor context the caller read
    /// ([`query_actor_authority_context`] of `offer.from_actor_id`; `None` for a
    /// removed grantor) — for a caller judging several of one grantor's offers
    /// on one read, as a revoke does.
    ///
    /// # Errors
    ///
    /// A [`JsonrpcError`] on a hook's hard error.
    pub async fn admits_with(
        &self,
        grantor: Option<&RequestActorContext>,
        offer: &RoleGrantOffer,
    ) -> Result<bool, JsonrpcError> {
        if !self.admits_shape(offer) {
            return Ok(false);
        }
        let Some(grantor) = grantor else {
            return Ok(false);
        };
        if is_builtin_role(&offer.role) {
            return Ok(AdminOfferAuthorize::admits(grantor));
        }
        let input = OfferCreateAuthorizeInput {
            role: offer.role.clone(),
            scope_kind: offer.scope_kind.clone(),
            scope_id: offer.scope_id,
            to_account_id: offer.to_account_id,
        };
        self.authorize.reauthorize(grantor, &input, self.db).await
    }

    /// Whether `offer`'s scope still exists — its kind's
    /// [`ScopeExists`](crate::ScopeExists) ([`RoleRegistry::scope_exists`]);
    /// `true` for a global offer. The accept and the revoke run it after
    /// [`Self::admits`], as create runs it after `authorize`. Twin of TS
    /// `OfferGrantorCheck.scope_exists`.
    ///
    /// # Errors
    ///
    /// The resolver's error.
    pub async fn scope_exists(&self, offer: &RoleGrantOffer) -> Result<bool, JsonrpcError> {
        self.roles
            .scope_exists(offer.scope_kind.as_deref(), offer.scope_id, self.db)
            .await
    }

    /// The rules that need no grantor: the role is still admin-grantable, no
    /// builtin is bound to a scope, and the role still applies at the kind.
    fn admits_shape(&self, offer: &RoleGrantOffer) -> bool {
        self.roles.is_admin_grantable(&offer.role)
            && !is_scoped_builtin(&offer.role, offer.scope_id)
            && self
                .roles
                .scope_kind_applies(&offer.role, offer.scope_kind.as_deref())
    }
}

/// Default offer-create authorization — the v1 **admin-only** check.
///
/// The caller must hold a **global** `admin` grant; holding the offered role
/// itself confers no power to offer it (no holder-propagation). The global
/// check keys on
/// `has_scoped_role(ADMIN, None)` so a *scoped* `admin` can't escalate into
/// global authority over the offer surface. Mirrors TS `admin_offer_authorize`.
/// The behaviour `build_auth_spec_set` wires when a consumer supplies no custom
/// predicate; a consumer wanting scoped delegation supplies its own
/// `OfferCreateAuthorize` (e.g. one that lets the holder of a scoped grant
/// offer roles within that scope).
#[derive(Debug, Clone, Copy, Default)]
pub struct AdminOfferAuthorize;

impl AdminOfferAuthorize {
    /// The decision itself: whether `auth` holds a **global** `admin` grant.
    /// Reads the request's role-grant snapshot alone — no database.
    #[must_use]
    pub fn admits(auth: &RequestActorContext) -> bool {
        auth.has_scoped_role(ROLE_ADMIN, None)
    }
}

impl OfferCreateAuthorize for AdminOfferAuthorize {
    fn authorize<'a>(
        &'a self,
        auth: &'a RequestActorContext,
        _input: &'a OfferCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        let allowed = Self::admits(auth);
        Box::pin(async move { Ok(allowed) })
    }
}

/// Role-grant-offer action registry — every method, in registration
/// order: `_create` / `_accept` / `_decline` / `_retract` / `_find` /
/// `_history` + `role_grant_revoke` + `role_grant_assign`.
///
/// Auth: every method is `Authenticated` (no role gate at the
/// dispatcher) except `role_grant_revoke` and `role_grant_assign`, which
/// add `roles: ['admin']`. `_create` and `_accept` are session-only
/// ([`CredentialGate::SESSION_ONLY`]) — the two verbs that confer a role.
/// Handler-level checks enforce the admin-grant-path-only
/// constraint (create / revoke) and IDOR guards (accept / decline /
/// retract).
///
/// TS posture: `role_grant_offer_create`, `role_grant_offer_accept`,
/// `role_grant_revoke`, and `role_grant_assign` carry `rate_limit: 'account'`
/// — offer-spam plus the account-existence-oracle surface on create, replay
/// churn on accept (each call locks the offer row and reads the grant), and
/// admin-side burn on the two grant mutations. `_decline` / `_retract` confer
/// nothing but write, so they carry it too, bounding the audit rows a caller
/// can produce. The reads `_find` / `_history` are ungated.
///
/// Id access: `role_grant_offer_create.to_actor_id` is bound to
/// `to_account_id` — an actor that isn't the account's answers like a missing
/// one. The binding carries a disclosure: a successful offer naming an actor
/// tells the grantor that actor belongs to that account, the link
/// `actor_lookup` and `actor_search` hide. Both `scope_id` fields are
/// `delegated`: the mounting's offer predicate decides, and a consumer
/// restates the concrete kind in its TS census overrides.
pub static ROLE_GRANT_OFFER_ACTION_ENTRIES: &[AuthActionEntry] = &[
    // `CredentialGate::SESSION_ONLY` — offering spends the caller's authority
    // to confer a role. Over a leaked API token that is a privilege pivot onto
    // another account: the leak offers a role to an account its holder
    // controls, that account accepts over its own session, and the resulting
    // role_grant outlives revoking the token. Under a consumer authorizer that
    // delegates offering (a scoped holder offering roles in its scope), every
    // such holder's token would be a role-minting credential. An offer is a
    // grantor's consent act, like accepting is the recipient's; scripted
    // conferral is `role_grant_assign`'s, admin-gated and narrowable by a
    // token scope.
    AuthActionEntry {
        method: "role_grant_offer_create",
        auth: AuthSpec::authenticated(CredentialGate::SESSION_ONLY),
        input: InputShape::Object,
        side_effects: true,
        rate_limit: Some(RateLimitClass::Account),
        id_access: &[
            ("to_account_id", IdAccess::Target),
            (
                "to_actor_id",
                IdAccess::Bound {
                    to: "to_account_id",
                },
            ),
            ("scope_id", IdAccess::Delegated),
        ],
    },
    // `CredentialGate::SESSION_ONLY` — the offer verb that moves the
    // *caller's own* authority. Accepting a pending admin offer over a leaked
    // API token is a privilege pivot in the same family as the credential-
    // lifecycle mutations `account_grain(SESSION_ONLY)` closes: the resulting
    // role_grant outlives revoking the token. Consent inherently belongs to a
    // human at a browser, and no automation accepts an offer on its own behalf.
    // `_decline` / `_retract` stay `Any` deliberately — they destroy a pending
    // offer and confer nothing.
    AuthActionEntry {
        method: "role_grant_offer_accept",
        auth: AuthSpec::authenticated(CredentialGate::SESSION_ONLY),
        input: InputShape::Object,
        side_effects: true,
        rate_limit: Some(RateLimitClass::Account),
        id_access: &[("offer_id", IdAccess::Own(IdAccessGrain::Account))],
    },
    AuthActionEntry {
        method: "role_grant_offer_decline",
        auth: AuthSpec::authenticated(CredentialGate::Any),
        input: InputShape::Object,
        side_effects: true,
        rate_limit: Some(RateLimitClass::Account),
        id_access: &[("offer_id", IdAccess::Own(IdAccessGrain::Account))],
    },
    AuthActionEntry {
        method: "role_grant_offer_retract",
        auth: AuthSpec::authenticated(CredentialGate::Any),
        input: InputShape::Object,
        side_effects: true,
        rate_limit: Some(RateLimitClass::Account),
        id_access: &[("offer_id", IdAccess::Own(IdAccessGrain::Actor))],
    },
    AuthActionEntry {
        method: "role_grant_offer_find",
        auth: AuthSpec::authenticated(CredentialGate::Any),
        input: InputShape::Object,
        side_effects: false,
        rate_limit: None,
        id_access: &[("account_id", IdAccess::SelfOrAdmin)],
    },
    AuthActionEntry {
        method: "role_grant_offer_history",
        auth: AuthSpec::authenticated(CredentialGate::Any),
        input: InputShape::Object,
        side_effects: false,
        rate_limit: None,
        id_access: &[("account_id", IdAccess::SelfOrAdmin)],
    },
    AuthActionEntry {
        method: "role_grant_revoke",
        auth: AuthSpec::authenticated_gated(CredentialGate::Any, ADMIN_GATE_ROLES),
        input: InputShape::Object,
        side_effects: true,
        rate_limit: Some(RateLimitClass::Account),
        id_access: &[
            ("actor_id", IdAccess::Admin(IdAccessAdminGate::Role)),
            ("role_grant_id", IdAccess::Admin(IdAccessAdminGate::Role)),
        ],
    },
    AuthActionEntry {
        method: "role_grant_assign",
        auth: AuthSpec::authenticated_gated(CredentialGate::Any, ADMIN_GATE_ROLES),
        input: InputShape::Object,
        side_effects: true,
        rate_limit: Some(RateLimitClass::Account),
        id_access: &[
            ("to_account_id", IdAccess::Admin(IdAccessAdminGate::Role)),
            ("to_actor_id", IdAccess::Admin(IdAccessAdminGate::Role)),
            ("scope_id", IdAccess::Delegated),
        ],
    },
];

/// Top-level dispatcher type — matches the `AdminActionSpecs` /
/// `AccountActionSpecs` shape.
#[derive(Debug, Clone, Copy, Default)]
pub struct RoleGrantOfferActionSpecs;

impl RoleGrantOfferActionSpecs {
    /// Dispatch a role-grant-offer action over the request's `db`.
    ///
    /// # Errors
    ///
    /// Returns a [`JsonrpcError`] on validation failure, denial,
    /// driver error, or serialization failure.
    pub async fn dispatch(
        method: &str,
        params: &Value,
        ctx: &AuthenticatedActionContext<'_>,
        db: &ActionDb<'_>,
        authorize: &dyn OfferCreateAuthorize,
        roles: &RoleRegistry,
    ) -> Result<Value, JsonrpcError> {
        action_db_dispatch!(db, client => {
            dispatch_method(method, params, ctx, client, db, authorize, roles).await
        })
    }
}

/// [`RoleGrantOfferActionSpecs::dispatch`] over the concrete client: `db` is
/// `action_db`'s client, and `action_db` itself goes only to the verbs that ask
/// the [`OfferCreateAuthorize`] (create and assign directly, accept and revoke
/// through an [`OfferGrantorCheck`]).
async fn dispatch_method(
    method: &str,
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    action_db: &ActionDb<'_>,
    authorize: &dyn OfferCreateAuthorize,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    match method {
        "role_grant_offer_create" => {
            handle_role_grant_offer_create(params, ctx, db, action_db, authorize, roles).await
        }
        "role_grant_offer_accept" => {
            let check = OfferGrantorCheck {
                authorize,
                roles,
                db: action_db,
            };
            handle_role_grant_offer_accept(params, ctx, db, &check).await
        }
        "role_grant_offer_decline" => handle_role_grant_offer_decline(params, ctx, db).await,
        "role_grant_offer_retract" => handle_role_grant_offer_retract(params, ctx, db).await,
        "role_grant_offer_find" => handle_role_grant_offer_find(params, ctx, db).await,
        "role_grant_offer_history" => handle_role_grant_offer_history(params, ctx, db).await,
        "role_grant_revoke" => {
            let check = OfferGrantorCheck {
                authorize,
                roles,
                db: action_db,
            };
            handle_role_grant_revoke(params, ctx, db, &check).await
        }
        "role_grant_assign" => {
            handle_role_grant_assign(params, ctx, db, action_db, authorize, roles).await
        }
        _ => Err(method_not_found(method)),
    }
}

/// Queue a JSON-RPC notification to every socket bound to `recipient`,
/// on the post-commit drain (same seam as the audit fan-out) so a
/// rolled-back tx never leaks a notification. The send itself is a
/// non-blocking channel push; `Noop` when the consumer has no WS
/// surface. Twin of the TS `queue_offer_notification`.
fn queue_offer_notification(
    ctx: &AuthenticatedActionContext<'_>,
    recipient: uuid::Uuid,
    method: &'static str,
    params: &Value,
) {
    queue_notification(
        ctx.post_commit,
        ctx.notification_sender,
        recipient,
        method,
        params,
    );
}

/// [`queue_offer_notification`] over the two capabilities it uses, for a
/// caller holding them outside an [`AuthenticatedActionContext`].
fn queue_notification(
    post_commit: &dyn AuditPostCommit,
    notification_sender: &std::sync::Arc<dyn NotificationSender>,
    recipient: uuid::Uuid,
    method: &'static str,
    params: &Value,
) {
    let message = fuz_http::notification(method, params);
    let sender = std::sync::Arc::clone(notification_sender);
    post_commit.queue_notify(Box::new(move || {
        Box::pin(async move {
            sender.send_to_account(recipient, &message);
        })
    }));
}

/// Tell both parties of each offer a grant revoke superseded.
///
/// As the spine's own revokes do: a `role_grant_offer_supersede` frame with `reason`
/// `role_grant_revoked` and the revoked grant as `cause_id`, queued on the
/// post-commit drain.
///
/// For a consumer verb that revokes through
/// [`crate::role_grant_offer_queries::query_revoke_role_grant`] on an action
/// context of its own (the `post_commit` and `notification_sender` it
/// holds). Pair it with one `role_grant_offer_supersede` audit row per offer.
pub fn queue_revoke_supersede_notifications(
    post_commit: &dyn AuditPostCommit,
    notification_sender: &std::sync::Arc<dyn NotificationSender>,
    superseded: &[SupersededOffer],
    revoked_grant_id: uuid::Uuid,
) {
    let revoked_grant = Some(SupersedeCause::Id(revoked_grant_id));
    queue_supersede_frames(
        post_commit,
        notification_sender,
        superseded,
        SUPERSEDE_REASON_ROLE_GRANT_REVOKED,
        SupersedeAudience {
            grantor: revoked_grant,
            recipient: revoked_grant,
        },
    );
}

/// The supersede fan-out over the two capabilities it uses: the one builder
/// of `role_grant_offer_supersede` frames, behind both
/// [`queue_supersede_notifications`] and
/// [`queue_revoke_supersede_notifications`].
fn queue_supersede_frames(
    post_commit: &dyn AuditPostCommit,
    notification_sender: &std::sync::Arc<dyn NotificationSender>,
    superseded: &[SupersededOffer],
    reason: &'static str,
    audience: SupersedeAudience,
) {
    for offer in superseded {
        for (party, cause) in [
            (offer.from_account_id, audience.grantor),
            (offer.offer.to_account_id, audience.recipient),
        ] {
            let Some(cause) = cause else { continue };
            queue_notification(
                post_commit,
                notification_sender,
                party,
                ROLE_GRANT_OFFER_SUPERSEDE_METHOD,
                &serde_json::json!({
                    "offer": &offer.offer,
                    "reason": reason,
                    "cause_id": cause.cause_id(offer),
                }),
            );
        }
    }
}

/// The `cause_id` a party of a superseded offer is sent: an id the cascade
/// names (`Id` — the accepted offer, the revoked `role_grant`, the removed
/// account), or the offer's own grantor actor (`FromActor`, an id its
/// recipient already holds). Twin of the TS `SupersedeCause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupersedeCause {
    /// An id the cascade names.
    Id(uuid::Uuid),
    /// The superseded offer's `from_actor_id`.
    FromActor,
}

impl SupersedeCause {
    const fn cause_id(self, offer: &SupersededOffer) -> uuid::Uuid {
        match self {
            Self::Id(id) => id,
            Self::FromActor => offer.offer.from_actor_id,
        }
    }
}

/// Which parties of a superseded offer a cascade tells, and the `cause_id`
/// each is sent; `None` leaves that party out. A party the cascade's own
/// answer covers (the accepting recipient) or whose account it removes (its
/// connections close) is left out by the call site, which knows which side
/// that party is on. A recipient told of its grantor's account removal is
/// sent the grantor's actor, never the account id, which no recipient sees
/// otherwise. Twin of the TS `SupersedeAudience`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SupersedeAudience {
    /// The grantor's cause (`from_account_id` is told), or `None`.
    pub(crate) grantor: Option<SupersedeCause>,
    /// The recipient's cause (`to_account_id` is told), or `None`.
    pub(crate) recipient: Option<SupersedeCause>,
}

/// Fan out a `role_grant_offer_supersede` notification to the parties of
/// each superseded offer `audience` names, each with its own `cause_id` —
/// the grantor (`from_account_id` off the query RETURNING) and the
/// recipient (`offer.to_account_id`). Sent in the cascade's row order,
/// which is the order of its audit rows, each offer's parties together and
/// its grantor ahead of its recipient — one fixed order, so both spines send
/// a cascade's frames alike. `reason` is `"sibling_accepted"`,
/// `"role_grant_revoked"`, or `"account_deleted"`. Twin of the TS
/// `queue_supersede_notifications`.
///
/// `pub(crate)` as the notification half of the supersede fan-out pair —
/// [`emit_supersede_audits`] is the audit half.
pub(crate) fn queue_supersede_notifications(
    ctx: &AuthenticatedActionContext<'_>,
    superseded: &[SupersededOffer],
    reason: &'static str,
    audience: SupersedeAudience,
) {
    queue_supersede_frames(
        ctx.post_commit,
        ctx.notification_sender,
        superseded,
        reason,
        audience,
    );
}

/// Emit one `role_grant_offer_supersede` audit row per pending offer a
/// cascade invalidated — the accept path (`reason: "sibling_accepted"`),
/// the admin `role_grant_revoke` path and the self-service revoke path (the
/// revokee's incoming siblings and the outgoing offers that fail the re-check,
/// all `"role_grant_revoked"`), and account removal (`"account_deleted"`).
/// `cause_id` is the accepted offer id, the revoked `role_grant` id, or the
/// removed account id respectively.
///
/// The acting pair is read off `ctx`, not passed in: every call site is the
/// caller's own `ctx.auth.actor.id` / `ctx.auth.account.id`, so two adjacent
/// bare `Uuid` params bought nothing but a silently-compiling swap.
///
/// The target pair is the *offer's*: `to_account_id` (the recipient inbox
/// the offer was pending in) and the actor-grain `to_actor_id`, null on
/// account-grain offers. On the accept path that target account happens to
/// equal the acting account — the handler passes `ctx.auth.account.id` as
/// `AcceptOfferInput.to_account_id`, and the supersede UPDATE matches
/// siblings on exactly that column — but on the revoke paths it is the
/// revokee's inbox for an incoming sibling and the recipient's for an offer
/// the revokee made, which is why the two pairs are sourced separately.
pub(crate) async fn emit_supersede_audits(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    superseded: &[SupersededOffer],
    reason: &'static str,
    cause_id: uuid::Uuid,
) -> Result<(), JsonrpcError> {
    emit_supersede_rows(
        ctx.audit,
        ctx.post_commit,
        db,
        ctx.auth,
        ctx.client_ip.clone(),
        superseded,
        (reason, cause_id),
    )
    .await
}

/// The one `role_grant_offer_supersede` row shape: the caller acts, the
/// offer's recipient is the target, and the metadata names the offer, the
/// cascade's `reason` and its `cause_id`.
fn supersede_audit_input(
    caller: &RequestActorContext,
    client_ip: Option<String>,
    entry: &SupersededOffer,
    reason: &'static str,
    cause_id: uuid::Uuid,
) -> AuditLogInput {
    AuditLogInput::for_event(AuditEventType::RoleGrantOfferSupersede)
        .actor(caller.actor.id)
        .account(caller.account.id)
        .target_account(entry.offer.to_account_id)
        .target_actor(entry.offer.to_actor_id)
        .ip(client_ip)
        .metadata(serde_json::json!({
            "offer_id": entry.offer.id.to_string(),
            "role": entry.offer.role,
            "scope_id": entry.offer.scope_id.map(|u| u.to_string()),
            "reason": reason,
            "cause_id": cause_id.to_string(),
        }))
}

/// The audit half of [`queue_revoke_supersede_notifications`].
///
/// One `role_grant_offer_supersede` row per offer a grant revoke superseded
/// (`reason` `role_grant_revoked`, the revoked grant as `cause_id`), the row
/// the spine's own revokes write, routed as every audit emit is
/// ([`crate::route_audit_emit`]).
///
/// For a consumer verb that revokes through
/// [`crate::role_grant_offer_queries::query_revoke_role_grant`] on an action
/// context of its own; `caller` is the acting identity.
///
/// # Errors
///
/// A [`JsonrpcError`] when an in-transaction audit insert fails.
pub async fn emit_revoke_supersede_audits(
    audit: &std::sync::Arc<crate::AuditEmitter>,
    post_commit: &dyn AuditPostCommit,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    caller: &RequestActorContext,
    client_ip: Option<String>,
    superseded: &[SupersededOffer],
    revoked_grant_id: uuid::Uuid,
) -> Result<(), JsonrpcError> {
    emit_supersede_rows(
        audit,
        post_commit,
        db,
        caller,
        client_ip,
        superseded,
        (SUPERSEDE_REASON_ROLE_GRANT_REVOKED, revoked_grant_id),
    )
    .await
}

/// The audit rows of a scope teardown.
///
/// One `role_grant_revoke` row per grant it revoked, then one
/// `role_grant_offer_supersede` row per offer it superseded (`reason`
/// `scope_destroyed`, the destroyed scope as `cause_id`).
///
/// The teardown is
/// [`crate::role_grant_offer_queries::query_role_grant_revoke_for_scope`]
/// over `scope_id`, `teardown` its result. Each revoke row's target is the
/// revokee (the grant's account and actor) and its metadata
/// `{role, role_grant_id, scope_kind, scope_id, reason}` with no `cause_id` —
/// the scope, not a grant, caused it; `revoke_reason` is the reason the
/// teardown stamped on the grants (`scope_destroyed` for `cell_delete`'s). No
/// connection closes: the revoked grants are scoped, and a connection gate
/// admits on global grants alone. Twin of TS `emit_scope_teardown_audits`.
///
/// # Errors
///
/// A [`JsonrpcError`] when an in-transaction audit insert fails.
#[expect(
    clippy::too_many_arguments,
    reason = "the routing pair, the caller and the teardown's three inputs; a struct would only rename them"
)]
pub async fn emit_scope_teardown_audits(
    audit: &std::sync::Arc<crate::AuditEmitter>,
    post_commit: &dyn AuditPostCommit,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    caller: &RequestActorContext,
    client_ip: Option<String>,
    teardown: &crate::role_grant_offer_queries::RevokeForScopeResult,
    scope_id: uuid::Uuid,
    revoke_reason: &str,
) -> Result<(), JsonrpcError> {
    for revoked in &teardown.revoked {
        crate::route_audit_emit(
            audit,
            post_commit,
            db,
            AuditLogInput::for_event(AuditEventType::RoleGrantRevoke)
                .actor(caller.actor.id)
                .account(caller.account.id)
                .target_account(revoked.account_id)
                .target_actor(Some(revoked.actor_id))
                .ip(client_ip.clone())
                .metadata(role_grant_audit_metadata(
                    RoleGrantAuditGrant {
                        role: &revoked.role,
                        role_grant_id: Some(revoked.role_grant_id),
                        scope_kind: revoked.scope_kind.as_deref(),
                        scope_id: Some(revoked.scope_id),
                    },
                    &[("reason", revoke_reason.into())],
                )),
        )
        .await?;
    }
    emit_supersede_rows(
        audit,
        post_commit,
        db,
        caller,
        client_ip,
        &teardown.superseded_offers,
        (crate::role::ROLE_GRANT_SCOPE_DESTROYED_REASON, scope_id),
    )
    .await
}

/// One [`supersede_audit_input`] row per offer, each routed.
async fn emit_supersede_rows(
    audit: &std::sync::Arc<crate::AuditEmitter>,
    post_commit: &dyn AuditPostCommit,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    caller: &RequestActorContext,
    client_ip: Option<String>,
    superseded: &[SupersededOffer],
    (reason, cause_id): (&'static str, uuid::Uuid),
) -> Result<(), JsonrpcError> {
    for entry in superseded {
        crate::route_audit_emit(
            audit,
            post_commit,
            db,
            supersede_audit_input(caller, client_ip.clone(), entry, reason, cause_id),
        )
        .await?;
    }
    Ok(())
}

/// Declared input keys per method, each the exact key set of the TS twin's
/// `object` in `auth/role_grant_offer_action_specs.ts`.
///
/// [`reject_unknown_keys`] runs each list at the top of its handler. Every
/// spec in this family carries an actor axis, so every list declares `acting`
/// — the twin's biconditional.
mod keys {
    /// `role_grant_offer_create`.
    pub const OFFER_CREATE: &[&str] = &[
        "to_account_id",
        "to_actor_id",
        "role",
        "scope_kind",
        "scope_id",
        "message",
        "acting",
    ];
    /// `role_grant_offer_accept`.
    pub const OFFER_ACCEPT: &[&str] = &["offer_id", "acting"];
    /// `role_grant_offer_decline`.
    pub const OFFER_DECLINE: &[&str] = &["offer_id", "reason", "acting"];
    /// `role_grant_offer_retract`.
    pub const OFFER_RETRACT: &[&str] = &["offer_id", "acting"];
    /// `role_grant_offer_find`.
    pub const OFFER_FIND: &[&str] = &["account_id", "acting"];
    /// `role_grant_offer_history`.
    pub const OFFER_HISTORY: &[&str] = &["account_id", "limit", "offset", "acting"];
    /// `role_grant_revoke`.
    pub const ROLE_GRANT_REVOKE: &[&str] = &["actor_id", "role_grant_id", "reason", "acting"];
    /// `role_grant_assign`.
    pub const ROLE_GRANT_ASSIGN: &[&str] = &[
        "to_account_id",
        "to_actor_id",
        "role",
        "scope_kind",
        "scope_id",
        "acting",
    ];
}

// --- create -----------------------------------------------------------

#[derive(Debug)]
struct CreateParams {
    to_account_id: uuid::Uuid,
    role: String,
    scope_kind: Option<String>,
    scope_id: Option<uuid::Uuid>,
    message: Option<String>,
    to_actor_id: Option<uuid::Uuid>,
}

/// Refuse a half-scoped grant input: `scope_kind` and `scope_id` are paired —
/// both absent for a global grant, both present for a scoped one — the
/// `role_grant_scope_kind_paired` / `role_grant_offer_scope_kind_paired`
/// CHECKs, surfaced as `-32602` here rather than a constraint-violation 500.
fn require_scope_paired(
    scope_kind: Option<&str>,
    scope_id: Option<uuid::Uuid>,
) -> Result<(), JsonrpcError> {
    if scope_kind.is_some() != scope_id.is_some() {
        return Err(invalid_input_params(
            "'scope_kind' and 'scope_id' must be given together (both for a scoped grant, \
             neither for a global one)",
            None,
        ));
    }
    Ok(())
}

/// Whether a grant input binds a builtin role to a scope — refused on every
/// grant path (see [`ERROR_ROLE_GRANT_BUILTIN_SCOPED`]).
fn is_scoped_builtin(role: &str, scope_id: Option<uuid::Uuid>) -> bool {
    scope_id.is_some() && is_builtin_role(role)
}

/// The `-32602` a scoped builtin-role grant input answers.
fn builtin_scoped_error() -> JsonrpcError {
    invalid_params(
        "builtin roles are global-only and cannot be scoped",
        Some(ERROR_ROLE_GRANT_BUILTIN_SCOPED),
    )
}

/// The `-32602` a grant input answers when its role doesn't apply at its
/// scope kind.
fn scope_kind_not_applicable_error() -> JsonrpcError {
    invalid_params(
        "the role does not apply at this scope kind",
        Some(ERROR_ROLE_GRANT_SCOPE_KIND_NOT_APPLICABLE),
    )
}

/// The `not_found` a grant answers when its scope doesn't exist.
fn scope_not_found_error() -> JsonrpcError {
    not_found("scope", Some(ERROR_ROLE_GRANT_SCOPE_NOT_FOUND))
}

/// Parse the optional `scope_kind` both grant inputs carry: a scope-kind name
/// ([`is_valid_name`], the shared name grammar and its length cap), twin of the
/// shared `optional(nullable(ScopeKindName))`. Off the grammar is `-32602` with no
/// reason, as an off-grammar `role` is — the index-side `'GLOBAL'` token
/// among it, which with the all-zeros `scope_id` would otherwise equal a
/// global grant's key in the partial unique indexes.
fn parse_scope_kind_param(params: &Value) -> Result<Option<String>, JsonrpcError> {
    let Some(scope_kind) = parse_optional_str_param(params, "scope_kind")? else {
        return Ok(None);
    };
    if !is_valid_name(scope_kind) {
        return Err(invalid_input_params(
            "'scope_kind' is not a valid scope-kind name",
            None,
        ));
    }
    Ok(Some(scope_kind.to_owned()))
}

fn parse_create_params(params: &Value) -> Result<CreateParams, JsonrpcError> {
    reject_unknown_keys(params, keys::OFFER_CREATE)?;
    let to_account_id = parse_uuid_param(params, "to_account_id")?;
    let role = parse_role_param(params, "role")?.to_owned();
    let scope_kind = parse_scope_kind_param(params)?;
    let scope_id = parse_optional_uuid_param(params, "scope_id")?;
    require_scope_paired(scope_kind.as_deref(), scope_id)?;
    let message = parse_optional_str_param(params, "message")?.map(str::to_owned);
    if let Some(message) = message.as_deref() {
        require_text_len(message, ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX, "message")?;
    }
    let to_actor_id = parse_optional_uuid_param(params, "to_actor_id")?;
    Ok(CreateParams {
        to_account_id,
        role,
        scope_kind,
        scope_id,
        message,
        to_actor_id,
    })
}

#[derive(Debug, Serialize)]
struct CreateResult<'a> {
    offer: &'a RoleGrantOffer,
}

async fn handle_role_grant_offer_create(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    action_db: &ActionDb<'_>,
    authorize: &dyn OfferCreateAuthorize,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let parsed = parse_create_params(params)?;
    let caller_actor_id = ctx.auth.actor.id;
    let caller_account_id = ctx.auth.account.id;

    // Admin-grantability gate — registry-driven (`grant_paths` includes
    // `Admin`). The default registry admits only `admin`; a consumer registry
    // admits its app roles. Mirrors TS `role_has_grant_path(role_specs,
    // input.role, GRANT_PATH_ADMIN)`. Runs BEFORE the injected authorize
    // predicate so the predicate only sees admin-grantable roles (matches TS
    // ordering).
    if !roles.is_admin_grantable(&parsed.role) {
        emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
        return Err(forbidden(
            "role not grantable",
            Some(ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE),
        ));
    }

    // Builtin roles are global-only — refused before the injected predicate,
    // so no consumer authorizer can admit a scoped `admin` / `keeper` offer.
    if is_scoped_builtin(&parsed.role, parsed.scope_id) {
        emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
        return Err(builtin_scoped_error());
    }

    // Offering a builtin role is global-admin authority, decided here rather
    // than by the injected predicate: a consumer predicate answering by holding
    // the role (a scope-blind check) would otherwise let a scoped `admin`
    // row offer a global `admin` to a second account it controls. Same denial
    // the default predicate gives.
    if is_builtin_role(&parsed.role) && !ctx.auth.has_scoped_role(ROLE_ADMIN, None) {
        emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
        return Err(forbidden(
            "not authorized to offer this role",
            Some(ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED),
        ));
    }

    // The scope kind must be one the role applies at — read from the registry
    // alone, so refused before any read, and before the predicate, so no
    // consumer policy can admit a role at a kind it doesn't list.
    if !roles.scope_kind_applies(&parsed.role, parsed.scope_kind.as_deref()) {
        emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
        return Err(scope_kind_not_applicable_error());
    }

    // A scoped offer takes the scope lock before the predicate reads the scope,
    // so a teardown that committed first is seen and one still to come waits
    // for this offer, then supersedes it. The query takes it again, free.
    // Mirrors the TS twin.
    if let Some(scope_id) = parsed.scope_id {
        query_scope_lock_shared(db, scope_id)
            .await
            .map_err(|e| internal_error_with_source("role grant offer scope lock failed", &e))?;
    }

    // Injected authorize predicate (TS `RoleGrantOfferCreateAuthorize`).
    // `AdminOfferAuthorize` = the default admin-only check (caller holds
    // `admin`); a consumer can supply a scope-aware predicate (e.g. a
    // classroom teacher offering scoped roles). `Err` surfaces a hard
    // failure; `Ok(false)` is a forensic-audited denial.
    let authz_input = OfferCreateAuthorizeInput {
        role: parsed.role.clone(),
        scope_kind: parsed.scope_kind.clone(),
        scope_id: parsed.scope_id,
        to_account_id: parsed.to_account_id,
    };
    if !authorize
        .authorize(ctx.auth, &authz_input, action_db)
        .await?
    {
        emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
        return Err(forbidden(
            "not authorized to offer this role",
            Some(ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED),
        ));
    }

    // The scope must exist — checked by the spine whatever the predicate
    // decided, after it, so a caller refused the offer never learns whether
    // the scope exists. Under the scope lock taken above.
    if !roles
        .scope_exists(parsed.scope_kind.as_deref(), parsed.scope_id, action_db)
        .await?
    {
        emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
        return Err(scope_not_found_error());
    }

    // Both parties' rules live in the query, after every authority gate above,
    // so a caller refused the conferral learns nothing of the recipient.
    let offer = match query_role_grant_offer_create(
        db,
        CreateRoleGrantOfferInput {
            from_actor_id: caller_actor_id,
            to_account_id: parsed.to_account_id,
            to_actor_id: parsed.to_actor_id,
            role: parsed.role.clone(),
            scope_kind: parsed.scope_kind.clone(),
            scope_id: parsed.scope_id,
            message: parsed.message.clone(),
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    {
        Ok(offer) => offer,
        Err(RoleGrantOfferError::SelfTarget) => {
            emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
            return Err(invalid_params(
                "cannot offer to self",
                Some(ERROR_ROLE_GRANT_OFFER_SELF_TARGET),
            ));
        }
        // A named actor is the mismatch, else the account is not found — the
        // answers `role_grant_assign` gives the same recipient.
        Err(
            RoleGrantOfferError::ActorAccountMismatch | RoleGrantOfferError::RecipientNotActive,
        ) => {
            emit_create_failure_audit(ctx, db, &parsed, caller_account_id, caller_actor_id).await?;
            return Err(recipient_not_found_error(parsed.to_actor_id));
        }
        // The caller's own account was deleted while the request was in
        // flight: refused as the dead credential it now is, as
        // `account_token_create` refuses it, with no audit row from an account
        // that is gone.
        Err(RoleGrantOfferError::GrantorNotActive) => return Err(unauthenticated()),
        Err(err) => return Err(map_offer_error(err, "role_grant_offer_create")),
    };

    // Success audit — actor-grain `target_actor_id` populated when the
    // offer is actor-targeted; account-grain (null) otherwise.
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantOfferCreate)
            .actor(caller_actor_id)
            .account(caller_account_id)
            .target_account(parsed.to_account_id)
            .target_actor(offer.to_actor_id)
            .ip(ctx.client_ip.clone())
            .metadata(serde_json::json!({
                "offer_id": offer.id.to_string(),
                "role": offer.role,
                "scope_id": offer.scope_id.map(|u| u.to_string()),
                "to_account_id": offer.to_account_id.to_string(),
            })),
    )
    .await?;

    // WS notification — the recipient's inbox push. The recipient is
    // `offer.to_account_id`, already in scope — no re-query, unlike an
    // audit-chain-derived design (the flat audit metadata can't
    // reconstruct the 16-field offer payload).
    queue_offer_notification(
        ctx,
        offer.to_account_id,
        ROLE_GRANT_OFFER_RECEIVED_METHOD,
        &serde_json::json!({ "offer": &offer }),
    );

    serialize_result(CreateResult { offer: &offer })
}

async fn emit_create_failure_audit(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    parsed: &CreateParams,
    caller_account_id: uuid::Uuid,
    caller_actor_id: uuid::Uuid,
) -> Result<(), JsonrpcError> {
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantOfferCreate)
            .failure()
            .actor(caller_actor_id)
            .account(caller_account_id)
            .target_account(parsed.to_account_id)
            .target_actor(parsed.to_actor_id)
            .ip(ctx.client_ip.clone())
            .metadata(serde_json::json!({
                "role": parsed.role,
                "scope_id": parsed.scope_id.map(|u| u.to_string()),
                "to_account_id": parsed.to_account_id.to_string(),
            })),
    )
    .await
}

// --- accept -----------------------------------------------------------

#[derive(Debug, Serialize)]
struct AcceptResult<'a> {
    role_grant_id: uuid::Uuid,
    offer: &'a RoleGrantOffer,
    superseded_offer_ids: Vec<uuid::Uuid>,
}

async fn handle_role_grant_offer_accept(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    check: &OfferGrantorCheck<'_>,
) -> Result<Value, JsonrpcError> {
    reject_unknown_keys(params, keys::OFFER_ACCEPT)?;
    let offer_id = parse_uuid_param(params, "offer_id")?;
    let caller_actor_id = ctx.auth.actor.id;
    let caller_account_id = ctx.auth.account.id;

    let result = match query_accept_offer(
        db,
        AcceptOfferInput {
            offer_id,
            to_account_id: caller_account_id,
            actor_id: caller_actor_id,
        },
        check,
    )
    .await
    {
        Ok(result) => result,
        Err(RoleGrantOfferError::BuiltinRefused { offer, refusal }) => {
            return Err(refuse_accept(ctx, db, &offer, AcceptRefusal::Builtin(refusal)).await?);
        }
        Err(RoleGrantOfferError::GrantorNotAuthorized(offer)) => {
            return Err(refuse_accept(ctx, db, &offer, AcceptRefusal::GrantorNotAuthorized).await?);
        }
        Err(RoleGrantOfferError::ScopeNotFound(offer)) => {
            return Err(refuse_accept(ctx, db, &offer, AcceptRefusal::ScopeNotFound).await?);
        }
        // The caller's own account was deleted while the request was in
        // flight: refused as the dead credential it now is, as offer-create
        // refuses a grantor deleted in flight, with no audit row from an
        // account that is gone.
        Err(RoleGrantOfferError::RecipientNotActive) => return Err(unauthenticated()),
        Err(RoleGrantOfferError::GrantorCheck(error)) => return Err(error),
        Err(err) => return Err(map_offer_transition_error(err, "role_grant_offer_accept")),
    };

    // A replay (or a race loser) wrote nothing — the accept that minted the
    // grant already audited it and notified the grantor — so it audits and
    // notifies nothing; every replay would otherwise write and notify again.
    if result.created {
        emit_accept_audits(ctx, db, &result, caller_account_id, caller_actor_id).await?;
    }

    let superseded_offer_ids: Vec<uuid::Uuid> = result
        .superseded_offers
        .iter()
        .map(|s| s.offer.id)
        .collect();
    serialize_result(AcceptResult {
        role_grant_id: result.role_grant_id,
        offer: &result.offer,
        superseded_offer_ids,
    })
}

/// Why the accept query refused to mint an offer's grant.
#[derive(Debug, Clone, Copy)]
enum AcceptRefusal {
    /// A builtin-role offer that must not mint.
    Builtin(BuiltinOfferRefusal),
    /// The grantor can no longer confer the offer.
    GrantorNotAuthorized,
    /// The offer's scope no longer exists.
    ScopeNotFound,
}

/// Answer (and audit) an accept the query refused: a builtin-role offer that
/// must not mint, an offer whose grantor can no longer confer it, or one whose
/// scope is gone.
///
/// The refusal is a forensic event — someone holds an offer the spine won't
/// confer — so it is audited as a `role_grant_offer_accept` **failure**, the
/// way offer-create refusals are. Failure outcomes route through the pool, so
/// the row survives the request's rollback (and the offer, which the rollback
/// leaves pending, keeps refusing). Metadata is the success row's shape minus
/// `role_grant_id` (no grant was minted), plus the wire `reason`.
///
/// Returns the error the verb answers; `Err` only on an audit-emit failure.
async fn refuse_accept(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    offer: &RoleGrantOffer,
    refusal: AcceptRefusal,
) -> Result<JsonrpcError, JsonrpcError> {
    let error = match refusal {
        // `keeper`'s grant path is bootstrap-only — the offer-create answer for
        // a role no offer may confer.
        AcceptRefusal::Builtin(BuiltinOfferRefusal::BootstrapOnly) => forbidden(
            "role not grantable",
            Some(ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE),
        ),
        AcceptRefusal::Builtin(BuiltinOfferRefusal::Scoped) => {
            invalid_request(Some(ERROR_ROLE_GRANT_BUILTIN_SCOPED))
        }
        AcceptRefusal::GrantorNotAuthorized => forbidden(
            "the offer's grantor can no longer confer this role",
            Some(ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED),
        ),
        AcceptRefusal::ScopeNotFound => scope_not_found_error(),
    };
    let reason = error
        .data
        .as_ref()
        .and_then(|d| d.get("reason"))
        .cloned()
        .unwrap_or(Value::Null);
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantOfferAccept)
            .failure()
            .actor(ctx.auth.actor.id)
            .account(ctx.auth.account.id)
            .target_account(ctx.auth.account.id)
            .target_actor(Some(ctx.auth.actor.id))
            .ip(ctx.client_ip.clone())
            .metadata(serde_json::json!({
                "offer_id": offer.id.to_string(),
                "role": offer.role,
                "scope_id": offer.scope_id.map(|u| u.to_string()),
                "reason": reason,
            })),
    )
    .await?;
    Ok(error)
}

async fn emit_accept_audits(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    result: &AcceptOfferResult,
    caller_account_id: uuid::Uuid,
    caller_actor_id: uuid::Uuid,
) -> Result<(), JsonrpcError> {
    // `role_grant_offer_accept` — actor-bound subject; populate both
    // target columns since the actor↔account binding is known.
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantOfferAccept)
            .actor(caller_actor_id)
            .account(caller_account_id)
            .target_account(caller_account_id)
            .target_actor(Some(caller_actor_id))
            .ip(ctx.client_ip.clone())
            .metadata(serde_json::json!({
                "offer_id": result.offer.id.to_string(),
                "role_grant_id": result.role_grant_id.to_string(),
                "role": result.offer.role,
                "scope_id": result.offer.scope_id.map(|u| u.to_string()),
            })),
    )
    .await?;

    // `role_grant_create` — chained on the role_grant just bound to
    // this actor. On self-accept the actor and the target are the
    // same identity.
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantCreate)
            .actor(caller_actor_id)
            .account(caller_account_id)
            .target_account(caller_account_id)
            .target_actor(Some(caller_actor_id))
            .ip(ctx.client_ip.clone())
            .metadata(role_grant_audit_metadata(
                RoleGrantAuditGrant {
                    role: &result.offer.role,
                    role_grant_id: Some(result.role_grant_id),
                    scope_kind: result.offer.scope_kind.as_deref(),
                    scope_id: result.offer.scope_id,
                },
                &[("source_offer_id", result.offer.id.to_string().into())],
            )),
    )
    .await?;

    // One supersede event per sibling — actor-grain inherits the
    // sibling's `to_actor_id` (actor-grain when actor-targeted,
    // account-grain (null) when not).
    emit_supersede_audits(
        ctx,
        db,
        &result.superseded_offers,
        SUPERSEDE_REASON_SIBLING_ACCEPTED,
        result.offer.id,
    )
    .await?;

    // WS notifications. The grantor of the accepted offer learns it was
    // taken; each superseded sibling's *grantor* learns their pending
    // offer was obsoleted (`reason: 'sibling_accepted'`, `cause_id` =
    // the accepted offer). Recipient ids ride on the query RETURNING —
    // `result.from_account_id` (lead grantor) and each
    // `sibling.from_account_id` (sibling grantor) — never the audit
    // `target_account` (which is the accepting account). The siblings'
    // recipient is the caller, whose answer lists `superseded_offer_ids`.
    queue_offer_notification(
        ctx,
        result.from_account_id,
        ROLE_GRANT_OFFER_ACCEPTED_METHOD,
        &serde_json::json!({ "offer": &result.offer }),
    );
    queue_supersede_notifications(
        ctx,
        &result.superseded_offers,
        SUPERSEDE_REASON_SIBLING_ACCEPTED,
        SupersedeAudience {
            grantor: Some(SupersedeCause::Id(result.offer.id)),
            recipient: None,
        },
    );
    Ok(())
}

// --- decline ---------------------------------------------------------

/// Add `reason` to an audit metadata object only when the caller gave one.
///
/// The decline and revoke reasons are optional free text, and their audit
/// schemas (`audit_metadata_schemas` on the TS spine) declare `reason` an
/// optional string: absent when none was given, never `null`. The TS spine
/// omits the key the same way.
fn with_optional_reason(mut metadata: Value, reason: Option<&str>) -> Value {
    if let (Some(reason), Value::Object(map)) = (reason, &mut metadata) {
        map.insert("reason".to_owned(), Value::String(reason.to_owned()));
    }
    metadata
}

async fn handle_role_grant_offer_decline(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Result<Value, JsonrpcError> {
    reject_unknown_keys(params, keys::OFFER_DECLINE)?;
    let offer_id = parse_uuid_param(params, "offer_id")?;
    let reason: Option<String> = parse_optional_str_param(params, "reason")?.map(str::to_owned);
    if let Some(reason) = reason.as_deref() {
        require_text_len(reason, ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX, "reason")?;
    }
    let caller_actor_id = ctx.auth.actor.id;
    let caller_account_id = ctx.auth.account.id;

    let declined = match query_role_grant_offer_decline(
        db,
        DeclineOfferInput {
            offer_id,
            to_account_id: caller_account_id,
            actor_id: caller_actor_id,
            reason: reason.as_deref(),
        },
    )
    .await
    {
        Ok(declined) => declined,
        Err(err) => return Err(map_offer_transition_error(err, "role_grant_offer_decline")),
    };

    // `role_grant_offer_decline` is *to* the offering actor — populate
    // both `target_account_id` (the grantor account, joined in via CTE)
    // and `target_actor_id` (the grantor actor).
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantOfferDecline)
            .actor(caller_actor_id)
            .account(caller_account_id)
            .target_account(declined.from_account_id)
            .target_actor(Some(declined.offer.from_actor_id))
            .ip(ctx.client_ip.clone())
            .metadata(with_optional_reason(
                serde_json::json!({
                    "offer_id": declined.offer.id.to_string(),
                    "role": declined.offer.role,
                    "scope_id": declined.offer.scope_id.map(|u| u.to_string()),
                }),
                reason.as_deref(),
            )),
    )
    .await?;

    // WS notification — the grantor learns their offer was declined. The
    // decline reason rides inside `offer.decline_reason` (stamped on the
    // row), so no sibling field. Grantor account joined in via the CTE.
    queue_offer_notification(
        ctx,
        declined.from_account_id,
        ROLE_GRANT_OFFER_DECLINED_METHOD,
        &serde_json::json!({ "offer": &declined.offer }),
    );

    // the terminal offer, as accept answers its own
    Ok(serde_json::json!({ "offer": &declined.offer }))
}

// --- retract ---------------------------------------------------------

async fn handle_role_grant_offer_retract(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Result<Value, JsonrpcError> {
    reject_unknown_keys(params, keys::OFFER_RETRACT)?;
    let offer_id = parse_uuid_param(params, "offer_id")?;
    let caller_actor_id = ctx.auth.actor.id;
    let caller_account_id = ctx.auth.account.id;

    let retracted = match query_role_grant_offer_retract(db, offer_id, caller_actor_id).await {
        Ok(retracted) => retracted,
        Err(err) => return Err(map_offer_transition_error(err, "role_grant_offer_retract")),
    };

    // `role_grant_offer_retract` is *from* the recipient inbox —
    // `target_account_id` is the recipient account; `target_actor_id`
    // inherits the offer's `to_actor_id` (set on actor-targeted offers,
    // null on account-grain offers).
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantOfferRetract)
            .actor(caller_actor_id)
            .account(caller_account_id)
            .target_account(retracted.to_account_id)
            .target_actor(retracted.to_actor_id)
            .ip(ctx.client_ip.clone())
            .metadata(serde_json::json!({
                "offer_id": retracted.id.to_string(),
                "role": retracted.role,
                "scope_id": retracted.scope_id.map(|u| u.to_string()),
            })),
    )
    .await?;

    // WS notification — the recipient learns their pending offer was
    // pulled. Recipient is `retracted.to_account_id`, on the row.
    queue_offer_notification(
        ctx,
        retracted.to_account_id,
        ROLE_GRANT_OFFER_RETRACTED_METHOD,
        &serde_json::json!({ "offer": &retracted }),
    );

    // the terminal offer, as accept answers its own
    Ok(serde_json::json!({ "offer": &retracted }))
}

// --- find ------------------------------------------------------------

async fn handle_role_grant_offer_find(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Result<Value, JsonrpcError> {
    reject_unknown_keys(params, keys::OFFER_FIND)?;
    let requested_account_id = parse_optional_uuid_param(params, "account_id")?;
    let caller_account_id = ctx.auth.account.id;
    let target = requested_account_id.unwrap_or(caller_account_id);

    // Cross-account inspection requires a **global** admin grant — a
    // scoped admin must not be able to read another account's inbox.
    if target != caller_account_id && !ctx.auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(forbidden("admin required to inspect another account", None));
    }

    let offers = query_role_grant_offer_find(db, target)
        .await
        .map_err(|e| internal_error_with_source("role_grant_offer_find query failed", &e))?;
    Ok(serde_json::json!({ "offers": offers }))
}

// --- history ---------------------------------------------------------

/// Default page size for `role_grant_offer_history`. Mirrors the TS
/// schema's default.
const ROLE_GRANT_OFFER_HISTORY_DEFAULT_LIMIT: i64 = 100;
/// Hard cap on `limit` for `role_grant_offer_history`. Mirrors the TS
/// schema's max.
const ROLE_GRANT_OFFER_HISTORY_LIMIT_MAX: i64 = 500;

async fn handle_role_grant_offer_history(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Result<Value, JsonrpcError> {
    reject_unknown_keys(params, keys::OFFER_HISTORY)?;
    let requested_account_id = parse_optional_uuid_param(params, "account_id")?;
    let caller_account_id = ctx.auth.account.id;
    let target = requested_account_id.unwrap_or(caller_account_id);

    if target != caller_account_id && !ctx.auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(forbidden("admin required to inspect another account", None));
    }

    // The twin declares `limit` as `.min(1).max(500)` and `offset` as
    // `.min(0)`, so an out-of-range page is `-32602` there — clamping it here
    // would silently answer a page for a request the twin refuses.
    let page = parse_pagination_params(
        params,
        ROLE_GRANT_OFFER_HISTORY_DEFAULT_LIMIT,
        ROLE_GRANT_OFFER_HISTORY_LIMIT_MAX,
    )?;

    let offers = query_role_grant_offer_history_for_account(db, target, page.limit, page.offset)
        .await
        .map_err(|e| internal_error_with_source("role_grant_offer_history query failed", &e))?;
    Ok(serde_json::json!({ "offers": offers }))
}

// --- role_grant_revoke (admin-only) ----------------------------------

async fn handle_role_grant_revoke(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    check: &OfferGrantorCheck<'_>,
) -> Result<Value, JsonrpcError> {
    reject_unknown_keys(params, keys::ROLE_GRANT_REVOKE)?;
    let actor_id = parse_uuid_param(params, "actor_id")?;
    let role_grant_id = parse_uuid_param(params, "role_grant_id")?;
    let reason: Option<String> = parse_optional_str_param(params, "reason")?.map(str::to_owned);
    if let Some(reason) = reason.as_deref() {
        require_text_len(reason, ROLE_GRANT_REVOKED_REASON_LENGTH_MAX, "reason")?;
    }

    let locked = role_grant_revoke_lock(ctx, db, check, role_grant_id, actor_id).await?;
    let invites_deleted =
        role_grant_revoke_apply(ctx, db, check, &locked, reason.as_deref()).await?;

    let mut output = serde_json::json!({ "ok": true, "revoked": true });
    if let Some(invites_deleted) = invites_deleted {
        output["invites_deleted"] = invites_deleted.into();
    }
    Ok(output)
}

/// What [`role_grant_revoke_lock`] found and locked, for
/// [`role_grant_revoke_apply`] in the same transaction.
#[derive(Debug)]
pub struct RoleGrantRevokeLocked {
    actor_id: uuid::Uuid,
    role_grant_row: UnrevokedRoleGrantForActor,
    dependent_roles: Vec<String>,
}

/// The first phase of `role_grant_revoke`: its checks and everything it locks
/// before it writes.
///
/// The grant's unlocked read (the IDOR guard: the grant must be the actor's
/// and unrevoked); the admin-grantability gate; for the global `admin` grant,
/// the keeper refusal and the last-admin guard, which locks every active
/// admin's account, actor, and grant rows in id order, then the revokee's
/// account row, and reads under it whether the revokee is an active admin;
/// and, for a global grant whose role has `revoked_with` dependents, the
/// revokee's account row and the offers the cascade will supersede. Refuses
/// as the handler does, each refusal past the read audited.
///
/// [`role_grant_revoke_apply`] is the second phase. The handler runs the two
/// back to back; they're public so a consumer's race tests run the spine's own
/// revoke, in its lock order, rather than a copy of its steps.
///
/// # Errors
///
/// The refusal, or an internal error on a database fault.
pub async fn role_grant_revoke_lock(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    check: &OfferGrantorCheck<'_>,
    role_grant_id: uuid::Uuid,
    actor_id: uuid::Uuid,
) -> Result<RoleGrantRevokeLocked, JsonrpcError> {
    let roles = check.roles;
    let admin_actor_id = ctx.auth.actor.id;
    let admin_account_id = ctx.auth.account.id;

    // IDOR guard + role lookup + actor → account JOIN. Single SELECT
    // resolves the role-grant's account_id for the audit envelope's
    // `target_account_id` and the post-tx socket-close fan-out target.
    let role_grant_row =
        query_role_grant_find_unrevoked_role_for_actor(db, role_grant_id, actor_id)
            .await
            .map_err(|e| {
                internal_error_with_source("role_grant_find_unrevoked_role_for_actor failed", &e)
            })?;
    let Some(role_grant_row) = role_grant_row else {
        return Err(not_found("role_grant", Some(ERROR_ROLE_GRANT_NOT_FOUND)));
    };
    let target_account_id = role_grant_row.account_id;
    let target_actor_id = actor_id;

    // Admin-grantability gate — refuses a role whose `grant_paths` lacks
    // `Admin`, such as `keeper`. Registry-driven: the default registry admits
    // only `admin`, a consumer registry admits its app roles.
    let emit_revoke_failure = || {
        ctx.audit_emit(
            db,
            AuditLogInput::for_event(AuditEventType::RoleGrantRevoke)
                .failure()
                .actor(admin_actor_id)
                .account(admin_account_id)
                .target_account(target_account_id)
                .target_actor(Some(target_actor_id))
                .ip(ctx.client_ip.clone())
                .metadata(role_grant_audit_metadata(
                    RoleGrantAuditGrant {
                        role: &role_grant_row.role,
                        role_grant_id: Some(role_grant_id),
                        scope_kind: role_grant_row.scope_kind.as_deref(),
                        scope_id: role_grant_row.scope_id,
                    },
                    &[],
                )),
        )
    };
    if !roles.is_admin_grantable(&role_grant_row.role) {
        emit_revoke_failure().await?;
        return Err(forbidden(
            "role not web-grantable",
            Some(ERROR_ROLE_NOT_WEB_GRANTABLE),
        ));
    }

    // The global `admin` grant is guarded like the account that holds it:
    // the keeper account's is never revoked (the keeper would then depend on
    // another admin to grant it back), and the grant goes only when an active
    // admin account remains without it — the count leaves this grant out, so a
    // second admin actor on the same account still counts. The count locks what
    // it counted, so a concurrent revoke or account removal can't pass the same
    // guard.
    //
    // Whether the revokee is an active admin is read under its account row:
    // read unlocked, a tombstoned revokee would skip the guard, and an
    // undelete committing before the revoke's write would leave it the last
    // admin with its grant gone. So the count runs first, its value unused,
    // locking the active admins' rows in id order; then the revokee's row is
    // taken (an undelete's `UPDATE` holds it), the read runs under it, and the
    // count runs again, now counting a revokee undeleted since. A revokee
    // active at the first count is among the rows it locked; one undeleted in
    // between is taken out of id order, and a deadlock against another guard
    // rolls one of the two back (answered 503).
    if role_grant_row.role == ROLE_ADMIN && role_grant_row.scope_id.is_none() {
        if query_account_has_global_role(db, &target_account_id, ROLE_KEEPER)
            .await
            .map_err(|e| internal_error_with_source("keeper role check failed", &e))?
        {
            emit_revoke_failure().await?;
            return Err(forbidden(
                "cannot revoke the keeper account's admin grant",
                Some(ERROR_CANNOT_REVOKE_KEEPER_ADMIN),
            ));
        }
        query_count_active_accounts_with_global_role_locked(db, ROLE_ADMIN, Some(&role_grant_id))
            .await
            .map_err(|e| internal_error_with_source("admin count failed", &e))?;
        query_account_lock_for_revoke(db, &actor_id)
            .await
            .map_err(|e| internal_error_with_source("revoke account lock failed", &e))?;
        if query_account_has_active_global_role(db, &target_account_id, ROLE_ADMIN)
            .await
            .map_err(|e| internal_error_with_source("admin role check failed", &e))?
            && query_count_active_accounts_with_global_role_locked(
                db,
                ROLE_ADMIN,
                Some(&role_grant_id),
            )
            .await
            .map_err(|e| internal_error_with_source("admin count failed", &e))?
                == 0
        {
            emit_revoke_failure().await?;
            return Err(forbidden(
                "cannot revoke the last admin's admin grant",
                Some(ERROR_CANNOT_REVOKE_LAST_ADMIN),
            ));
        }
    }

    // A global anchor with `revoked_with` dependents: lock every offer the
    // anchor's revoke and its cascade supersede in one id-ordered statement
    // first, under the revokee's account row, so the cascade never locks
    // offers batch by batch (a scope teardown locking offers at one of the
    // dependents' scopes would meet it in the opposite order).
    let dependent_roles = if role_grant_row.scope_id.is_none() {
        roles.list_roles_revoked_with(&role_grant_row.role)
    } else {
        Vec::new()
    };
    if !dependent_roles.is_empty() {
        query_account_lock_for_revoke(db, &actor_id)
            .await
            .map_err(|e| internal_error_with_source("revoke account lock failed", &e))?;
        query_role_grant_offer_lock_for_revoke_cascade(
            db,
            &actor_id,
            &role_grant_row.role,
            &dependent_roles,
        )
        .await
        .map_err(|e| internal_error_with_source("revoke cascade offer lock failed", &e))?;
    }

    Ok(RoleGrantRevokeLocked {
        actor_id,
        role_grant_row,
        dependent_roles,
    })
}

/// The second phase of `role_grant_revoke`, after [`role_grant_revoke_lock`]
/// in the same transaction: the revoke and its record.
///
/// Revokes the grant (ending the revokee's incoming sibling offers and each
/// offer its actor made that fails the re-check), audits and notifies it, and
/// revokes each `revoked_with` dependent the same way, each reported as caused
/// by this one. A global `admin` grant takes the unclaimed invites its actor
/// issued with it, and the answer is how many; it is `None` for any other grant.
///
/// # Errors
///
/// `role_grant_not_found` when the grant was revoked since the first phase's
/// read, the grantor re-check's own error, or an internal error on a database
/// fault.
pub async fn role_grant_revoke_apply(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    check: &OfferGrantorCheck<'_>,
    locked: &RoleGrantRevokeLocked,
    reason: Option<&str>,
) -> Result<Option<usize>, JsonrpcError> {
    let RoleGrantRevokeLocked {
        actor_id,
        role_grant_row,
        dependent_roles,
    } = locked;
    let (target_actor_id, role_grant_id) = (*actor_id, role_grant_row.id);
    let admin_actor_id = ctx.auth.actor.id;
    let admin_account_id = ctx.auth.account.id;
    let target_account_id = role_grant_row.account_id;

    // The revoke ends the revokee's incoming siblings and every offer its actor
    // made that fails the re-check, taking the revokee's account row and then
    // those offers before the grant (`query_revoke_role_grant` has the order).
    // After the guard, which holds an admin revokee's row already.
    let result = query_revoke_role_grant(
        db,
        check,
        role_grant_id,
        target_actor_id,
        Some(admin_actor_id),
        reason,
    )
    .await
    .map_err(map_revoke_error)?;
    let Some(result) = result else {
        // Raced with another closer or the grant was revoked between
        // the IDOR check and the UPDATE.
        return Err(not_found("role_grant", Some(ERROR_ROLE_GRANT_NOT_FOUND)));
    };

    emit_revoke_audits(
        ctx,
        db,
        &result,
        admin_actor_id,
        admin_account_id,
        target_account_id,
        target_actor_id,
        reason,
        None,
    )
    .await?;

    // A global grant's revoke takes the actor's grants of every role declared
    // `revoked_with` its role (`RoleSpec::revoked_with`), in this transaction,
    // each reported as its own revoke caused by this one. Under the revokee's
    // account row, which the anchor's revoke took, so a dependent granted by a
    // request in flight committed first (read here) or waits for this revoke.
    // Twin of the TS revoke handler's cascade.
    if !dependent_roles.is_empty() {
        let dependents =
            query_role_grant_find_unrevoked_for_actor_roles(db, &target_actor_id, dependent_roles)
                .await
                .map_err(|e| {
                    internal_error_with_source("revoked_with dependents read failed", &e)
                })?;
        for dependent in dependents {
            let Some(dependent_result) = query_revoke_role_grant(
                db,
                check,
                dependent.id,
                target_actor_id,
                Some(admin_actor_id),
                Some(ROLE_GRANT_REVOKED_WITH_REASON),
            )
            .await
            .map_err(map_revoke_error)?
            else {
                continue;
            };
            emit_revoke_audits(
                ctx,
                db,
                &dependent_result,
                admin_actor_id,
                admin_account_id,
                target_account_id,
                target_actor_id,
                Some(ROLE_GRANT_REVOKED_WITH_REASON),
                Some(result.id),
            )
            .await?;
        }
    }

    // Only a global `admin` mints invites, so the ones this actor left open end
    // with its grant, as an account's end with its removal. Under the revokee's
    // account row, taken above.
    if role_grant_row.role != ROLE_ADMIN || role_grant_row.scope_id.is_some() {
        return Ok(None);
    }
    let invites_deleted = void_unclaimed_invites(ctx, db, &[target_actor_id]).await?;
    Ok(Some(invites_deleted))
}

/// A revoke's query error as the verb answers it: the grantor re-check's own
/// error as it stands, anything else a 500 (503 when the database was
/// unavailable).
fn map_revoke_error(error: RoleGrantOfferError) -> JsonrpcError {
    match error {
        RoleGrantOfferError::GrantorCheck(error) => error,
        error => internal_error_with_source("revoke_role_grant query failed", &error),
    }
}

/// Write a revoke's audit rows and queue its notifications. `cause_id` is the
/// anchor grant when a `revoked_with` cascade caused this revoke.
#[expect(
    clippy::too_many_arguments,
    reason = "the audit rows need both sides' account and actor ids, the revoke result, the reason and the cause"
)]
async fn emit_revoke_audits(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    result: &RevokeRoleGrantResult,
    admin_actor_id: uuid::Uuid,
    admin_account_id: uuid::Uuid,
    target_account_id: uuid::Uuid,
    target_actor_id: uuid::Uuid,
    reason: Option<&str>,
    cause_id: Option<uuid::Uuid>,
) -> Result<(), JsonrpcError> {
    let metadata = role_grant_audit_metadata(
        RoleGrantAuditGrant {
            role: &result.role,
            role_grant_id: Some(result.id),
            scope_kind: result.scope_kind.as_deref(),
            scope_id: result.scope_id,
        },
        &[
            ("reason", reason.into()),
            ("cause_id", cause_id.map(|id| id.to_string()).into()),
        ],
    );
    // `role_grant_revoke` — actor-bound subject. `target_actor_id` is
    // the role-grant's grantee; `target_account_id` is its hosting
    // account.
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantRevoke)
            .actor(admin_actor_id)
            .account(admin_account_id)
            .target_account(target_account_id)
            .target_actor(Some(target_actor_id))
            .ip(ctx.client_ip.clone())
            .metadata(metadata),
    )
    .await?;

    // Supersede cascade — one event per pending sibling offer
    // invalidated by the revoke. Recipient is known
    // (`offer.to_account_id`); `target_actor_id` inherits the offer's
    // `to_actor_id`.
    emit_supersede_audits(
        ctx,
        db,
        &result.superseded_offers,
        SUPERSEDE_REASON_ROLE_GRANT_REVOKED,
        result.id,
    )
    .await?;

    // WS notifications. The revokee learns their active grant was pulled
    // — FLAT params (`{role_grant_id, role, scope_kind, scope_id,
    // reason}`, the grant's `scope_kind` and `scope_id` both null for a
    // global grant, every key present), and the
    // closer (`revoked_by`) is deliberately omitted (the revokee
    // doesn't need the admin's identity; the account is implicit in the
    // send target). Both parties of each superseded offer learn it was
    // obsoleted (`reason: 'role_grant_revoked'`, `cause_id` = the revoked
    // role_grant): the revokee is the recipient of its incoming siblings and
    // the grantor of its outgoing offers, and the other party of each is
    // told as well.
    queue_offer_notification(
        ctx,
        target_account_id,
        ROLE_GRANT_REVOKED_METHOD,
        &serde_json::json!({
            "role_grant_id": result.id,
            "role": result.role,
            "scope_kind": result.scope_kind,
            "scope_id": result.scope_id,
            "reason": reason,
        }),
    );
    queue_revoke_supersede_notifications(
        ctx.post_commit,
        ctx.notification_sender,
        &result.superseded_offers,
        result.id,
    );
    Ok(())
}

// --- helpers ---------------------------------------------------------

/// Map a [`RoleGrantOfferError`] from an offer transition (accept, decline,
/// retract) to its JSON-RPC error: a missing offer is the 404 mask, a
/// terminal or expired one an invalid request, an actor-targeted offer
/// reached by another actor a 403. Anything else goes through
/// [`map_offer_error`]; accept's builtin refusal is audited, so its caller
/// handles that variant first.
fn map_offer_transition_error(err: RoleGrantOfferError, ctx_label: &'static str) -> JsonrpcError {
    match err {
        RoleGrantOfferError::NotFound(_) => {
            not_found("offer", Some(ERROR_ROLE_GRANT_OFFER_NOT_FOUND))
        }
        RoleGrantOfferError::AlreadyTerminal(_) => {
            invalid_request(Some(ERROR_ROLE_GRANT_OFFER_TERMINAL))
        }
        RoleGrantOfferError::Expired(_) => invalid_request(Some(ERROR_ROLE_GRANT_OFFER_EXPIRED)),
        RoleGrantOfferError::ActorMismatch(_) => forbidden(
            "offer is targeted to a different actor",
            Some(ERROR_ROLE_GRANT_OFFER_ACTOR_MISMATCH),
        ),
        err => map_offer_error(err, ctx_label),
    }
}

/// Map an unclassified [`RoleGrantOfferError`] to a JSON-RPC 500 (503
/// when it timed out).
/// Classified variants are handled inline at each callsite — they
/// must never reach this mapper.
fn map_offer_error(err: RoleGrantOfferError, ctx_label: &'static str) -> JsonrpcError {
    match err {
        RoleGrantOfferError::Query(e) => internal_error_with_source(ctx_label, &e),
        // Classified variants reach this point only on a convergence
        // regression (a new caller forgot to handle one inline).
        // Surface as a compile-time exhaustive-match check that fails
        // loudly at runtime, rather than silently mapping to a
        // generic 500.
        e @ (RoleGrantOfferError::SelfTarget
        | RoleGrantOfferError::ActorAccountMismatch
        | RoleGrantOfferError::RecipientNotActive
        | RoleGrantOfferError::GrantorNotActive
        | RoleGrantOfferError::NotFound(_)
        | RoleGrantOfferError::AlreadyTerminal(_)
        | RoleGrantOfferError::Expired(_)
        | RoleGrantOfferError::ActorMismatch(_)
        | RoleGrantOfferError::BuiltinRefused { .. }
        | RoleGrantOfferError::GrantorNotAuthorized(_)
        | RoleGrantOfferError::ScopeNotFound(_)
        | RoleGrantOfferError::GrantorCheck(_)) => {
            unreachable!("{ctx_label}: variant {e:?} must be handled inline at the callsite")
        }
    }
}

// --- role_grant_assign (admin-only, immediate conferral) --------------

/// Parsed `role_grant_assign` params: `{to_account_id, to_actor_id?, role,
/// scope_kind?, scope_id?}`. No `message` (no offer for a grantee to read it
/// on). `scope_kind` pairs with `scope_id` exactly as on
/// `role_grant_offer_create` — both or neither — so a scoped grant row
/// satisfies the `role_grant_scope_kind_paired` CHECK.
#[derive(Debug)]
struct AssignParams {
    to_account_id: uuid::Uuid,
    to_actor_id: Option<uuid::Uuid>,
    role: String,
    scope_kind: Option<String>,
    scope_id: Option<uuid::Uuid>,
}

fn parse_assign_params(params: &Value) -> Result<AssignParams, JsonrpcError> {
    reject_unknown_keys(params, keys::ROLE_GRANT_ASSIGN)?;
    let to_account_id = parse_uuid_param(params, "to_account_id")?;
    let to_actor_id = parse_optional_uuid_param(params, "to_actor_id")?;
    let role = parse_role_param(params, "role")?.to_owned();
    let scope_kind = parse_scope_kind_param(params)?;
    let scope_id = parse_optional_uuid_param(params, "scope_id")?;
    require_scope_paired(scope_kind.as_deref(), scope_id)?;
    Ok(AssignParams {
        to_account_id,
        to_actor_id,
        role,
        scope_kind,
        scope_id,
    })
}

/// The refusal for a recipient that is missing or soft-deleted: an actor named
/// that is no active actor of the account is the mismatch, else the account is
/// not found. Offer-create and assign answer a deleted recipient exactly as a
/// missing one, so the call says nothing a missing id wouldn't.
fn recipient_not_found_error(to_actor_id: Option<uuid::Uuid>) -> JsonrpcError {
    if to_actor_id.is_some() {
        invalid_params(
            "to_actor_id does not belong to to_account_id",
            Some(ERROR_ROLE_GRANT_OFFER_ACTOR_ACCOUNT_MISMATCH),
        )
    } else {
        not_found("account", None)
    }
}

/// The forensic `role_grant_create` failure row of a refused assign — no
/// grant was created, so `role_grant_id` is omitted.
async fn emit_assign_failure_audit(
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    parsed: &AssignParams,
) -> Result<(), JsonrpcError> {
    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantCreate)
            .failure()
            .actor(ctx.auth.actor.id)
            .account(ctx.auth.account.id)
            .target_account(parsed.to_account_id)
            .target_actor(parsed.to_actor_id)
            .ip(ctx.client_ip.clone())
            .metadata(role_grant_audit_metadata(
                RoleGrantAuditGrant {
                    role: &parsed.role,
                    role_grant_id: None,
                    scope_kind: parsed.scope_kind.as_deref(),
                    scope_id: parsed.scope_id,
                },
                &[],
            )),
    )
    .await
}

/// Handle `role_grant_assign` — the immediate admin-only conferral path, the
/// consent-free sibling of `role_grant_offer_create` (gated at the dispatcher
/// on a **global** `admin`, and re-checked here). Refuses a role whose
/// `grant_paths` lacks `Admin`, such as `keeper`, and a scoped builtin role,
/// runs the consumer's [`OfferCreateAuthorize`] (refusal →
/// `role_grant_offer_not_authorized`), locks both parties' account rows and
/// refuses either one removed, resolves the target actor, writes the
/// (idempotent) grant, and emits a
/// `role_grant_create` audit row — the same event the offer-accept and
/// self-service paths emit.
///
/// No WS notification in v1 (the grantee picks the capability up on its next
/// authenticated request); a "role granted" notification is a later nicety.
async fn handle_role_grant_assign(
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: &(impl deadpool_postgres::GenericClient + ?Sized),
    action_db: &ActionDb<'_>,
    authorize: &dyn OfferCreateAuthorize,
    roles: &RoleRegistry,
) -> Result<Value, JsonrpcError> {
    let parsed = parse_assign_params(params)?;
    let admin_actor_id = ctx.auth.actor.id;
    let admin_account_id = ctx.auth.account.id;

    // Defense in depth behind the dispatcher's role gate: conferring roles is
    // global-admin authority. A scoped `admin` must never reach the write, or
    // it could assign itself a global `admin`.
    if !ctx.auth.has_scoped_role(ROLE_ADMIN, None) {
        return Err(forbidden(
            "forbidden",
            Some(fuz_http::ERROR_INSUFFICIENT_PERMISSIONS),
        ));
    }

    // Admin-grantability gate — the same registry check the offer/revoke gates
    // use, refusing a role such as `keeper`. Denial is forensic-audited. A
    // builtin role asked for with a scope is refused the same way (audited),
    // with its own reason: builtin roles are global-only.
    let builtin_scoped = is_scoped_builtin(&parsed.role, parsed.scope_id);
    if builtin_scoped || !roles.is_admin_grantable(&parsed.role) {
        emit_assign_failure_audit(ctx, db, &parsed).await?;
        if builtin_scoped && roles.is_admin_grantable(&parsed.role) {
            return Err(builtin_scoped_error());
        }
        return Err(forbidden(
            "role not web-grantable",
            Some(ERROR_ROLE_NOT_WEB_GRANTABLE),
        ));
    }

    // The scope kind must be one the role applies at, as on offer-create:
    // refused before any read and before the predicate.
    if !roles.scope_kind_applies(&parsed.role, parsed.scope_kind.as_deref()) {
        emit_assign_failure_audit(ctx, db, &parsed).await?;
        return Err(scope_kind_not_applicable_error());
    }

    // The consumer's offer policy binds the immediate path too: assign is an
    // offer the grantee doesn't get to decline, so a grant the predicate would
    // refuse as an offer (a role that must be scoped) is refused here, with
    // the offer path's reason. Twin of the TS
    // assign handler's `authorize` call. A scoped grant takes the scope lock
    // first, as offer-create does, so the predicate reads the scope after any
    // teardown that committed first, and a teardown still to come waits for
    // this grant and then revokes it.
    if let Some(scope_id) = parsed.scope_id {
        query_scope_lock_shared(db, scope_id)
            .await
            .map_err(|e| internal_error_with_source("role grant assign scope lock failed", &e))?;
    }
    let authz_input = OfferCreateAuthorizeInput {
        role: parsed.role.clone(),
        scope_kind: parsed.scope_kind.clone(),
        scope_id: parsed.scope_id,
        to_account_id: parsed.to_account_id,
    };
    if !authorize
        .authorize(ctx.auth, &authz_input, action_db)
        .await?
    {
        emit_assign_failure_audit(ctx, db, &parsed).await?;
        return Err(forbidden(
            "not authorized to grant this role",
            Some(ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED),
        ));
    }

    // The scope must exist, whatever the predicate decided — after it, under
    // the scope lock, as on offer-create.
    if !roles
        .scope_exists(parsed.scope_kind.as_deref(), parsed.scope_id, action_db)
        .await?
    {
        emit_assign_failure_audit(ctx, db, &parsed).await?;
        return Err(scope_not_found_error());
    }

    // Both parties' account rows, by account id, locked in one statement in id
    // order, and their actors read under the lock — the lock offer-create
    // takes (`query_role_grant_offer_create`), at
    // its position after every authority gate, so a caller refused the
    // conferral learns nothing of the recipient. The credential was read
    // before this transaction and nothing held the recipient: a delete or a
    // purge of either, committed since, is waited for and seen, and one still
    // to come waits for the grant to commit — so no grant lands on a tombstone
    // (an undelete would bring it back) or meets a purged actor's foreign key.
    // Judged recipient first, then the caller, as offer-create judges them.
    // Mirrors the TS twin.
    let parties =
        query_account_lock_live_parties(db, &[parsed.to_account_id, admin_account_id], &[])
            .await
            .map_err(|e| internal_error_with_source("role grant assign account lock failed", &e))?;
    // The recipient: a live account with an active actor (the named one, when
    // an actor is named).
    let actors = parties.account_live_actor_ids(&parsed.to_account_id);
    let recipient_refused = parsed
        .to_actor_id
        .map_or(actors.is_empty(), |actor_id| !actors.contains(&actor_id));
    if recipient_refused {
        return Err(recipient_not_found_error(parsed.to_actor_id));
    }
    // The caller: a live actor of a live account. One removed since its
    // credential was read is refused as the dead credential it now is, as
    // offer-create refuses its grantor, with no audit row from an account that
    // is gone.
    if !parties
        .account_live_actor_ids(&admin_account_id)
        .contains(&admin_actor_id)
    {
        return Err(unauthenticated());
    }

    // The grant's target actor: the named one, else the account's sole active
    // actor (a multi-actor account must name one).
    let target_actor_id = match (parsed.to_actor_id, actors.as_slice()) {
        (Some(actor_id), _) => actor_id,
        (None, [single]) => *single,
        (None, _) => {
            return Err(invalid_params(
                "to_actor_id is required for a multi-actor account",
                None,
            ));
        }
    };

    // Idempotent write — re-assigning an already-held grant returns the existing
    // row. `scope_kind` + `scope_id` land as the pair the input carried.
    let grant = query_create_role_grant(
        db,
        CreateRoleGrantInput {
            scope_kind: parsed.scope_kind.as_deref(),
            scope_id: parsed.scope_id,
            ..CreateRoleGrantInput::new(target_actor_id, &parsed.role, Some(admin_actor_id))
        },
    )
    .await
    .map_err(|e| internal_error_with_source("create_role_grant failed", &e))?;

    ctx.audit_emit(
        db,
        AuditLogInput::for_event(AuditEventType::RoleGrantCreate)
            .actor(admin_actor_id)
            .account(admin_account_id)
            .target_account(parsed.to_account_id)
            .target_actor(Some(target_actor_id))
            .ip(ctx.client_ip.clone())
            .metadata(role_grant_audit_metadata(
                RoleGrantAuditGrant {
                    role: &grant.role,
                    role_grant_id: Some(grant.id),
                    scope_kind: parsed.scope_kind.as_deref(),
                    scope_id: grant.scope_id,
                },
                &[],
            )),
    )
    .await?;

    Ok(serde_json::json!({ "ok": true, "role_grant_id": grant.id }))
}

#[cfg(test)]
mod tests {
    use super::{
        AdminOfferAuthorize, ROLE_GRANT_OFFER_ACTION_ENTRIES, ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX,
        ROLE_GRANT_REVOKED_REASON_LENGTH_MAX, is_scoped_builtin, keys, parse_assign_params,
        parse_create_params, reject_unknown_keys, require_text_len,
    };
    use crate::name_schema::NAME_LENGTH_MAX;
    use crate::request_context::RequestActorContext;
    use crate::role_grant_schema::RoleGrantRow;
    use crate::{AccountRow, ActorRow};
    use fuz_testing::assert_invalid_input_params;
    use serde_json::{Value, json};
    use uuid::Uuid;

    /// Every method's declared key list, paired with the dispatch name whose
    /// handler runs it.
    const KEY_TABLE: &[(&str, &[&str])] = &[
        ("role_grant_offer_create", keys::OFFER_CREATE),
        ("role_grant_offer_accept", keys::OFFER_ACCEPT),
        ("role_grant_offer_decline", keys::OFFER_DECLINE),
        ("role_grant_offer_retract", keys::OFFER_RETRACT),
        ("role_grant_offer_find", keys::OFFER_FIND),
        ("role_grant_offer_history", keys::OFFER_HISTORY),
        ("role_grant_revoke", keys::ROLE_GRANT_REVOKE),
        ("role_grant_assign", keys::ROLE_GRANT_ASSIGN),
    ];

    const TO_ACCOUNT: &str = "3f8a1c2e-1234-4abc-9def-0123456789ab";

    #[test]
    fn every_offer_key_list_belongs_to_a_registered_method_and_declares_acting() {
        assert_eq!(
            KEY_TABLE.len(),
            ROLE_GRANT_OFFER_ACTION_ENTRIES.len(),
            "one key list per registered method"
        );
        for (method, allowed) in KEY_TABLE {
            let entry = ROLE_GRANT_OFFER_ACTION_ENTRIES
                .iter()
                .find(|e| e.method == *method)
                .unwrap_or_else(|| panic!("{method} is not a registered method"));
            assert!(
                entry.auth.needs_actor() && allowed.contains(&"acting"),
                "{method}: the actor axis and the declared selector go together"
            );
            let error = reject_unknown_keys(&json!({"nope": 1}), allowed)
                .expect_err(&format!("{method} must refuse an undeclared key"));
            assert_invalid_input_params(&error, None);
        }
    }

    /// `scope_kind` and `message` are `optional(nullable(...))` strings on the twin, so a
    /// present wrong type is `-32602` there rather than a dropped field.
    #[test]
    fn offer_create_refuses_wrong_typed_optionals_and_unknown_keys() {
        for params in [
            json!({"to_account_id": TO_ACCOUNT, "role": "admin", "scope_kind": 42}),
            json!({"to_account_id": TO_ACCOUNT, "role": "admin", "message": true}),
            json!({"to_account_id": TO_ACCOUNT, "role": "admin", "nope": 1}),
        ] {
            let error =
                parse_create_params(&params).expect_err(&format!("{params} must be refused"));
            assert_invalid_input_params(&error, None);
        }

        let parsed = parse_create_params(&json!({
            "to_account_id": TO_ACCOUNT,
            "role": "admin",
            "scope_kind": Value::Null,
            "message": Value::Null,
        }))
        .expect("a nullish optional reads as absent");
        assert!(parsed.scope_kind.is_none() && parsed.message.is_none());
    }

    /// `scope_kind` pairs with `scope_id` on both grant inputs — both or
    /// neither. A half-scoped input is `-32602`, never the paired-CHECK 500.
    #[test]
    fn grant_inputs_refuse_an_unpaired_scope() {
        const SCOPE: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
        for params in [
            json!({"to_account_id": TO_ACCOUNT, "role": "teacher", "scope_id": SCOPE}),
            json!({"to_account_id": TO_ACCOUNT, "role": "teacher", "scope_kind": "classroom"}),
        ] {
            let assign = parse_assign_params(&params)
                .expect_err(&format!("assign: unpaired scope {params}"));
            assert_invalid_input_params(&assign, None);
            let create = parse_create_params(&params)
                .expect_err(&format!("create: unpaired scope {params}"));
            assert_invalid_input_params(&create, None);
        }

        let parsed = parse_assign_params(&json!({
            "to_account_id": TO_ACCOUNT,
            "role": "teacher",
            "scope_kind": "classroom",
            "scope_id": SCOPE,
        }))
        .expect("a paired scope parses");
        assert_eq!(parsed.scope_kind.as_deref(), Some("classroom"));
        assert_eq!(parsed.scope_id, Some(Uuid::parse_str(SCOPE).unwrap()));

        let global = parse_assign_params(&json!({
            "to_account_id": TO_ACCOUNT,
            "role": "teacher",
            "scope_kind": Value::Null,
            "scope_id": Value::Null,
        }))
        .expect("a null pair reads as global");
        assert!(global.scope_kind.is_none() && global.scope_id.is_none());
    }

    /// `scope_kind` is a scope-kind name on both grant inputs — the
    /// grammar and length cap of the twin's shared `ScopeKindName` — and off
    /// it is `-32602` with no reason, as an off-grammar `role` is.
    #[test]
    fn grant_inputs_hold_scope_kind_to_the_scope_kind_grammar() {
        const SCOPE: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
        const NIL: &str = "00000000-0000-0000-0000-000000000000";
        assert_eq!(NAME_LENGTH_MAX, 64);
        let params = |scope_kind: &str, scope_id: &str| {
            json!({
                "to_account_id": TO_ACCOUNT,
                "role": "teacher",
                "scope_kind": scope_kind,
                "scope_id": scope_id,
            })
        };
        let at_max = "a".repeat(NAME_LENGTH_MAX);
        for admitted in ["classroom", "a", "a_b_c", at_max.as_str()] {
            let assign =
                parse_assign_params(&params(admitted, SCOPE)).expect("assign: on the grammar");
            assert_eq!(assign.scope_kind.as_deref(), Some(admitted));
            let create =
                parse_create_params(&params(admitted, SCOPE)).expect("create: on the grammar");
            assert_eq!(create.scope_kind.as_deref(), Some(admitted));
        }
        // An astral-plane character is two UTF-16 units, as `String.length`
        // counts, and off the alphabet whatever the count.
        let astral_at_max = "\u{1F600}".repeat(NAME_LENGTH_MAX / 2);
        assert_eq!(astral_at_max.encode_utf16().count(), NAME_LENGTH_MAX);
        let refused = [
            "GLOBAL".to_owned(),
            "Classroom".to_owned(),
            "class-room".to_owned(),
            "room1".to_owned(),
            "_room".to_owned(),
            "room_".to_owned(),
            "a__b".to_owned(),
            "class room".to_owned(),
            String::new(),
            astral_at_max,
            format!("{at_max}a"),
        ];
        for refused in &refused {
            for scope_id in [SCOPE, NIL] {
                let assign = parse_assign_params(&params(refused, scope_id))
                    .expect_err(&format!("assign: off the grammar {refused:?}"));
                assert_invalid_input_params(&assign, None);
                let create = parse_create_params(&params(refused, scope_id))
                    .expect_err(&format!("create: off the grammar {refused:?}"));
                assert_invalid_input_params(&create, None);
            }
        }
    }

    #[test]
    fn only_builtin_roles_bound_to_a_scope_are_scoped_builtins() {
        let scope = Some(Uuid::from_u128(1));
        assert!(is_scoped_builtin("admin", scope));
        assert!(is_scoped_builtin("keeper", scope));
        assert!(!is_scoped_builtin("admin", None));
        assert!(!is_scoped_builtin("teacher", scope));
    }

    /// The default offer authorizer reads the **global** admin grant: a
    /// scoped `admin` row authorizes no offer.
    #[test]
    fn admin_offer_authorize_ignores_a_scoped_admin() {
        let mut scoped = actor_ctx(&[]);
        scoped.role_grants.push(RoleGrantRow {
            id: Uuid::nil(),
            actor_id: Uuid::nil(),
            role: "admin".to_owned(),
            scope_id: Some(Uuid::from_u128(1)),
        });
        assert!(!AdminOfferAuthorize::admits(&scoped));
    }

    #[test]
    fn role_grant_assign_refuses_an_unknown_key() {
        let error = parse_assign_params(&json!({
            "to_account_id": TO_ACCOUNT,
            "role": "admin",
            "message": "no such field on this verb",
        }))
        .expect_err("assign declares no `message`");
        assert_invalid_input_params(&error, None);
    }

    /// The free-text bound is the twin's `bounded_string({max: n})`: inclusive at
    /// the bound, refused one past it, and counted in **characters** — a
    /// 500-character multibyte note is under the cap even though its byte
    /// length is far over.
    #[test]
    fn free_text_bound_matches_the_ts_max() {
        assert_eq!(ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX, 500);
        assert_eq!(ROLE_GRANT_REVOKED_REASON_LENGTH_MAX, 500);
        let max = ROLE_GRANT_OFFER_MESSAGE_LENGTH_MAX;
        assert!(require_text_len("", max, "message").is_ok());
        assert!(require_text_len(&"a".repeat(max), max, "message").is_ok());
        assert!(require_text_len(&"a".repeat(max + 1), max, "message").is_err());
        let multibyte = "\u{00FC}".repeat(max);
        assert!(multibyte.len() > max, "the byte length is over the bound");
        assert!(require_text_len(&multibyte, max, "message").is_ok());
        assert!(require_text_len(&"\u{00FC}".repeat(max + 1), max, "message").is_err());
        // Astral plane: U+1F600 is one `char` but two UTF-16 code units, so
        // the twin's `String.length` counts it twice. Half the bound in
        // emoji is exactly the bound; one more is over.
        let astral_at_max = "\u{1F600}".repeat(max / 2);
        assert_eq!(astral_at_max.encode_utf16().count(), max);
        assert!(require_text_len(&astral_at_max, max, "message").is_ok());
        let astral_over = "\u{1F600}".repeat(max / 2 + 1);
        assert_eq!(astral_over.encode_utf16().count(), max + 2);
        assert!(require_text_len(&astral_over, max, "message").is_err());
    }

    fn actor_ctx(roles: &[&str]) -> RequestActorContext {
        RequestActorContext {
            account: AccountRow {
                id: Uuid::nil(),
                username: "u".to_owned(),
            },
            actor: ActorRow {
                id: Uuid::nil(),
                account_id: Uuid::nil(),
                name: "a".to_owned(),
            },
            role_grants: roles
                .iter()
                .map(|r| RoleGrantRow {
                    id: Uuid::nil(),
                    actor_id: Uuid::nil(),
                    role: (*r).to_owned(),
                    scope_id: None,
                })
                .collect(),
        }
    }

    /// `AdminOfferAuthorize` admits iff the caller holds `admin` — holding the
    /// offered role itself confers nothing (no holder-propagation).
    #[test]
    fn admin_offer_authorize_requires_admin() {
        // An admin may offer a role it doesn't personally hold.
        let admin = actor_ctx(&["admin"]);
        assert!(AdminOfferAuthorize::admits(&admin), "admin → admit");
        // A non-admin holder of the offered role is denied (no propagation).
        let holder = actor_ctx(&["post"]);
        assert!(
            !AdminOfferAuthorize::admits(&holder),
            "non-admin holder → deny"
        );
    }
}
