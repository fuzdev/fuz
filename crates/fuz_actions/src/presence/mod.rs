//! The presence verbs over `fuz_realtime`'s [`PresenceRegistry`]: watch,
//! unwatch, hold, and release, as a spec set a consumer mounts with its own
//! authorizer.
//!
//! A presence set's watchers hear the set's publishes and who is present (the
//! registry's module doc). The spine owns the verbs and the consumer supplies
//! the authorizer, as with the room verbs: [`build_presence_spec_set`]
//! returns the specs, each [`ActionSpec::ws_only`] (a watch or a hold belongs
//! to a socket; over HTTP they answer `method_not_found`), actor-required, and
//! without side effects — the registry is memory, so no transaction opens.
//! Every verb takes a batch, `{set_ids}`, since a tab follows every group it
//! belongs to at once:
//!
//! - **`presence_watch`** watches each set the authorizer allows and answers
//!   each one's snapshot (`{snapshots}`, in the order named);
//! - **`presence_hold`** holds each set the authorizer allows, answering the
//!   sets held (`{set_ids}`): a set the connection holds already as the
//!   acting actor is answered held with no read, and the rest are reserved,
//!   read once, and admitted;
//! - **`presence_unwatch`** and **`presence_release`** end the connection's
//!   own watches and holds of the sets named, answering the sets they ended.
//!
//! A set the caller may not watch or hold, one an eviction, a withdrawal, or a
//! release refused in flight, one already held whose hold any of them ended
//! meanwhile, and one whose cap refused a new actor, are simply absent from the
//! answer (the IDOR mask), never an error. A batch names at most
//! [`PRESENCE_SET_IDS_MAX`] ids, repeats included, a bound in the input
//! schema (`invalid_params` past it, with no reason), and each set once in
//! its answer.
//!
//! ## The consumer's seams ([`PresenceSpecSetOptions`])
//!
//! - **[`PresenceAuthorize`]** decides a batch with one read, for a watch or
//!   a hold ([`PresenceAccess`]): [`PresenceVerdict::Allow`] carries the
//!   [`RealtimeScope`] the watch or hold is admitted under, for eviction, and
//!   for a hold an optional cap on actors present below the registry's. It
//!   gets the caller's ids and the database, never the request's role
//!   grants, and reads inside the reserve window (the trait doc), as
//!   `room_join`'s authorizer does.
//! - **Credentials** ([`PresenceSpecSetOptions::admit_credentials`]): the
//!   [`CredentialGate`] of the two verbs that admit, `presence_watch` and
//!   `presence_hold` — [`CredentialGate::SESSION_ONLY`] by default, so a
//!   leaked API token can't hear a set or show itself in one, and
//!   [`CredentialGate::Any`] only where a consumer widens it on purpose.
//!   Unwatch and release take any credential: they act only on what the
//!   connection's own watch or hold granted.
//! - **Rate limits.** `presence_watch` and `presence_hold` carry the spine's
//!   per-account class ([`RateLimitClass::Account`]), charged once per
//!   request however many sets it names: each runs the authorizer's one read.
//!   A hold makes at most one event per set it adds, and a watch none.
//! - **Bounds** are the registry's: a batch that would pass the connection's
//!   watches or holds refuses whole (`presence_watch_limit`,
//!   `presence_hold_limit`), admitting none.
//! - **Server-side operations are no verbs.** The consumer calls
//!   [`PresenceRegistry::evict`] after its own authority change commits,
//!   queued with [`queue_presence_evict`], and [`PresenceRegistry::withdraw`]
//!   when the actor takes back a hold it chose, queued with
//!   [`queue_presence_withdraw`] — each a revocation on the handler's
//!   `post_commit_effects` ([`PostCommitEffects::push_revocation`]), which
//!   runs on a commit and when the commit step fails, since that commit may
//!   have landed. It publishes after its own write commits, queued with
//!   [`queue_presence_publish`] ([`PresenceRegistry::publish`],
//!   [`PresenceRegistry::publish_to_actors`]).
//! - **The publish fence.** A removal calls [`queue_presence_evict`] last in
//!   its transaction, after every database lock it takes, naming the sets to
//!   fence: it acquires their fences and hands them to the revocation that
//!   evicts and only then drops them, so no publish of a write committed
//!   after the removal reaches the removed. One fence per set per request;
//!   neither lock is reentrant. The rule and the lock-order argument are
//!   `fuz_realtime`'s `presence_registry` module doc, "The publish fence".
//!
//! ## A batch, step by step
//!
//! The dispatcher's account charge; parse (the bound included) and dedupe;
//! for a hold, the sets already held set aside; the registry's reserve (the
//! batch is now reachable by evictions); the authorizer's one read; then the
//! request's own signal — a client `cancel` drops it here, answering
//! `request_cancelled` — and the registry's admit. A socket closing
//! mid-authorizer drops the request future, and with it the batch in flight.
//!
//! ## Wire
//!
//! A batch that would pass the connection's bound on watches or holds is
//! refused with `data.reason`, one of the `ERROR_PRESENCE_*` constants. The notifications
//! are the `PRESENCE_*_METHOD` constants `fuz_realtime` fans out (its
//! `presence_registry` module doc says what each promises).

use std::collections::HashSet;
use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_auth::{AuthSpec, CredentialGate, IdAccess, IdAccessGrain, RateLimitClass};
use fuz_db::ActionDb;
use fuz_http::{InputShape, JsonrpcError};
use fuz_realtime::{
    EvictReason, PresenceError, PresenceEvictTarget, PresenceHoldAdmit, PresenceRegistry,
    PresenceSetId, RealtimeScope,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::action_context::ActionContext;
use crate::action_registry::ActionHandler;
use crate::action_spec::ActionSpec;
use crate::hub_flow::{admit_in_place, request_cancelled, require_caller};
use crate::post_commit_effects::PostCommitEffects;

/// Watch sets: `{set_ids}` → `{snapshots}`, each admitted set's snapshot in
/// the order named.
pub const PRESENCE_WATCH_METHOD: &str = "presence_watch";
/// Stop watching sets: `{set_ids}` → `{set_ids}`, the sets it was watching.
pub const PRESENCE_UNWATCH_METHOD: &str = "presence_unwatch";
/// Hold sets as the acting actor: `{set_ids}` → `{set_ids}`, the sets held.
pub const PRESENCE_HOLD_METHOD: &str = "presence_hold";
/// End the acting actor's holds of sets on this connection: `{set_ids}` →
/// `{set_ids}`, the sets whose hold it ended or refused in flight.
pub const PRESENCE_RELEASE_METHOD: &str = "presence_release";

/// The batch would pass the connection's bound on watches.
pub const ERROR_PRESENCE_WATCH_LIMIT: &str = "presence_watch_limit";
/// The batch would pass the connection's bound on holds.
pub const ERROR_PRESENCE_HOLD_LIMIT: &str = "presence_hold_limit";

/// The most set ids one request names, repeats included: the `max_length`
/// of every presence verb's `set_ids`, refused at params past it. Twin of
/// `fuz_app`'s `PRESENCE_SET_IDS_MAX`.
pub const PRESENCE_SET_IDS_MAX: usize = 256;

/// Which access an authorizer decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceAccess {
    /// A watch: the caller hears the set's publishes and who is present.
    Watch,
    /// A hold: the caller's actor is present in the set, seen by its
    /// watchers.
    Hold,
}

/// What [`PresenceAuthorize`] decides on: who asks, for which sets and
/// access. The caller's identity, never its authority (the room verbs'
/// `RoomAuthorizeInput` says why).
#[derive(Debug, Clone, Copy)]
pub struct PresenceAuthorizeInput<'a> {
    pub actor_id: Uuid,
    pub account_id: Uuid,
    /// The sets, in the batch's order, each once.
    pub set_ids: &'a [PresenceSetId],
    pub access: PresenceAccess,
}

/// An authorizer's answer for one set: the twin of the room verbs'
/// `RoomVerdict`, its cap counting actors present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceVerdict {
    /// Absent from the answer, as a missing set is.
    Deny,
    /// Admitted under `scope` (eviction's handle on it); `max_present` lowers
    /// the registry's cap for a hold that would make its actor present, and a
    /// watch ignores it.
    Allow {
        scope: Option<RealtimeScope>,
        max_present: Option<usize>,
    },
}

/// The consumer's decision on a batch of watches or holds, with one read.
///
/// Runs between the registry's reserve and admit, so an eviction landing
/// while it reads still reaches the batch. It reads through `db`, the
/// request's pooled client (the specs have no side effects, so there is no
/// transaction), under READ COMMITTED, and must only read. **Authority is
/// read through `db`, inside the reserve window, never from the request**:
/// the dispatcher's role grants predate the reserve, and a verdict on them
/// could admit an actor an eviction already missed. It answers one verdict
/// per set, in `input.set_ids`' order; a list of another length is a bug,
/// answered `internal_error` and admitting none. A set it doesn't know is a
/// [`PresenceVerdict::Deny`].
///
/// **Object-safe** — dispatched as `Arc<dyn PresenceAuthorize>`, async
/// through a [`BoxFuture`] per the spine's dyn-trait carve-out.
pub trait PresenceAuthorize: Send + Sync {
    /// Decide each of `input.set_ids` for the caller.
    ///
    /// # Errors
    ///
    /// A hard failure (a query that failed), answered as it is.
    fn authorize<'a>(
        &'a self,
        input: &'a PresenceAuthorizeInput<'a>,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<Vec<PresenceVerdict>, JsonrpcError>>;
}

/// What [`queue_presence_evict`] does: the sets whose publish fences it
/// holds from now until its eviction has run, and what it evicts.
#[derive(Debug, Clone)]
pub struct PresenceEviction {
    /// The sets to fence, in any order, repeats allowed: acquired sorted and
    /// deduped. Empty evicts unfenced, for a removal whose sets have no
    /// publishes to order.
    pub fence: Vec<PresenceSetId>,
    /// What to evict, in order.
    pub targets: Vec<PresenceEvictTarget>,
    pub reason: EvictReason,
}

/// Fence each set of `eviction.fence`, then queue the eviction of each of
/// its targets from `registry` on `effects` ([`PresenceRegistry::evict`]),
/// then the drop of the fences, as one revocation.
///
/// It runs once the request's transaction commits, and also when its commit
/// step fails, since that commit may have landed (module doc); a rollback
/// drops it, and the fences with it, evicting nothing. How a consumer's verb
/// that takes authority away — a member removed, a group deleted — ends the
/// holds and watches admitted on it.
///
/// Call it **last in the transaction**, after every database lock the verb
/// takes: it waits for each set's fence in set-id order, and from then until
/// the eviction has run every publish to those sets waits, so a write that
/// commits after the removal never reaches the removed (`fuz_realtime`'s
/// `presence_registry` module doc, "The publish fence", holds the lock-order
/// argument). The fences go straight into the revocation, so nothing the
/// handler does after can strand one. With no targets and no fences it
/// queues nothing.
///
/// # Errors
///
/// An `internal_error` (logged with the set) when this request already holds
/// a fence of one of the sets, refused before anything is acquired: **one
/// fence per set per request**, since a fence isn't reentrant, and a second
/// would wait on the first, which drops only after the commit. A handler
/// returns it with `?`, rolling back. A fence leaves the request's record
/// when it drops, with its revocation or a rollback.
pub async fn queue_presence_evict(
    effects: &PostCommitEffects,
    registry: &Arc<PresenceRegistry>,
    eviction: PresenceEviction,
) -> Result<(), JsonrpcError> {
    let PresenceEviction {
        fence: mut set_ids,
        targets,
        reason,
    } = eviction;
    if targets.is_empty() && set_ids.is_empty() {
        return Ok(());
    }
    set_ids.sort_unstable();
    set_ids.dedup();
    let claim = effects.claim_fences(&set_ids).map_err(|held| {
        tracing::error!(
            set_id = %held,
            "queue_presence_evict: this request already fences the set; one fence per set per request"
        );
        fuz_http::internal_error(fuz_http::INTERNAL_ERROR_MESSAGE)
    })?;
    let mut fences = Vec::with_capacity(set_ids.len());
    for set_id in &set_ids {
        fences.push(registry.fence(set_id).await);
    }
    let registry = Arc::clone(registry);
    effects.push_revocation(move || {
        for target in &targets {
            registry.evict(target, reason);
        }
        // evict, then drop: a publish waiting on a fence runs the moment it
        // drops, on another worker, and must find the evicted gone (an evict
        // that panics drops them on unwind); then the request's record
        drop(fences);
        drop(claim);
    });
    Ok(())
}

/// Queue a withdrawal of `actor_id`'s holds of each of `set_ids` from
/// `registry` on `effects` ([`PresenceRegistry::withdraw`]), as one
/// revocation.
///
/// It runs once the request's transaction commits, and also when its commit
/// step fails, as [`queue_presence_evict`] does; a rollback drops it. How a
/// consumer's verb that takes back a hold the actor chose — a member hiding
/// from a roster — ends those holds while the actor's watches stay. With no
/// sets it queues nothing.
pub fn queue_presence_withdraw(
    effects: &PostCommitEffects,
    registry: &Arc<PresenceRegistry>,
    actor_id: Uuid,
    set_ids: impl IntoIterator<Item = PresenceSetId>,
) {
    let set_ids: Vec<PresenceSetId> = set_ids.into_iter().collect();
    if set_ids.is_empty() {
        return;
    }
    let registry = Arc::clone(registry);
    effects.push_revocation(move || {
        for set_id in &set_ids {
            registry.withdraw(actor_id, set_id);
        }
    });
}

/// Queue a publish of `method` with `params` to the set `set_id` on
/// `effects`, after commit and behind the set's publish fence.
///
/// [`PresenceRegistry::publish`], or [`PresenceRegistry::publish_to_actors`]
/// narrowed to `audience`, the actors whose watches it reaches, when given.
///
/// It runs once the request's transaction commits, behind the set's publish
/// fence, so it waits out a removal in flight; a rollback, or a commit step
/// that fails, drops it, since it announces a write. A refused publish
/// (a reserved method, params that don't serialize: a build defect) is
/// logged, since the write it announces has committed.
pub fn queue_presence_publish(
    effects: &PostCommitEffects,
    registry: &Arc<PresenceRegistry>,
    set_id: PresenceSetId,
    audience: Option<Vec<Uuid>>,
    method: &'static str,
    params: Value,
) {
    let audience: Option<HashSet<Uuid>> = audience.map(|ids| ids.into_iter().collect());
    let registry = Arc::clone(registry);
    effects.push_fn(move || async move {
        let published = match &audience {
            None => registry.publish(&set_id, method, &params).await,
            Some(actor_ids) => {
                registry
                    .publish_to_actors(&set_id, actor_ids, method, &params)
                    .await
            }
        };
        if let Err(e) = published {
            tracing::error!(
                error = %fuz_sys::cli::format_error_chain(&e),
                method,
                %set_id,
                "presence publish failed"
            );
        }
    });
}

/// The consumer's seams into [`build_presence_spec_set`].
///
/// [`Self::new`] takes the two a consumer always names, the registry and the
/// authorizer, and defaults the rest, failing closed; override a field with
/// struct update syntax (`..PresenceSpecSetOptions::new(registry, authorizer)`).
pub struct PresenceSpecSetOptions {
    /// The registry, over the connection registry of the WebSocket endpoint
    /// the specs are mounted on.
    pub registry: Arc<PresenceRegistry>,
    pub authorizer: Arc<dyn PresenceAuthorize>,
    /// The credentials `presence_watch` and `presence_hold` take; the other
    /// verbs take any. [`CredentialGate::SESSION_ONLY`] by default, so a
    /// leaked API token reaches no set; [`CredentialGate::Any`] widens it.
    pub admit_credentials: CredentialGate,
}

impl PresenceSpecSetOptions {
    /// The options over `registry` and `authorizer`, watch and hold taking a
    /// cookie session only.
    #[must_use]
    pub fn new(registry: Arc<PresenceRegistry>, authorizer: Arc<dyn PresenceAuthorize>) -> Self {
        Self {
            registry,
            authorizer,
            admit_credentials: CredentialGate::SESSION_ONLY,
        }
    }
}

impl std::fmt::Debug for PresenceSpecSetOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresenceSpecSetOptions")
            .field("registry", &self.registry.options())
            .field("admit_credentials", &self.admit_credentials)
            .finish_non_exhaustive()
    }
}

/// Build the presence verbs (module doc), ready to extend a consumer's
/// registry.
///
/// `presence_watch` and `presence_hold` take only the credentials
/// [`PresenceSpecSetOptions::admit_credentials`] admits, on the per-account
/// rate-limit class.
///
/// Each declares its id access ([`ActionSpec::id_access`]): `set_ids[]` is
/// `delegated` on watch and hold (the consumer's [`PresenceAuthorize`]
/// decides), and `own:connection` on unwatch and release.
#[must_use]
pub fn build_presence_spec_set(options: PresenceSpecSetOptions) -> Vec<ActionSpec> {
    let PresenceSpecSetOptions {
        registry,
        authorizer,
        admit_credentials,
    } = options;
    let presence = Arc::new(Presence {
        registry,
        authorizer,
    });
    let account = Some(RateLimitClass::Account);
    let any = CredentialGate::Any;
    vec![
        presence_spec(
            PRESENCE_WATCH_METHOD,
            admit_credentials,
            account,
            &presence,
            |presence, params, ctx| Box::pin(async move { presence.watch(params, &ctx).await }),
        )
        .with_id_access(ADMIT_ID_ACCESS),
        presence_spec(
            PRESENCE_UNWATCH_METHOD,
            any,
            None,
            &presence,
            |presence, params, ctx| Box::pin(async move { presence.unwatch(params, &ctx) }),
        )
        .with_id_access(OWN_ID_ACCESS),
        presence_spec(
            PRESENCE_HOLD_METHOD,
            admit_credentials,
            account,
            &presence,
            |presence, params, ctx| Box::pin(async move { presence.hold(params, &ctx).await }),
        )
        .with_id_access(ADMIT_ID_ACCESS),
        presence_spec(
            PRESENCE_RELEASE_METHOD,
            any,
            None,
            &presence,
            |presence, params, ctx| Box::pin(async move { presence.release(params, &ctx) }),
        )
        .with_id_access(OWN_ID_ACCESS),
    ]
}

/// The id access of the verbs that admit: the authorizer decides.
const ADMIT_ID_ACCESS: &[(&str, IdAccess)] = &[("set_ids[]", IdAccess::Delegated)];
/// The id access of the verbs that end: the connection's own.
const OWN_ID_ACCESS: &[(&str, IdAccess)] =
    &[("set_ids[]", IdAccess::Own(IdAccessGrain::Connection))];

/// A presence verb's body, given the shared state.
type PresenceHandleFn = for<'a> fn(
    Arc<Presence>,
    Value,
    ActionContext<'a>,
) -> BoxFuture<'a, Result<Value, JsonrpcError>>;

/// One presence verb: WS-only, actor-required under `credentials`, no side
/// effects, object input, under `rate_limit`.
fn presence_spec(
    method: &'static str,
    credentials: CredentialGate,
    rate_limit: Option<RateLimitClass>,
    presence: &Arc<Presence>,
    handle: PresenceHandleFn,
) -> ActionSpec {
    let presence = Arc::clone(presence);
    let handler: ActionHandler =
        Arc::new(move |params, ctx| handle(Arc::clone(&presence), params, ctx));
    let spec = ActionSpec::read_only(
        method,
        AuthSpec::authenticated(credentials),
        InputShape::Object,
        handler,
    )
    .with_ws_only();
    match rate_limit {
        Some(class) => spec.with_rate_limit(class),
        None => spec,
    }
}

/// The specs' shared state.
struct Presence {
    registry: Arc<PresenceRegistry>,
    authorizer: Arc<dyn PresenceAuthorize>,
}

// -- inputs (mirror the TS twin's schemas) ---------------------------------------

/// Every presence verb's input.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceSetIdsInput {
    /// At most [`PRESENCE_SET_IDS_MAX`], the twin's `max_length`.
    #[serde(deserialize_with = "deserialize_presence_set_ids")]
    set_ids: Vec<PresenceSetId>,
    /// Read by the dispatcher's authorization phase.
    #[serde(
        default,
        rename = "acting",
        deserialize_with = "fuz_http::deserialize_optional_wire_uuid"
    )]
    _acting: Option<Uuid>,
}

// -- handlers -------------------------------------------------------------------

impl Presence {
    /// Parse a verb's input: at most [`PRESENCE_SET_IDS_MAX`] ids, each
    /// once, in the order first named.
    fn set_ids(params: Value) -> Result<Vec<PresenceSetId>, JsonrpcError> {
        let input: PresenceSetIdsInput = fuz_http::parse_strict_params(params)?;
        Ok(to_unique_presence_set_ids(input.set_ids))
    }

    async fn watch(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let set_ids = Self::set_ids(params)?;
        let (auth, connection_id) = require_caller(ctx, PRESENCE_WATCH_METHOD)?;
        if set_ids.is_empty() {
            return Ok(json!({ "snapshots": [] }));
        }
        let pending = self
            .registry
            .reserve_watches(connection_id, auth.actor.id, set_ids.clone())
            .map_err(presence_error)?;
        let input = PresenceAuthorizeInput {
            actor_id: auth.actor.id,
            account_id: auth.account.id,
            set_ids: &set_ids,
            access: PresenceAccess::Watch,
        };
        let verdicts = self.authorize(PRESENCE_WATCH_METHOD, &input, ctx).await?;
        // the allowed watches at their places in the batch; dropping a denied
        // one cancels it
        let entries = pending
            .into_iter()
            .zip(verdicts)
            .map(|(watch, verdict)| match verdict {
                PresenceVerdict::Allow { scope, .. } => Some((watch, scope)),
                PresenceVerdict::Deny => None,
            });
        let snapshots: Vec<_> = admit_in_place(entries, |allowed| {
            self.registry.admit_watches(allowed).map_err(presence_error)
        })?
        .into_iter()
        .flatten()
        .collect();
        Ok(json!({ "snapshots": snapshots }))
    }

    fn unwatch(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let set_ids = Self::set_ids(params)?;
        let (_, connection_id) = require_caller(ctx, PRESENCE_UNWATCH_METHOD)?;
        let unwatched: Vec<PresenceSetId> = set_ids
            .into_iter()
            .filter(|set_id| self.registry.unwatch(connection_id, set_id))
            .collect();
        Ok(json!({ "set_ids": unwatched }))
    }

    async fn hold(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let set_ids = Self::set_ids(params)?;
        let (auth, connection_id) = require_caller(ctx, PRESENCE_HOLD_METHOD)?;
        let actor_id = auth.actor.id;
        // a set this connection holds already as the actor is answered held,
        // with no read, so a repeat tells the set nothing
        let mut held: HashSet<PresenceSetId> = HashSet::new();
        let mut rest: Vec<PresenceSetId> = Vec::new();
        for set_id in &set_ids {
            if self.registry.holds(connection_id, actor_id, set_id) {
                held.insert(set_id.clone());
            } else {
                rest.push(set_id.clone());
            }
        }
        if !rest.is_empty() {
            let pending = self
                .registry
                .reserve_holds(connection_id, actor_id, rest.clone())
                .map_err(presence_error)?;
            let input = PresenceAuthorizeInput {
                actor_id,
                account_id: auth.account.id,
                set_ids: &rest,
                access: PresenceAccess::Hold,
            };
            let verdicts = self.authorize(PRESENCE_HOLD_METHOD, &input, ctx).await?;
            let entries = pending
                .into_iter()
                .zip(verdicts)
                .map(|(hold, verdict)| match verdict {
                    PresenceVerdict::Allow { scope, max_present } => {
                        Some((hold, PresenceHoldAdmit { scope, max_present }))
                    }
                    PresenceVerdict::Deny => None,
                });
            let admitted = admit_in_place(entries, |allowed| {
                self.registry.admit_holds(allowed).map_err(presence_error)
            })?;
            held.extend(admitted.into_iter().flatten().map(|held| held.set_id));
            // a set held before the read may have lost its hold during it (an
            // eviction, a withdrawal, or the connection's own release): answered
            // only while still held, so the answer never names a set already lost
            held.retain(|set_id| self.registry.holds(connection_id, actor_id, set_id));
        }
        let answered: Vec<PresenceSetId> = set_ids
            .into_iter()
            .filter(|set_id| held.contains(set_id))
            .collect();
        Ok(json!({ "set_ids": answered }))
    }

    fn release(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let set_ids = Self::set_ids(params)?;
        let (auth, connection_id) = require_caller(ctx, PRESENCE_RELEASE_METHOD)?;
        let released: Vec<PresenceSetId> = set_ids
            .into_iter()
            .filter(|set_id| self.registry.release(connection_id, auth.actor.id, set_id))
            .collect();
        Ok(json!({ "set_ids": released }))
    }

    /// The authorizer's verdicts for `input`, checked to be one per set, and
    /// the request still live.
    async fn authorize(
        &self,
        method: &str,
        input: &PresenceAuthorizeInput<'_>,
        ctx: &ActionContext<'_>,
    ) -> Result<Vec<PresenceVerdict>, JsonrpcError> {
        let verdicts = self.authorizer.authorize(input, &ctx.db).await?;
        if verdicts.len() != input.set_ids.len() {
            tracing::error!(
                method,
                sets = input.set_ids.len(),
                verdicts = verdicts.len(),
                "a presence authorizer answered a verdict count other than the batch's"
            );
            return Err(fuz_http::internal_error(fuz_http::INTERNAL_ERROR_MESSAGE));
        }
        if ctx.signal.is_cancelled() {
            return Err(request_cancelled());
        }
        Ok(verdicts)
    }
}

/// `set_ids`, each once in the order first named.
fn to_unique_presence_set_ids(set_ids: Vec<PresenceSetId>) -> Vec<PresenceSetId> {
    let mut seen: HashSet<PresenceSetId> = HashSet::with_capacity(set_ids.len());
    set_ids
        .into_iter()
        .filter(|set_id| seen.insert(set_id.clone()))
        .collect()
}

/// Read `set_ids` as the twin's schema does, `array(PresenceSetId)` with a
/// `max_length` of [`PRESENCE_SET_IDS_MAX`]: an array longer than that is a
/// deserialize error, so the params refuse as `invalid_params` with no
/// reason. It stops at the first entry past the bound without decoding it
/// (the params are already a parsed `Value`, bounded by the frame cap).
fn deserialize_presence_set_ids<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<PresenceSetId>, D::Error> {
    struct SetIds;
    impl<'de> serde::de::Visitor<'de> for SetIds {
        type Value = Vec<PresenceSetId>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "an array of at most {PRESENCE_SET_IDS_MAX} set ids")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut set_ids = Vec::with_capacity(
                seq.size_hint()
                    .map_or(0, |hint| hint.min(PRESENCE_SET_IDS_MAX)),
            );
            while set_ids.len() < PRESENCE_SET_IDS_MAX {
                match seq.next_element::<PresenceSetId>()? {
                    Some(set_id) => set_ids.push(set_id),
                    None => return Ok(set_ids),
                }
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::invalid_length(
                    PRESENCE_SET_IDS_MAX + 1,
                    &self,
                ));
            }
            Ok(set_ids)
        }
    }
    deserializer.deserialize_seq(SetIds)
}

/// The answer for a registry refusal.
fn presence_error(error: PresenceError) -> JsonrpcError {
    match error {
        // the socket is closing; nothing will read this
        PresenceError::ConnectionClosed => request_cancelled(),
        PresenceError::WatchLimit => {
            fuz_http::conflict("too many watches", Some(ERROR_PRESENCE_WATCH_LIMIT))
        }
        PresenceError::HoldLimit => {
            fuz_http::conflict("too many holds", Some(ERROR_PRESENCE_HOLD_LIMIT))
        }
    }
}

#[cfg(test)]
mod tests;
