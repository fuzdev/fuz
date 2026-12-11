//! The room verbs over `fuz_realtime`'s [`RoomRegistry`]: join, leave, send,
//! state, watch, and unwatch, as a spec set a consumer mounts.
//!
//! [`build_room_spec_set`] returns the specs, each [`ActionSpec::ws_only`]
//! (a room belongs to a socket; over HTTP they answer `method_not_found`),
//! actor-required (`account: required, actor: required`), and without side
//! effects — the registry is memory, not the database, so no transaction
//! opens for a relayed message. The registry does the work and the fan-out;
//! this module parses, bounds, authorizes, and limits.
//!
//! Seats are keyed by connection and actor: under the dispatcher's `acting`
//! selector, a leave, send, or state set acts on the acting actor's own
//! seat, never another actor's on the same socket.
//!
//! ## The consumer's seams ([`RoomSpecSetOptions`])
//!
//! - **[`RoomAuthorize`]** decides each join and watch: [`RoomVerdict::Deny`]
//!   answers `room_not_found`, the same as a room that doesn't exist, so a
//!   caller learns nothing of rooms it can't enter; [`RoomVerdict::Allow`]
//!   carries the [`RoomScope`] the seat or watch is admitted under, for
//!   eviction, and an optional member cap below the registry's. It gets the
//!   caller's ids and the database, not the request's role grants: authority
//!   is read through the database inside the reserve window (the trait doc).
//! - **Eviction** is the consumer calling [`RoomRegistry::evict`] after its
//!   own authority change commits — never before — queued with
//!   [`queue_room_evict`], a revocation on the handler's `post_commit_effects`
//!   ([`PostCommitEffects::push_revocation`]): it runs on a commit, and also
//!   when the commit step fails, since that commit may have landed the
//!   change, and a seat or watch it should have ended would hear the room
//!   until its socket closed. Evicting for a change that didn't land ends
//!   those seats and watches as a landed one would; what an eviction means
//!   (rejoin, or end and say why) is the client's to decide, and a rejoin
//!   meets the authorizer reading afresh. Only the evicted connection hears
//!   why (`room_seat_lost`, `room_watch_ended`); the room hears only that a
//!   member left.
//! - **Withdrawal** is the narrower call for a seat the actor holds by its
//!   own choice beside a watch on the consumer's authority:
//!   [`RoomRegistry::withdraw_seats`] ends the actor's seats in one room and
//!   its joins in flight there, keeping its watches, each seat told
//!   `room_seat_lost` with reason `withdrawn`. [`queue_room_withdraw`] queues
//!   it as [`queue_room_evict`] does an eviction, a revocation.
//! - **Publish** is the consumer calling [`RoomRegistry::publish`] after its
//!   own write commits, likewise from `post_commit_effects`: its own
//!   notification to every seat and watch in the room, or, through
//!   [`RoomRegistry::publish_to_actors`], to the named actors' alone, never
//!   one already evicted. No verb reaches it; a client hears it only by
//!   holding a seat or a watch.
//! - **Rate limits.** `room_join` and `room_watch` carry the spine's
//!   per-account class ([`RateLimitClass::Account`]): each runs the
//!   consumer's database authorizer, and one account may hold many sockets.
//!   **[`RoomRateLimiter`]** is per connection, outside the account budget:
//!   it bounds the count of joins, sends, and state sets, and the bytes of
//!   payloads and states as each frame carries them (JSON-escaped,
//!   [`json_escaped_len`]), because every room-wide byte lands in each
//!   member's outbound queue (`fuz_actions::DEFAULT_WS_OUTBOUND_QUEUE_BYTES`)
//!   and a member reading slower than its room sends is closed for the
//!   overflow. A join stays on it too, since its state and the seats it
//!   moves fan out to every member; a watch fans out nothing, so it costs
//!   only its account charge.
//! - **Credentials** ([`RoomSpecSetOptions::admit_credentials`], required):
//!   the [`CredentialGate`] of the two verbs that admit, `room_join` and
//!   `room_watch` — [`CredentialGate::SESSION_ONLY`] for rooms a leaked API
//!   token must not hear or see into, [`CredentialGate::Any`] where a token
//!   may. The rest take any credential: they act only on what the
//!   connection's own join or watch granted.
//! - **`join_extra`**, a hook whose value the join answers as `extra`
//!   (`null` without one) — for what a consumer mints per seat.
//!   [`IceEnv::join_extra`] is the spine's: the ICE servers a mesh's peers
//!   connect through, read from the env, with a TURN credential per seat
//!   (`ice`'s module doc).
//!
//! ## A join, step by step
//!
//! The dispatcher's account charge; parse; refuse a state over the
//! registry's bound; charge the connection's limiter;
//! [`RoomRegistry::reserve_seat`] (the join is now reachable by evictions);
//! the authorizer; then the request's own signal — a client `cancel` of the
//! join drops it here, answering `request_cancelled` — and
//! [`RoomRegistry::admit_seat`]. A socket closing mid-authorizer drops the
//! request future, and with it the join in flight. A watch runs the same
//! steps through the watch halves, without the connection's limiter.
//!
//! ## A consumer's batch of watches
//!
//! [`watch_rooms`] is the watch flow as a helper, for a consumer verb that
//! watches many rooms in one request: the batch reserved together, one
//! [`RoomWatchAuthorize`] read for all of it, the signal, then one all-or-none
//! admit (`fuz_realtime`'s `room_registry` module doc, "Batch watches"). It
//! answers each room's occupancy, absent for a room denied or evicted in
//! flight. `room_watch` is the same helper over one room, its
//! [`RoomAuthorize`] asked once, an absent room answered `room_not_found`.
//!
//! ## Wire
//!
//! `payload` and `state` are strings the client encodes, so both twins
//! measure their bounds alike, in UTF-8 bytes; the limiter charges their
//! escaped length. A send addressed to the sender's own member id is refused
//! as `room_member_not_found`. Refusals carry `data.reason`: the
//! `ERROR_ROOM_*` constants, plus `rate_limited` with `data.retry_after`.
//! The notifications are the `ROOM_*_METHOD` constants `fuz_realtime` fans
//! out, each with the room's `seq` (`fuz_realtime`'s `room_registry` module
//! doc says what it promises).

mod ice;
mod rate_limit;

use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_auth::{
    AuthSpec, CredentialGate, IdAccess, IdAccessGrain, RateLimitClass, RequestActorContext,
};
use fuz_db::ActionDb;
use fuz_http::{InputShape, JsonrpcError};
use fuz_realtime::{
    ConnectionId, MemberId, PendingWatch, RoomError, RoomEvictReason, RoomEvictTarget, RoomId,
    RoomJoined, RoomOccupancy, RoomRegistry, RoomRegistryOptions, RoomScope, RoomSeatAdmit,
    RoomSeatRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::action_context::ActionContext;
use crate::action_registry::ActionHandler;
use crate::action_spec::ActionSpec;
use crate::post_commit_effects::PostCommitEffects;

pub use ice::{
    DEFAULT_TURN_TTL_SECONDS, ICE_URLS_VAR, IceEnv, TURN_SECRET_MIN_BYTES, TURN_SECRET_VAR,
    TURN_TTL_SECONDS_MAX, TURN_TTL_SECONDS_MIN, TURN_TTL_SECONDS_VAR, TurnCredential, TurnRelay,
    TurnSecret, turn_credential,
};
pub use rate_limit::{
    DEFAULT_ROOM_RATE_LIMIT, JSON_ESCAPE_MAX_EXPANSION, RoomRateLimitOptions, RoomRateLimited,
    RoomRateLimiter, json_escaped_len,
};

/// Seat the caller in a room: `{room_id, state?, rejoin_of?}` →
/// `{room_id, member_id, seq, members, topology, extra}`.
pub const ROOM_JOIN_METHOD: &str = "room_join";
/// End the caller's seat in a room: `{room_id}` → `{left}`.
pub const ROOM_LEAVE_METHOD: &str = "room_leave";
/// Relay a payload: `{room_id, to, payload}` → `null`, `to` a member id or
/// `null` for the whole room.
pub const ROOM_SEND_METHOD: &str = "room_send";
/// Set the caller's member state: `{room_id, state}` → `{seq}`.
pub const ROOM_STATE_SET_METHOD: &str = "room_state_set";
/// Watch a room's members without joining: `{room_id}` →
/// `{room_id, seq, members}`.
pub const ROOM_WATCH_METHOD: &str = "room_watch";
/// Stop watching: `{room_id}` → `{unwatched}`.
pub const ROOM_UNWATCH_METHOD: &str = "room_unwatch";

/// No such room, or one the caller may not join or watch (the IDOR mask),
/// or one an eviction closed to the request while it was in flight.
pub const ERROR_ROOM_NOT_FOUND: &str = "room_not_found";
/// The room seats its maximum.
pub const ERROR_ROOM_FULL: &str = "room_full";
/// The caller's own leave of the room overtook the join.
pub const ERROR_ROOM_JOIN_SUPERSEDED: &str = "room_join_superseded";
/// A rejoin names a seat that has moved since — its actor sits elsewhere now
/// (exclusive registries).
pub const ERROR_ROOM_SEAT_MOVED: &str = "room_seat_moved";
/// The caller's connection holds no seat in the room.
pub const ERROR_ROOM_NOT_JOINED: &str = "room_not_joined";
/// The addressee is not a member of the room, or is the sender's own seat.
pub const ERROR_ROOM_MEMBER_NOT_FOUND: &str = "room_member_not_found";
/// The payload is over the registry's bound.
pub const ERROR_ROOM_PAYLOAD_TOO_LARGE: &str = "room_payload_too_large";
/// The state is over the registry's bound.
pub const ERROR_ROOM_STATE_TOO_LARGE: &str = "room_state_too_large";
/// The connection watches its maximum of rooms.
pub const ERROR_ROOM_WATCH_LIMIT: &str = "room_watch_limit";

/// Which access an authorizer decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomAccess {
    /// A seat: the caller hears and sends messages, and is seen.
    Join,
    /// A watch: the caller sees who is seated, nothing more.
    Watch,
}

/// What [`RoomAuthorize`] decides on: who asks, for which room and access.
///
/// It carries the caller's identity, never its authority. Each field is
/// fixed for the request's life, so none can go stale between the
/// dispatcher's resolve and the authorizer's read:
///
/// - `actor_id` — the acting actor (after the `acting` selector), the key a
///   policy reads its grants and memberships by;
/// - `account_id` — the actor's account, which an actor never changes, for
///   a policy keyed by account;
/// - `room_id`, `access` — the request itself.
///
/// Whether the actor or account is still live (not soft-deleted since the
/// dispatcher resolved it) is the authorizer's to read with its grants, as
/// any live-grant read does.
#[derive(Debug, Clone, Copy)]
pub struct RoomAuthorizeInput<'a> {
    pub actor_id: Uuid,
    pub account_id: Uuid,
    pub room_id: &'a RoomId,
    pub access: RoomAccess,
}

/// An authorizer's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomVerdict {
    /// Answered `room_not_found`, as a missing room is.
    Deny,
    /// Admitted under `scope` (eviction's handle on it); `max_members`
    /// lowers the registry's cap for this join, and a watch ignores it.
    Allow {
        scope: Option<RoomScope>,
        max_members: Option<usize>,
    },
}

/// The consumer's decision on each join and watch.
///
/// Runs between the registry's reserve and admit, so an eviction landing
/// while it reads still reaches the request ([`RoomRegistry`]'s two-phase
/// join). It reads through `db`, the request's pooled client (the specs
/// have no side effects, so there is no transaction), under READ COMMITTED,
/// and must only read. A room it doesn't know is a [`RoomVerdict::Deny`].
///
/// **Authority is read through `db`, inside the reserve window, never from
/// the request.** The dispatcher loads the actor's role grants before the
/// handler runs, so before the reserve: a consumer's eviction (its write
/// committed, then [`RoomRegistry::evict`]) landing between that load and
/// the reserve finds no join in flight to reach, and a verdict on those
/// grants would seat the evicted actor. A read after the reserve sees the
/// committed write, or the eviction reaches the join — the race closes
/// either way. So the input carries the caller's ids
/// ([`RoomAuthorizeInput`]), not its grants.
///
/// **Object-safe** — dispatched as `Arc<dyn RoomAuthorize>`, async through a
/// [`BoxFuture`] per the spine's dyn-trait carve-out.
pub trait RoomAuthorize: Send + Sync {
    /// Decide `input` for the caller.
    ///
    /// # Errors
    ///
    /// A hard failure (a query that failed), answered as it is.
    fn authorize<'a>(
        &'a self,
        input: &'a RoomAuthorizeInput<'a>,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<RoomVerdict, JsonrpcError>>;
}

/// What [`RoomWatchAuthorize`] decides on: [`RoomAuthorizeInput`] for a batch
/// of watches — the caller's identity, never its authority, and the rooms.
#[derive(Debug, Clone, Copy)]
pub struct RoomWatchAuthorizeInput<'a> {
    pub actor_id: Uuid,
    pub account_id: Uuid,
    /// The rooms, in the batch's order.
    pub room_ids: &'a [RoomId],
}

/// A consumer's decision on a batch of watches ([`watch_rooms`]), made with
/// one read for the whole batch where [`RoomAuthorize`] decides one room.
///
/// The same contract as [`RoomAuthorize`]: it runs between the registry's
/// reserve and admit, reads authority through `db` inside that window and
/// never from the request, must only read, and denies a room it doesn't
/// know. It answers one verdict per room, in `input.room_ids`' order; a list
/// of another length is a bug, answered `internal_error`. A watch ignores a
/// verdict's `max_members`.
pub trait RoomWatchAuthorize: Send + Sync {
    /// Decide each of `input.room_ids` for the caller.
    ///
    /// # Errors
    ///
    /// A hard failure (a query that failed), answered as it is.
    fn authorize_watches<'a>(
        &'a self,
        input: &'a RoomWatchAuthorizeInput<'a>,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<Vec<RoomVerdict>, JsonrpcError>>;
}

/// A [`RoomAuthorize`] deciding a batch of watches one room at a time: how
/// `room_watch` runs on [`watch_rooms`].
struct WatchEachRoom<'r>(&'r dyn RoomAuthorize);

impl RoomWatchAuthorize for WatchEachRoom<'_> {
    fn authorize_watches<'a>(
        &'a self,
        input: &'a RoomWatchAuthorizeInput<'a>,
        db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<Vec<RoomVerdict>, JsonrpcError>> {
        Box::pin(async move {
            let mut verdicts = Vec::with_capacity(input.room_ids.len());
            for room_id in input.room_ids {
                let room_input = RoomAuthorizeInput {
                    actor_id: input.actor_id,
                    account_id: input.account_id,
                    room_id,
                    access: RoomAccess::Watch,
                };
                verdicts.push(self.0.authorize(&room_input, db).await?);
            }
            Ok(verdicts)
        })
    }
}

/// Watch `room_ids` on the caller's socket, all or none.
///
/// The spine's watch flow for a consumer verb that watches many rooms in one
/// request (a tab following every group it belongs to), as `room_watch` does
/// one.
///
/// Reserves every watch ([`RoomRegistry::reserve_watches`], so an eviction
/// committing from here on reaches them), asks `authorizer` once for the
/// batch, answers `request_cancelled` if the request was cancelled meanwhile,
/// then admits the allowed watches under their verdicts' scopes
/// ([`RoomRegistry::admit_watches`]). Answers each room's occupancy in
/// `room_ids`' order, `None` for one denied or reached by an eviction in
/// flight, so a room the caller may not watch is simply absent (the IDOR
/// mask). A repeated room is watched once and answered at each place it
/// appears; dedupe first to answer it once. An empty batch reads nothing.
///
/// The consumer's verb takes an actor and runs only over the socket
/// (`with_ws_only`), as the room verbs do; `method` is its name, answered
/// `method_not_found` off a socket. It charges its own rate-limit class: the
/// spine's verbs charge [`RateLimitClass::Account`] for the authorizer's read.
///
/// # Errors
///
/// The authorizer's own failure; `room_watch_limit` when the batch would
/// pass the registry's per-connection bound, admitting none
/// (module doc of `fuz_realtime`'s `room_registry`, "Batch watches");
/// `request_cancelled` when the request was cancelled or its socket closed;
/// `internal_error` when the authorizer answered a verdict count other than
/// the batch's.
pub async fn watch_rooms(
    ctx: &ActionContext<'_>,
    method: &str,
    registry: &Arc<RoomRegistry>,
    authorizer: &dyn RoomWatchAuthorize,
    room_ids: Vec<RoomId>,
) -> Result<Vec<Option<RoomOccupancy>>, JsonrpcError> {
    let (auth, connection_id) = caller(ctx, method)?;
    if room_ids.is_empty() {
        return Ok(Vec::new());
    }
    let pending = registry
        .reserve_watches(connection_id, auth.actor.id, room_ids.clone())
        .map_err(room_error)?;
    let input = RoomWatchAuthorizeInput {
        actor_id: auth.actor.id,
        account_id: auth.account.id,
        room_ids: &room_ids,
    };
    let verdicts = authorizer.authorize_watches(&input, &ctx.db).await?;
    if verdicts.len() != room_ids.len() {
        tracing::error!(
            method,
            rooms = room_ids.len(),
            verdicts = verdicts.len(),
            "a room watch authorizer answered a verdict count other than the batch's"
        );
        return Err(fuz_http::internal_error("room watch authorization failed"));
    }
    if ctx.signal.is_cancelled() {
        return Err(cancelled());
    }
    // the allowed watches, each with its place in the batch; dropping a
    // denied one withdraws it
    let (places, allowed): (Vec<usize>, Vec<(PendingWatch, Option<RoomScope>)>) = pending
        .into_iter()
        .zip(verdicts)
        .enumerate()
        .filter_map(|(place, (watch, verdict))| match verdict {
            RoomVerdict::Allow { scope, .. } => Some((place, (watch, scope))),
            RoomVerdict::Deny => None,
        })
        .unzip();
    let admitted = registry.admit_watches(allowed).map_err(room_error)?;
    let mut watched: Vec<Option<RoomOccupancy>> = room_ids.iter().map(|_| None).collect();
    for (place, occupancy) in places.into_iter().zip(admitted) {
        if let Some(slot) = watched.get_mut(place) {
            *slot = occupancy;
        }
    }
    Ok(watched)
}

/// What [`RoomJoinExtra`] gets for an admitted seat: the room and the seated
/// member's id in it, never the caller's authority (the seat was admitted on
/// the authorizer's live read).
#[derive(Debug, Clone, Copy)]
pub struct RoomJoinExtraInput<'a> {
    pub room_id: &'a RoomId,
    pub member_id: MemberId,
}

/// A consumer's addition to every admitted join's answer, as `extra`.
pub type RoomJoinExtra = Arc<dyn Fn(&RoomJoinExtraInput<'_>) -> Value + Send + Sync>;

/// Queue an eviction of `target` from `registry` with `reason` on `effects`.
///
/// It runs once the request's transaction commits, and also when its commit
/// step fails (module doc, "Eviction"); a rollback drops it. How a consumer's
/// verb that takes authority away — a member removed, a room deleted — ends
/// the seats and watches admitted on it.
pub fn queue_room_evict(
    effects: &PostCommitEffects,
    registry: &Arc<RoomRegistry>,
    target: RoomEvictTarget,
    reason: RoomEvictReason,
) {
    let registry = Arc::clone(registry);
    effects.push_revocation(move || {
        registry.evict(&target, reason);
    });
}

/// Queue a withdrawal of `actor_id`'s seats in `room_id` from `registry` on
/// `effects` ([`RoomRegistry::withdraw_seats`]).
///
/// It runs once the request's transaction commits, and also when its commit
/// step fails, as [`queue_room_evict`] does; a rollback drops it. How a
/// consumer's verb that takes back a seat the actor chose — a member hiding
/// from a roster — ends those seats while the actor's watches stay.
pub fn queue_room_withdraw(
    effects: &PostCommitEffects,
    registry: &Arc<RoomRegistry>,
    actor_id: Uuid,
    room_id: RoomId,
) {
    let registry = Arc::clone(registry);
    effects.push_revocation(move || {
        registry.withdraw_seats(actor_id, &room_id);
    });
}

/// The consumer's seams into [`build_room_spec_set`].
pub struct RoomSpecSetOptions {
    /// The registry, over the connection registry of the WebSocket endpoint
    /// the specs are mounted on.
    pub registry: Arc<RoomRegistry>,
    pub authorizer: Arc<dyn RoomAuthorize>,
    /// `None` leaves the verbs unlimited — a test server's choice, not a
    /// deployment's.
    pub limiter: Option<Arc<RoomRateLimiter>>,
    /// `None` answers `extra: null`.
    pub join_extra: Option<RoomJoinExtra>,
    /// The credentials `room_join` and `room_watch` take
    /// ([`build_room_spec_set`]); the other verbs take any. Required, with
    /// no default, since it is a security axis each consumer decides.
    pub admit_credentials: CredentialGate,
}

impl std::fmt::Debug for RoomSpecSetOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomSpecSetOptions")
            .field("registry", &self.registry.options())
            .field("limiter", &self.limiter)
            .field("join_extra", &self.join_extra.is_some())
            .field("admit_credentials", &self.admit_credentials)
            .finish_non_exhaustive()
    }
}

/// Why [`build_room_spec_set`] refused its options: a limiter that would
/// refuse a request the registry's bounds admit, forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoomSpecSetError {
    /// The limiter's `max_requests` is zero.
    #[error("the room limiter's max_requests is 0, so it refuses every join, send, and state set")]
    NoRequestBudget,
    /// The limiter's `max_bytes` is below what one max-size payload or state
    /// can charge (its UTF-8 bound times [`JSON_ESCAPE_MAX_EXPANSION`]).
    #[error(
        "the room limiter's max_bytes ({max_bytes}) is below the worst-case charge of a max-size {bound} ({charge} bytes), which it would refuse forever"
    )]
    ByteBudgetBelowBound {
        /// `"payload"` or `"state"`.
        bound: &'static str,
        charge: u64,
        max_bytes: u64,
    },
}

/// Refuse a limiter that can never cover a request the registry admits.
fn check_limits(
    registry: &RoomRegistryOptions,
    limiter: &RoomRateLimitOptions,
) -> Result<(), RoomSpecSetError> {
    if limiter.max_requests == 0 {
        return Err(RoomSpecSetError::NoRequestBudget);
    }
    for (bound, bytes) in [
        ("payload", registry.max_payload_bytes),
        ("state", registry.max_state_bytes),
    ] {
        let charge = u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .saturating_mul(JSON_ESCAPE_MAX_EXPANSION);
        if charge > limiter.max_bytes {
            return Err(RoomSpecSetError::ByteBudgetBelowBound {
                bound,
                charge,
                max_bytes: limiter.max_bytes,
            });
        }
    }
    Ok(())
}

/// Build the room verbs (module doc), ready to extend a consumer's registry,
/// `room_join` and `room_watch` taking only the credentials
/// [`RoomSpecSetOptions::admit_credentials`] admits.
///
/// Join and watch are the verbs that admit: a seat hears the room live and a
/// watch sees who is in it, while leave, send, state set, and unwatch act
/// only on a seat or watch the caller's own connection holds, which only
/// those two grant, so they keep [`CredentialGate::Any`]. A consumer whose
/// rooms an API token must not reach passes [`CredentialGate::SESSION_ONLY`]
/// (a token can still open the socket): the dispatcher's credential gate then
/// answers a token's join or watch `credential_type_required`, before any
/// reserve.
///
/// Each declares its id access ([`ActionSpec::id_access`]): `room_id` is
/// `delegated` on join and watch (the consumer's [`RoomAuthorize`] decides),
/// and `own:connection` on leave, send, state set and unwatch (the caller's
/// own seat or watch on this connection); send's `to` is bound to it, and
/// `rejoin_of` is `own:actor`.
///
/// # Errors
///
/// [`RoomSpecSetError`] when the limiter can never cover a request the
/// registry's bounds admit: no request budget, or a byte budget below a
/// max-size payload's or state's worst-case escaped charge.
pub fn build_room_spec_set(
    options: RoomSpecSetOptions,
) -> Result<Vec<ActionSpec>, RoomSpecSetError> {
    let RoomSpecSetOptions {
        registry,
        authorizer,
        limiter,
        join_extra,
        admit_credentials,
    } = options;
    if let Some(limiter) = &limiter {
        check_limits(registry.options(), limiter.options())?;
    }
    let rooms = Arc::new(Rooms {
        registry,
        authorizer,
        limiter,
        join_extra,
    });
    // join and watch run the consumer's database authorizer: the account
    // budget bounds them across every socket the account holds
    let account = Some(RateLimitClass::Account);
    let admit = admit_credentials;
    let any = CredentialGate::Any;
    Ok(vec![
        room_spec(
            ROOM_JOIN_METHOD,
            admit,
            account,
            &rooms,
            |rooms, params, ctx| Box::pin(async move { rooms.join(params, &ctx).await }),
        )
        .with_id_access(&[
            ("room_id", IdAccess::Delegated),
            ("rejoin_of", IdAccess::Own(IdAccessGrain::Actor)),
        ]),
        room_spec(
            ROOM_LEAVE_METHOD,
            any,
            None,
            &rooms,
            |rooms, params, ctx| Box::pin(async move { rooms.leave(params, &ctx) }),
        )
        .with_id_access(&[("room_id", IdAccess::Own(IdAccessGrain::Connection))]),
        room_spec(ROOM_SEND_METHOD, any, None, &rooms, |rooms, params, ctx| {
            Box::pin(async move { rooms.send(params, &ctx) })
        })
        .with_id_access(&[
            ("room_id", IdAccess::Own(IdAccessGrain::Connection)),
            ("to", IdAccess::Bound { to: "room_id" }),
        ]),
        room_spec(
            ROOM_STATE_SET_METHOD,
            any,
            None,
            &rooms,
            |rooms, params, ctx| Box::pin(async move { rooms.set_state(params, &ctx) }),
        )
        .with_id_access(&[("room_id", IdAccess::Own(IdAccessGrain::Connection))]),
        room_spec(
            ROOM_WATCH_METHOD,
            admit,
            account,
            &rooms,
            |rooms, params, ctx| Box::pin(async move { rooms.watch(params, &ctx).await }),
        )
        .with_id_access(&[("room_id", IdAccess::Delegated)]),
        room_spec(
            ROOM_UNWATCH_METHOD,
            any,
            None,
            &rooms,
            |rooms, params, ctx| Box::pin(async move { rooms.unwatch(params, &ctx) }),
        )
        .with_id_access(&[("room_id", IdAccess::Own(IdAccessGrain::Connection))]),
    ])
}

/// A room verb's body, given the shared state.
type RoomHandleFn =
    for<'a> fn(Arc<Rooms>, Value, ActionContext<'a>) -> BoxFuture<'a, Result<Value, JsonrpcError>>;

/// One room verb: WS-only, actor-required under `credentials`, no side
/// effects, object input, under `rate_limit`.
fn room_spec(
    method: &'static str,
    credentials: CredentialGate,
    rate_limit: Option<RateLimitClass>,
    rooms: &Arc<Rooms>,
    handle: RoomHandleFn,
) -> ActionSpec {
    let rooms = Arc::clone(rooms);
    let handler: ActionHandler =
        Arc::new(move |params, ctx| handle(Arc::clone(&rooms), params, ctx));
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
struct Rooms {
    registry: Arc<RoomRegistry>,
    authorizer: Arc<dyn RoomAuthorize>,
    limiter: Option<Arc<RoomRateLimiter>>,
    join_extra: Option<RoomJoinExtra>,
}

// -- inputs (mirror the TS twin's schemas) ---------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomJoinInput {
    room_id: RoomId,
    #[serde(default)]
    state: Option<String>,
    #[serde(default, deserialize_with = "fuz_http::deserialize_optional_wire_uuid")]
    rejoin_of: Option<Uuid>,
    /// Read by the dispatcher's authorization phase.
    #[serde(
        default,
        rename = "acting",
        deserialize_with = "fuz_http::deserialize_optional_wire_uuid"
    )]
    _acting: Option<Uuid>,
}

/// `room_leave`, `room_watch`, and `room_unwatch`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomIdInput {
    room_id: RoomId,
    #[serde(
        default,
        rename = "acting",
        deserialize_with = "fuz_http::deserialize_optional_wire_uuid"
    )]
    _acting: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomSendInput {
    room_id: RoomId,
    /// Required, `null` for the whole room.
    #[serde(deserialize_with = "fuz_http::deserialize_nullish_wire_uuid")]
    to: Option<Uuid>,
    payload: String,
    #[serde(
        default,
        rename = "acting",
        deserialize_with = "fuz_http::deserialize_optional_wire_uuid"
    )]
    _acting: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomStateSetInput {
    room_id: RoomId,
    state: String,
    #[serde(
        default,
        rename = "acting",
        deserialize_with = "fuz_http::deserialize_optional_wire_uuid"
    )]
    _acting: Option<Uuid>,
}

#[derive(Serialize)]
struct RoomJoinOutput {
    #[serde(flatten)]
    joined: RoomJoined,
    extra: Value,
}

// -- handlers -------------------------------------------------------------------

impl Rooms {
    async fn join(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let input: RoomJoinInput = fuz_http::parse_strict_params(params)?;
        let (auth, connection_id) = caller(ctx, ROOM_JOIN_METHOD)?;
        if input
            .state
            .as_ref()
            .is_some_and(|state| state.len() > self.registry.options().max_state_bytes)
        {
            return Err(room_error(RoomError::StateTooLarge));
        }
        self.charge(
            connection_id,
            input.state.as_deref().map_or(0, json_escaped_len),
        )?;
        let pending = self
            .registry
            .reserve_seat(RoomSeatRequest {
                connection_id,
                actor_id: auth.actor.id,
                room_id: input.room_id.clone(),
                rejoin_of: input.rejoin_of.map(MemberId::from_uuid),
            })
            .map_err(room_error)?;
        let authorize_input = RoomAuthorizeInput {
            actor_id: auth.actor.id,
            account_id: auth.account.id,
            room_id: &input.room_id,
            access: RoomAccess::Join,
        };
        let RoomVerdict::Allow { scope, max_members } =
            self.authorizer.authorize(&authorize_input, &ctx.db).await?
        else {
            return Err(room_not_found());
        };
        if ctx.signal.is_cancelled() {
            return Err(cancelled());
        }
        let joined = self
            .registry
            .admit_seat(
                pending,
                RoomSeatAdmit {
                    scope,
                    max_members,
                    state: input.state,
                },
            )
            .map_err(room_error)?;
        let extra = self.join_extra.as_ref().map_or(Value::Null, |extra| {
            extra(&RoomJoinExtraInput {
                room_id: &input.room_id,
                member_id: joined.member_id,
            })
        });
        to_output(&RoomJoinOutput { joined, extra })
    }

    fn leave(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let input: RoomIdInput = fuz_http::parse_strict_params(params)?;
        let (auth, connection_id) = caller(ctx, ROOM_LEAVE_METHOD)?;
        let left = self
            .registry
            .leave(connection_id, auth.actor.id, &input.room_id);
        Ok(json!({ "left": left }))
    }

    fn send(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let input: RoomSendInput = fuz_http::parse_strict_params_allowing_null(params, &["to"])?;
        let (auth, connection_id) = caller(ctx, ROOM_SEND_METHOD)?;
        if input.payload.len() > self.registry.options().max_payload_bytes {
            return Err(room_error(RoomError::PayloadTooLarge));
        }
        self.charge(connection_id, json_escaped_len(&input.payload))?;
        self.registry
            .send(
                connection_id,
                auth.actor.id,
                &input.room_id,
                input.to.map(MemberId::from_uuid),
                &input.payload,
            )
            .map_err(room_error)?;
        Ok(Value::Null)
    }

    fn set_state(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let input: RoomStateSetInput = fuz_http::parse_strict_params(params)?;
        let (auth, connection_id) = caller(ctx, ROOM_STATE_SET_METHOD)?;
        if input.state.len() > self.registry.options().max_state_bytes {
            return Err(room_error(RoomError::StateTooLarge));
        }
        self.charge(connection_id, json_escaped_len(&input.state))?;
        let seq = self
            .registry
            .set_state(connection_id, auth.actor.id, &input.room_id, input.state)
            .map_err(room_error)?;
        Ok(json!({ "seq": seq }))
    }

    async fn watch(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let input: RoomIdInput = fuz_http::parse_strict_params(params)?;
        let occupancy = watch_rooms(
            ctx,
            ROOM_WATCH_METHOD,
            &self.registry,
            &WatchEachRoom(&*self.authorizer),
            vec![input.room_id],
        )
        .await?
        .pop()
        .flatten()
        .ok_or_else(room_not_found)?;
        to_output(&occupancy)
    }

    fn unwatch(&self, params: Value, ctx: &ActionContext<'_>) -> Result<Value, JsonrpcError> {
        let input: RoomIdInput = fuz_http::parse_strict_params(params)?;
        let (_, connection_id) = caller(ctx, ROOM_UNWATCH_METHOD)?;
        let unwatched = self.registry.unwatch(connection_id, &input.room_id);
        Ok(json!({ "unwatched": unwatched }))
    }

    /// Charge the connection's limiter one request and `bytes`, as escaped.
    fn charge(&self, connection_id: ConnectionId, bytes: usize) -> Result<(), JsonrpcError> {
        let Some(limiter) = &self.limiter else {
            return Ok(());
        };
        limiter.charge(connection_id, bytes).map_err(|limited| {
            fuz_http::rate_limited(
                "rate limited",
                Some(json!({ "retry_after": limited.retry_after })),
            )
        })
    }
}

/// The caller's actor and socket. The dispatcher resolved the actor (the
/// specs require one) and refuses the specs over HTTP, so both are there;
/// the refusals are defense.
fn caller<'c>(
    ctx: &'c ActionContext<'_>,
    method: &str,
) -> Result<(&'c RequestActorContext, ConnectionId), JsonrpcError> {
    let auth = ctx.auth.require_actor()?;
    let connection_id = ctx
        .connection_id
        .ok_or_else(|| fuz_http::method_not_found(method))?;
    Ok((auth, connection_id))
}

fn to_output<T: Serialize>(output: &T) -> Result<Value, JsonrpcError> {
    serde_json::to_value(output)
        .map_err(|e| fuz_http::internal_error_with_source("room output serialization failed", &e))
}

fn room_not_found() -> JsonrpcError {
    fuz_http::not_found("room", Some(ERROR_ROOM_NOT_FOUND))
}

fn cancelled() -> JsonrpcError {
    fuz_http::request_cancelled("request cancelled")
}

/// The answer for a registry refusal.
fn room_error(error: RoomError) -> JsonrpcError {
    match error {
        RoomError::Revoked => room_not_found(),
        // the socket is closing; nothing will read this
        RoomError::ConnectionClosed => cancelled(),
        RoomError::JoinSuperseded => fuz_http::conflict(
            "the join was superseded by a leave",
            Some(ERROR_ROOM_JOIN_SUPERSEDED),
        ),
        RoomError::SeatMoved => {
            fuz_http::conflict("the seat has moved", Some(ERROR_ROOM_SEAT_MOVED))
        }
        RoomError::Full => fuz_http::conflict("room is full", Some(ERROR_ROOM_FULL)),
        RoomError::NotJoined => {
            fuz_http::conflict("not joined to the room", Some(ERROR_ROOM_NOT_JOINED))
        }
        RoomError::MemberNotFound => {
            fuz_http::not_found("room member", Some(ERROR_ROOM_MEMBER_NOT_FOUND))
        }
        RoomError::PayloadTooLarge => {
            fuz_http::invalid_params("payload is too large", Some(ERROR_ROOM_PAYLOAD_TOO_LARGE))
        }
        RoomError::StateTooLarge => {
            fuz_http::invalid_params("state is too large", Some(ERROR_ROOM_STATE_TOO_LARGE))
        }
        RoomError::WatchLimit => {
            fuz_http::conflict("too many watches", Some(ERROR_ROOM_WATCH_LIMIT))
        }
    }
}

#[cfg(test)]
mod tests;
