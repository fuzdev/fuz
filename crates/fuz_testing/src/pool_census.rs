//! The pool census: every action spec answers on a pool of one client, with a
//! client that never replies.
//!
//! The overview is the crate doc § The pool census.

#![expect(
    clippy::expect_used,
    reason = "a test harness: a setup fault panics loudly naming the step, and the in-tests carve-out doesn't reach a library module"
)]

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use fuz_actions::perform_action::{PerformActionInput, PerformActionOptions, perform_action};
use fuz_actions::server::AppBackend;
use fuz_actions::{ActionOutput, ActionSpec};
use fuz_auth::{AuthAxis, AuthSpec, CredentialGate, CredentialType, ResolvedAuth};
use fuz_db::Pool;
use fuz_http::{InputShape, JsonrpcError, JsonrpcErrorCode};
use fuz_realtime::{ActionPeer, ConnectionId, ConnectionIdentity, ConnectionRegistry, SignalToken};
use serde_json::{Value, json};

use crate::doubles::InertActionPeer;
use crate::rate_limit_census::{RATE_LIMIT_CENSUS_SKIPPED_PREFIX, has_reason};

/// The spine's own exemptions, inherited by every consumer's census.
///
/// Its specs that wait on the pool's one client, `(method, reason)`. Empty:
/// every one answers.
pub const SPINE_POOL_CENSUS_EXEMPTIONS: &[(&str, &str)] = &[];

/// The spine's own inputs, inherited by every consumer's census.
///
/// Params for its specs, `(method, params)`, that pass their input checks
/// and reach the handler's database work: well-formed ids nothing holds (the
/// nil UUID, an unknown session or token id), so each lookup runs and answers
/// not-found or an empty result. A consumer's own row for a method replaces
/// the one here.
///
/// Some rows hold for the spine's own test registry only: a consumer whose
/// role registry, self-service eligibility, or settings shape differs passes
/// its own row for that method. A mismatched row passes quietly, since the
/// handler answers forbidden (or another refusal) ahead of the query it was
/// meant to reach, and the census counts any answer: `self_service_role_set`
/// names `cell_editor`, which a consumer allowing another self-service role
/// refuses before its account lock.
pub static SPINE_POOL_CENSUS_INPUTS: LazyLock<Vec<(&'static str, Value)>> =
    LazyLock::new(spine_inputs);

/// How long a censused call has to answer, and the pool to hand out a client.
///
/// A passing call costs one local query and an offending one this whole
/// wait, so it is long enough for a query on a loaded machine and short
/// enough to keep a census over every spec quick. It sits under the spine's
/// default checkout timeout ([`fuz_db::DEFAULT_CHECKOUT_TIMEOUT`]), which the
/// census pool's must exceed: a handler waiting on a second client is still
/// waiting when the deadline passes, rather than answering a 503 that would
/// count as an answer.
pub const POOL_CENSUS_ANSWER_DEADLINE: Duration = Duration::from_secs(3);

/// What a census run takes beyond the backend and its specs.
#[derive(Debug, Clone, Copy, Default)]
pub struct PoolCensusOptions<'a> {
    /// The consumer's own `(method, reason)` rows for specs that may wait on
    /// the pool; [`SPINE_POOL_CENSUS_EXEMPTIONS`] is inherited.
    pub exemptions: &'a [(&'a str, &'a str)],
    /// The params a method is called with, `(method, params)`, for a spec
    /// whose handler only reaches the database past its input checks;
    /// [`SPINE_POOL_CENSUS_INPUTS`] is inherited, and a row here replaces an
    /// inherited one for its method. A method without a row is called with
    /// `{}`, or no params for a void input.
    pub inputs: &'a [(&'a str, Value)],
    /// The consumer's `(method, reason)` rows for specs the census can't
    /// call past their input checks: each answers `invalid_params`, so its
    /// handler's database work goes unexercised. Any other spec that answers
    /// `invalid_params` fails the census.
    pub unexercised: &'a [(&'a str, &'a str)],
}

/// Where a censused call's params came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputRow {
    /// No row: `{}`, or no params for a void input.
    None,
    /// The consumer's `options.inputs`.
    Own,
    /// [`SPINE_POOL_CENSUS_INPUTS`].
    Inherited,
}

/// How one censused call went.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// It answered within the deadline, or it awaited its client while the
    /// pool could still hand one out.
    Passed,
    /// It answered `invalid_params` within the deadline, so the call never
    /// reached its handler's database work. `input` says where its params
    /// came from.
    Rejected { message: String, input: InputRow },
    /// It panicked within the deadline instead of answering.
    Panicked,
    /// It never answered and never asked its client: it waits on a client
    /// while the dispatcher holds the pool's one.
    SecondClient,
    /// It asked its client while holding the pool's one.
    HeldAcrossPeer,
    /// Its call ended and the pool still had no client to hand out.
    KeptClient,
}

/// The census's run: one line per offense, every offense listed, empty when
/// the census holds.
///
/// Builds the specs with `specs` over `backend`, so each handler captures the
/// pool the dispatcher checks out of — a handler waits on a second client
/// only when the pool it took is the dispatcher's own. Then dispatches each
/// in turn, as [`assert_pool_census`] describes.
///
/// # Panics
///
/// When `backend`'s pool holds more than one client, or its checkout timeout
/// doesn't exceed [`POOL_CENSUS_ANSWER_DEADLINE`]; when the pool doesn't hand
/// out a client before the census starts; and on a seeding fault.
pub async fn check_pool_census<F>(
    backend: &AppBackend,
    specs: F,
    options: &PoolCensusOptions<'_>,
) -> Vec<String>
where
    F: FnOnce(&AppBackend) -> Vec<ActionSpec>,
{
    let specs = specs(backend);
    let mounted: Vec<&'static str> = specs.iter().map(|spec| spec.method).collect();
    let own = |method: &str| options.inputs.iter().any(|(m, _)| *m == method);
    let inputs: Vec<(&str, Value, InputRow)> = options
        .inputs
        .iter()
        .map(|(method, params)| (*method, params.clone(), InputRow::Own))
        .chain(
            SPINE_POOL_CENSUS_INPUTS
                .iter()
                .filter(|(method, _)| !own(method))
                .map(|(method, params)| (*method, params.clone(), InputRow::Inherited)),
        )
        .collect();
    let outcomes = drive(backend, specs, &inputs).await;
    census_problems(&mounted, &outcomes, options, SPINE_POOL_CENSUS_EXEMPTIONS)
}

/// Assert the pool census over the specs `specs` builds over `backend`,
/// listing every offense.
///
/// `backend`'s pool holds one client (`crate::TestAppBackendOptions::pool_max_size`)
/// over a migrated database, and its checkout timeout exceeds
/// [`POOL_CENSUS_ANSWER_DEADLINE`]. Every spec but a
/// [`RATE_LIMIT_CENSUS_SKIPPED_PREFIX`] backdoor is dispatched in turn: a
/// public one with no credential, any other as a freshly seeded account
/// granted every role the spec names, over a credential type its gate admits,
/// with the params from `options.inputs`, [`SPINE_POOL_CENSUS_INPUTS`], or
/// `{}`. Each call carries a connection id and an [`InertActionPeer`]. A call
/// passes when it answers within the deadline, errors included, or when it
/// asks its client and the pool can still hand out a client while it waits.
/// Otherwise it offends, unless an exemption names it:
///
/// - **second client** — it neither answered nor asked: its handler waits on
///   the pool while the dispatcher holds the one client;
/// - **held across peer** — it asked its client while the pool stayed empty:
///   a client it took from the pool, or the dispatcher's own when a
///   database-backed spec asks mid-call (the dispatcher holds that client, or
///   its transaction, until the handler returns);
/// - **kept a client** — after its call ended the pool still had none to hand
///   out; no exemption covers it, and the census stops there;
/// - **panicked** — the call panicked instead of answering; no exemption
///   covers it.
///
/// A call that answers `invalid_params` never reached its handler's database
/// work, so the census saw nothing of it: it fails as **unexercised** unless
/// `options.unexercised` names it.
///
/// An exemption needs a reason, names a method once and not one the spine's
/// table already names, and is stale when its method isn't mounted, is a
/// skipped backdoor, or now passes. An unexercised entry needs a reason,
/// names a method once, and is stale when its method isn't mounted, is a
/// skipped backdoor, or now answers anything but `invalid_params`. An input
/// names a censused method once.
///
/// # Panics
///
/// With `pool census failed:` and one line per offense; and as
/// [`check_pool_census`].
pub async fn assert_pool_census<F>(backend: &AppBackend, specs: F, options: &PoolCensusOptions<'_>)
where
    F: FnOnce(&AppBackend) -> Vec<ActionSpec>,
{
    let problems = check_pool_census(backend, specs, options).await;
    assert!(
        problems.is_empty(),
        "pool census failed:\n  {}",
        problems.join("\n  ")
    );
}

fn skipped(method: &str) -> bool {
    method.starts_with(RATE_LIMIT_CENSUS_SKIPPED_PREFIX)
}

/// Dispatch every censused spec in turn on `backend`'s pool, recording each
/// outcome; stops after a [`Outcome::KeptClient`].
async fn drive(
    backend: &AppBackend,
    specs: Vec<ActionSpec>,
    inputs: &[(&str, Value, InputRow)],
) -> Vec<(&'static str, Outcome)> {
    let pool = &backend.pool;
    assert_census_pool(pool).await;

    let censused: Vec<(&'static str, AuthSpec, InputShape)> = specs
        .iter()
        .filter(|spec| !skipped(spec.method))
        .map(|spec| (spec.method, spec.auth, spec.input))
        .collect();
    let rig = CensusRig::new(backend, specs);

    let mut outcomes = Vec::with_capacity(censused.len());
    for (index, (method, auth, input)) in censused.into_iter().enumerate() {
        let credential = credential(pool, index, &auth).await;
        let row = inputs.iter().find(|(m, _, _)| *m == method);
        let (params, input_row) = row.map_or_else(
            || {
                let params = match input {
                    InputShape::Void => Value::Null,
                    InputShape::Object => json!({}),
                };
                (params, InputRow::None)
            },
            |(_, params, input_row)| (params.clone(), *input_row),
        );
        let outcome = match rig.call(method, params, credential).await {
            CensusedCall::Answered(Err(error)) if error.code == JsonrpcErrorCode::InvalidParams => {
                Outcome::Rejected {
                    message: match error.data {
                        Some(data) => format!("{} {data}", error.message),
                        None => error.message,
                    },
                    input: input_row,
                }
            }
            CensusedCall::Answered(_) | CensusedCall::Asked => Outcome::Passed,
            CensusedCall::Offended(CallOffense::Panicked) => Outcome::Panicked,
            CensusedCall::Offended(CallOffense::SecondClient) => Outcome::SecondClient,
            CensusedCall::Offended(CallOffense::HeldAcrossPeer) => Outcome::HeldAcrossPeer,
            CensusedCall::Offended(CallOffense::KeptClient) => {
                outcomes.push((method, Outcome::KeptClient));
                break;
            }
        };
        outcomes.push((method, outcome));
    }
    outcomes
}

/// What a censused call breaks: the census's offenses, shared with the id
/// seeding runner, whose every call is censused too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOffense {
    /// It never answered and never asked its client.
    SecondClient,
    /// It asked its client while the pool stayed empty.
    HeldAcrossPeer,
    /// After it ended the pool had no client to hand out.
    KeptClient,
    /// It panicked instead of answering.
    Panicked,
}

impl CallOffense {
    /// The offense's words, as the census's lines name it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SecondClient => "second client",
            Self::HeldAcrossPeer => "held across peer",
            Self::KeptClient => "kept a client",
            Self::Panicked => "panicked",
        }
    }
}

/// How one censused call ended.
pub enum CensusedCall {
    /// It answered within the deadline, and the pool settled after.
    Answered(Result<ActionOutput, JsonrpcError>),
    /// It asked its client while the pool could still hand one out: no
    /// offense, and no answer (the call is dropped at the ask).
    Asked,
    /// It broke the pool-of-one contract.
    Offended(CallOffense),
}

/// The dispatcher a census runs every call through: the backend's pool of
/// one, its audit and closer, and an inert peer that records each ask.
pub struct CensusRig {
    peer: Arc<InertActionPeer>,
    options: Arc<PerformActionOptions>,
    realtime: Arc<ConnectionRegistry>,
}

impl CensusRig {
    /// A rig over `backend`'s pool and `specs`.
    pub fn new(backend: &AppBackend, specs: Vec<ActionSpec>) -> Self {
        let peer = Arc::new(InertActionPeer::new());
        let inert: Arc<dyn ActionPeer> = Arc::<InertActionPeer>::clone(&peer);
        let options = Arc::new(PerformActionOptions {
            audit: Arc::clone(&backend.audit_emitter),
            connection_closer: backend.connection_closer(),
            peer: inert,
            ..crate::dispatch_options(&backend.pool, specs)
        });
        Self {
            peer,
            options,
            realtime: Arc::clone(&backend.realtime),
        }
    }

    /// The rig's dispatch options.
    pub fn options(&self) -> &PerformActionOptions {
        &self.options
    }

    /// Perform `method` under `auth` with a connection id and the inert peer,
    /// as the census does: an answer within the deadline, an ask while the
    /// pool can still hand out a client, or an offense.
    pub async fn call(
        &self,
        method: &'static str,
        params: Value,
        auth: Option<ResolvedAuth>,
    ) -> CensusedCall {
        let pool = &self.options.pool;
        // kept alive until the call ends, so a frame sent to it is queued
        let (sender, _receiver) = fuz_realtime::connection_channel(1 << 20);
        let connection_id = self
            .realtime
            .add_connection(sender, ConnectionIdentity::default(), SignalToken::new())
            .id;
        let asked = self.peer.asked();
        let mut call = tokio::spawn(dispatch(
            Arc::clone(&self.options),
            method,
            params,
            auth,
            connection_id,
        ));
        let (ended, answered) = tokio::select! {
            biased;
            result = &mut call => {
                // the call is never aborted before it ends, so a join error
                // is its panic
                let ended = result.map_or(
                    CensusedCall::Offended(CallOffense::Panicked),
                    CensusedCall::Answered,
                );
                (ended, true)
            }
            () = self.peer.until_asked(asked + 1) => {
                let ended = if settled(pool).await {
                    CensusedCall::Asked
                } else {
                    CensusedCall::Offended(CallOffense::HeldAcrossPeer)
                };
                (ended, false)
            }
            () = tokio::time::sleep(POOL_CENSUS_ANSWER_DEADLINE) => {
                (CensusedCall::Offended(CallOffense::SecondClient), false)
            }
        };
        if !answered {
            // dropping the call returns whatever client it holds
            call.abort();
            let _ = call.await;
        }
        if settled(pool).await {
            ended
        } else {
            CensusedCall::Offended(CallOffense::KeptClient)
        }
    }
}

/// The census pool's preconditions: one client, a checkout timeout past
/// [`POOL_CENSUS_ANSWER_DEADLINE`], and a client to hand out.
///
/// # Panics
///
/// When any fails.
pub async fn assert_census_pool(pool: &Pool) {
    let status = pool.status();
    assert_eq!(
        status.max_size, 1,
        "the pool census runs on a pool of one client: build the backend with \
         `TestAppBackendOptions::pool_max_size` at one"
    );
    assert!(
        pool.timeouts()
            .wait
            .is_some_and(|wait| wait > POOL_CENSUS_ANSWER_DEADLINE),
        "the census pool's checkout timeout must exceed POOL_CENSUS_ANSWER_DEADLINE, \
         so a waiting handler is still waiting at the deadline"
    );
    assert!(
        settled(pool).await,
        "the census pool hands out no client: is the database up and migrated?"
    );
}

/// Whether the pool hands out a client within the deadline (and takes it
/// straight back).
pub async fn settled(pool: &Pool) -> bool {
    matches!(
        tokio::time::timeout(POOL_CENSUS_ANSWER_DEADLINE, pool.get()).await,
        Ok(Ok(_))
    )
}

/// A fresh account for the `index`th call, holding every role `auth` names,
/// over a credential type its gate admits — or none for a public spec.
async fn credential(pool: &Pool, index: usize, auth: &AuthSpec) -> Option<ResolvedAuth> {
    if auth.account == AuthAxis::None {
        return None;
    }
    let (account_id, actor_id) =
        crate::seed_account_actor(pool, &format!("pool_census_{index}")).await;
    for role in auth.roles.unwrap_or_default() {
        crate::grant_role(pool, actor_id, role).await;
    }
    let credential_type = match auth.credentials {
        CredentialGate::Any => CredentialType::Session,
        CredentialGate::Only(types) if types.contains(&CredentialType::Session) => {
            CredentialType::Session
        }
        CredentialGate::Only(types) => types
            .first()
            .copied()
            .expect("a validated gate admits a credential type"),
    };
    Some(crate::resolve_test_credential(pool, account_id, credential_type).await)
}

/// Perform one censused call.
async fn dispatch(
    options: Arc<PerformActionOptions>,
    method: &'static str,
    params: Value,
    auth: Option<ResolvedAuth>,
    connection_id: ConnectionId,
) -> Result<ActionOutput, JsonrpcError> {
    let request_id = json!(1);
    let signal = SignalToken::new();
    let span = tracing::Span::none();
    let notify: &(dyn Fn(&str, &Value) + Send + Sync) = &fuz_realtime::http_no_op_notify;
    perform_action(
        PerformActionInput {
            method,
            params,
            request_id: &request_id,
            auth: auth.as_ref(),
            client_ip: None,
            connection_id: Some(connection_id),
            notify,
            signal: &signal,
            log: &span,
        },
        &options,
    )
    .await
}

/// A well-formed v4 UUID no row holds.
const ABSENT_ID: &str = "00000000-0000-4000-8000-000000000000";

/// The rows of [`SPINE_POOL_CENSUS_INPUTS`].
fn spine_inputs() -> Vec<(&'static str, Value)> {
    let id = ABSENT_ID;
    let session_id = "0".repeat(fuz_auth::SESSION_ID_LENGTH);
    let token_id = format!(
        "{}{}",
        fuz_auth::API_TOKEN_ID_PREFIX,
        "a".repeat(fuz_auth::API_TOKEN_ID_BODY_LENGTH)
    );
    vec![
        // auth
        ("account_session_revoke", json!({"session_id": session_id})),
        (
            "account_token_create",
            json!({"scope": {"kind": "full"}, "lifetime": {"kind": "eternal"}}),
        ),
        ("account_token_revoke", json!({"token_id": token_id})),
        ("admin_session_revoke_all", json!({"account_id": id})),
        ("admin_token_revoke_all", json!({"account_id": id})),
        ("invite_create", json!({"username": "pool_census_invitee"})),
        ("invite_delete", json!({"invite_id": id})),
        ("account_purge", json!({"account_id": id, "confirm": true})),
        ("account_undelete", json!({"account_id": id})),
        ("account_lockout_clear", json!({"account_id": id})),
        ("app_settings_update", json!({"open_signup": false})),
        (
            "role_grant_offer_create",
            json!({"to_account_id": id, "role": "admin"}),
        ),
        ("role_grant_offer_accept", json!({"offer_id": id})),
        ("role_grant_offer_decline", json!({"offer_id": id})),
        ("role_grant_offer_retract", json!({"offer_id": id})),
        (
            "role_grant_revoke",
            json!({"actor_id": id, "role_grant_id": id}),
        ),
        (
            "role_grant_assign",
            json!({"to_account_id": id, "role": "admin"}),
        ),
        ("actor_lookup", json!({"ids": [id]})),
        ("actor_search", json!({"query": "pool_census"})),
        (
            "self_service_role_set",
            json!({"role": "cell_editor", "enabled": true}),
        ),
        // cells
        ("cell_create", json!({"data": {}, "parent_id": id})),
        ("cell_get", json!({"id": id})),
        ("cell_update", json!({"cell_id": id, "data": {}})),
        ("cell_delete", json!({"cell_id": id})),
        ("cell_clone", json!({"source_id": id})),
        (
            "cell_review",
            json!({"cell_id": id, "verdict": "admit", "expected_revision": 0}),
        ),
        ("cell_proposal_withdraw", json!({"proposal_id": id})),
        (
            "cell_proposal_review",
            json!({"proposal_id": id, "verdict": "admit", "expected_revision": 0}),
        ),
        ("cell_review_list", json!({"cell_id": id})),
        ("cell_policy_set", json!({"cell_id": id, "policy": null})),
        (
            "cell_grant_create",
            json!({"cell_id": id, "level": "viewer", "principal": {"kind": "actor", "actor_id": id}}),
        ),
        ("cell_grant_revoke", json!({"grant_id": id})),
        ("cell_grant_list", json!({"cell_id": id})),
        (
            "cell_field_set",
            json!({"source_id": id, "name": "pool_census", "target_id": id}),
        ),
        (
            "cell_field_delete",
            json!({"source_id": id, "name": "pool_census"}),
        ),
        ("cell_field_list", json!({"source_id": id})),
        (
            "cell_item_insert",
            json!({"parent_id": id, "child_id": id, "position": "a0"}),
        ),
        (
            "cell_item_move",
            json!({"parent_id": id, "position": "a0", "new_position": "a1"}),
        ),
        (
            "cell_item_delete",
            json!({"parent_id": id, "position": "a0"}),
        ),
        ("cell_item_list", json!({"parent_id": id})),
        ("cell_audit_list", json!({"cell_id": id})),
        // rooms
        ("room_join", json!({"room_id": "pool_census"})),
        ("room_leave", json!({"room_id": "pool_census"})),
        (
            "room_send",
            json!({"room_id": "pool_census", "to": null, "payload": "x"}),
        ),
        (
            "room_state_set",
            json!({"room_id": "pool_census", "state": "x"}),
        ),
        ("room_watch", json!({"room_id": "pool_census"})),
        ("room_unwatch", json!({"room_id": "pool_census"})),
        // presence
        ("presence_watch", json!({"set_ids": ["pool_census"]})),
        ("presence_unwatch", json!({"set_ids": ["pool_census"]})),
        ("presence_hold", json!({"set_ids": ["pool_census"]})),
        ("presence_release", json!({"set_ids": ["pool_census"]})),
    ]
}

/// The census's verdict over its run, against an explicit inherited table so
/// its rules test against a non-empty one.
///
/// `mounted` is every spec's method, the skipped backdoors included;
/// `outcomes` is each censused call's, in order (cut short after a kept
/// client). The lines, in order: each consumer exemption repeated, without a
/// reason, or repeating an inherited entry; each inherited entry without a
/// reason; each unexercised entry repeated or without a reason; each input
/// repeated or naming no censused method; each offense no exemption covers
/// and each `invalid_params` answer no unexercised entry covers; then each
/// stale consumer exemption, each stale inherited entry the consumer table
/// doesn't repeat (only when its method was censused — a consumer may leave a
/// spine method unmounted), and each stale unexercised entry.
fn census_problems(
    mounted: &[&str],
    outcomes: &[(&str, Outcome)],
    options: &PoolCensusOptions<'_>,
    inherited: &[(&str, &str)],
) -> Vec<String> {
    let mut problems = Vec::new();
    let in_table = |table: &[(&str, &str)], method: &str| table.iter().any(|(m, _)| *m == method);
    let unmounted = |method: &str| -> Option<&'static str> {
        if !mounted.contains(&method) {
            Some("no such method is mounted")
        } else if skipped(method) {
            Some("the census skips testing backdoors")
        } else {
            None
        }
    };

    let mut seen: HashSet<&str> = HashSet::new();
    let mut own: Vec<&str> = Vec::new();
    for (method, reason) in options.exemptions {
        if !seen.insert(method) {
            problems.push(format!(
                "duplicate exemption: {method} — name each method once"
            ));
            continue;
        }
        own.push(method);
        if !has_reason(reason) {
            problems.push(format!("exemption without a reason: {method}"));
        }
        if in_table(inherited, method) {
            problems.push(format!(
                "exemption already inherited: {method} — the spine's table exempts it, pass only your own"
            ));
        }
    }
    for (method, reason) in inherited {
        if !has_reason(reason) {
            problems.push(format!("inherited exemption without a reason: {method}"));
        }
    }

    let mut seen_unexercised: HashSet<&str> = HashSet::new();
    let mut unexercised: Vec<&str> = Vec::new();
    for (method, reason) in options.unexercised {
        if !seen_unexercised.insert(method) {
            problems.push(format!(
                "duplicate unexercised entry: {method} — name each method once"
            ));
            continue;
        }
        unexercised.push(method);
        if !has_reason(reason) {
            problems.push(format!("unexercised entry without a reason: {method}"));
        }
    }

    let mut seen_inputs: HashSet<&str> = HashSet::new();
    for (method, _) in options.inputs {
        if !seen_inputs.insert(method) {
            problems.push(format!("duplicate input: {method} — name each method once"));
        } else if let Some(why) = unmounted(method) {
            problems.push(format!("stale input: {method} — {why}"));
        }
    }

    for (method, outcome) in outcomes {
        let exempt = in_table(options.exemptions, method) || in_table(inherited, method);
        match outcome {
            Outcome::KeptClient => problems.push(format!(
                "kept a client: {method} — the pool stayed empty after its call ended; the census stopped there"
            )),
            Outcome::Panicked => problems.push(format!(
                "panicked: {method} — the call panicked instead of answering"
            )),
            Outcome::SecondClient if !exempt => problems.push(format!(
                "second client: {method} — waited on the pool while the dispatcher held its client"
            )),
            Outcome::HeldAcrossPeer if !exempt => problems.push(format!(
                "held across peer: {method} — the pool stayed empty while it awaited its client"
            )),
            Outcome::Rejected { message, input } if !unexercised.contains(method) => {
                problems.push(match input {
                    InputRow::Own => format!(
                        "unexercised: {method} answered invalid_params to its inputs row ({message}); fix the row or list it in unexercised"
                    ),
                    InputRow::Inherited => format!(
                        "unexercised: {method} answered invalid_params to the spine's inherited row ({message}); pass your own row for it or list it in unexercised"
                    ),
                    InputRow::None => format!(
                        "unexercised: {method} answered invalid_params ({message}); add an inputs row or list it in unexercised"
                    ),
                });
            }
            Outcome::Passed
            | Outcome::Rejected { .. }
            | Outcome::SecondClient
            | Outcome::HeldAcrossPeer => {}
        }
    }

    let passed = |method: &str| {
        outcomes.iter().any(|(m, outcome)| {
            *m == method && matches!(outcome, Outcome::Passed | Outcome::Rejected { .. })
        })
    };
    for method in own {
        if let Some(why) = unmounted(method) {
            problems.push(format!("stale exemption: {method} — {why}"));
        } else if passed(method) {
            problems.push(format!(
                "stale exemption: {method} — it answered on a pool of one"
            ));
        }
    }
    for (method, _) in inherited {
        if !in_table(options.exemptions, method) && passed(method) {
            problems.push(format!(
                "stale exemption: {method} — it answered on a pool of one"
            ));
        }
    }
    for method in unexercised {
        if let Some(why) = unmounted(method) {
            problems.push(format!("stale unexercised entry: {method} — {why}"));
        } else if outcomes
            .iter()
            .any(|(m, outcome)| *m == method && !matches!(outcome, Outcome::Rejected { .. }))
        {
            problems.push(format!(
                "stale unexercised entry: {method} — it reached its handler"
            ));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{InputRow, Outcome, PoolCensusOptions, census_problems};

    fn options<'a>(
        exemptions: &'a [(&'a str, &'a str)],
        inputs: &'a [(&'a str, serde_json::Value)],
    ) -> PoolCensusOptions<'a> {
        PoolCensusOptions {
            exemptions,
            inputs,
            unexercised: &[],
        }
    }

    fn rejected(input: InputRow) -> Outcome {
        Outcome::Rejected {
            message: "invalid params".to_owned(),
            input,
        }
    }

    #[test]
    fn passing_calls_hold_the_census() {
        let outcomes = [("read", Outcome::Passed), ("ask", Outcome::Passed)];
        assert!(census_problems(&["read", "ask"], &outcomes, &options(&[], &[]), &[]).is_empty());
    }

    #[test]
    fn every_offense_is_listed() {
        let outcomes = [
            ("nested", Outcome::SecondClient),
            ("held", Outcome::HeldAcrossPeer),
            ("panics", Outcome::Panicked),
            ("kept", Outcome::KeptClient),
        ];
        assert_eq!(
            census_problems(
                &["nested", "held", "panics", "kept", "unreached"],
                &outcomes,
                &options(&[], &[]),
                &[]
            ),
            [
                "second client: nested — waited on the pool while the dispatcher held its client",
                "held across peer: held — the pool stayed empty while it awaited its client",
                "panicked: panics — the call panicked instead of answering",
                "kept a client: kept — the pool stayed empty after its call ended; the census stopped there",
            ]
        );
    }

    #[test]
    fn an_exemption_admits_an_offense_but_not_a_panic_or_a_kept_client() {
        let outcomes = [
            ("nested", Outcome::SecondClient),
            ("panics", Outcome::Panicked),
            ("kept", Outcome::KeptClient),
        ];
        assert_eq!(
            census_problems(
                &["nested", "panics", "kept"],
                &outcomes,
                &options(
                    &[("nested", "known"), ("panics", "known"), ("kept", "known")],
                    &[]
                ),
                &[]
            ),
            [
                "panicked: panics — the call panicked instead of answering",
                "kept a client: kept — the pool stayed empty after its call ended; the census stopped there"
            ]
        );
    }

    #[test]
    fn exemption_table_faults() {
        assert_eq!(
            census_problems(
                &["nested", "_testing_x", "read"],
                &[("nested", Outcome::SecondClient), ("read", Outcome::Passed)],
                &options(
                    &[
                        ("nested", " "),
                        ("nested", "again"),
                        ("gone", "removed"),
                        ("_testing_x", "a backdoor"),
                        ("read", "was nested"),
                    ],
                    &[]
                ),
                &[]
            ),
            [
                "exemption without a reason: nested",
                "duplicate exemption: nested — name each method once",
                "stale exemption: gone — no such method is mounted",
                "stale exemption: _testing_x — the census skips testing backdoors",
                "stale exemption: read — it answered on a pool of one",
            ]
        );
    }

    #[test]
    fn input_table_faults() {
        let inputs = [
            ("read", json!({})),
            ("read", json!({})),
            ("gone", json!({})),
            ("_testing_x", json!({})),
        ];
        assert_eq!(
            census_problems(
                &["read", "_testing_x"],
                &[("read", Outcome::Passed)],
                &options(&[], &inputs),
                &[]
            ),
            [
                "duplicate input: read — name each method once",
                "stale input: gone — no such method is mounted",
                "stale input: _testing_x — the census skips testing backdoors",
            ]
        );
    }

    /// An inherited entry covers a censused offense, is fine unmounted, and is
    /// stale once its method passes; a consumer entry repeating it is refused.
    #[test]
    fn inherited_entries() {
        let inherited = [("spine_nested", "known")];
        let offends = [("spine_nested", Outcome::SecondClient)];
        let passes = [("spine_nested", Outcome::Passed)];
        let none = options(&[], &[]);
        assert!(census_problems(&["spine_nested"], &offends, &none, &inherited).is_empty());
        assert!(census_problems(&[], &[], &none, &inherited).is_empty());
        assert_eq!(
            census_problems(&[], &[], &none, &[("spine_nested", "")]),
            ["inherited exemption without a reason: spine_nested"]
        );
        assert_eq!(
            census_problems(&["spine_nested"], &passes, &none, &inherited),
            ["stale exemption: spine_nested — it answered on a pool of one"]
        );
        assert_eq!(
            census_problems(
                &["spine_nested"],
                &offends,
                &options(&[("spine_nested", "mine too")], &[]),
                &inherited
            ),
            [
                "exemption already inherited: spine_nested — the spine's table exempts it, pass only your own"
            ]
        );
    }

    /// An `invalid_params` answer fails unless an unexercised entry names it,
    /// saying whether the consumer's row, the spine's, or none gave the
    /// params.
    #[test]
    fn an_invalid_params_answer_is_unexercised() {
        let outcomes = [
            ("bare", rejected(InputRow::None)),
            ("rowed", rejected(InputRow::Own)),
            ("inherited", rejected(InputRow::Inherited)),
            ("listed", rejected(InputRow::None)),
        ];
        assert_eq!(
            census_problems(
                &["bare", "rowed", "inherited", "listed"],
                &outcomes,
                &PoolCensusOptions {
                    unexercised: &[("listed", "needs a live cell")],
                    ..options(&[], &[])
                },
                &[]
            ),
            [
                "unexercised: bare answered invalid_params (invalid params); add an inputs row or list it in unexercised",
                "unexercised: rowed answered invalid_params to its inputs row (invalid params); fix the row or list it in unexercised",
                "unexercised: inherited answered invalid_params to the spine's inherited row (invalid params); pass your own row for it or list it in unexercised",
            ]
        );
    }

    #[test]
    fn unexercised_table_faults() {
        assert_eq!(
            census_problems(
                &["listed", "_testing_x", "reached", "offends", "unreached"],
                &[
                    ("listed", rejected(InputRow::None)),
                    ("reached", Outcome::Passed),
                    ("offends", Outcome::SecondClient),
                ],
                &PoolCensusOptions {
                    exemptions: &[("offends", "known")],
                    unexercised: &[
                        ("listed", " "),
                        ("listed", "again"),
                        ("gone", "removed"),
                        ("_testing_x", "a backdoor"),
                        ("reached", "was rejected"),
                        ("offends", "was rejected"),
                        ("unreached", "the census stopped first"),
                    ],
                    inputs: &[],
                },
                &[]
            ),
            [
                "unexercised entry without a reason: listed",
                "duplicate unexercised entry: listed — name each method once",
                "stale unexercised entry: gone — no such method is mounted",
                "stale unexercised entry: _testing_x — the census skips testing backdoors",
                "stale unexercised entry: reached — it reached its handler",
                "stale unexercised entry: offends — it reached its handler",
            ]
        );
    }

    /// An exemption is stale once its method answers, `invalid_params`
    /// included.
    #[test]
    fn a_rejected_call_makes_its_exemption_stale() {
        assert_eq!(
            census_problems(
                &["nested"],
                &[("nested", rejected(InputRow::None))],
                &PoolCensusOptions {
                    exemptions: &[("nested", "known")],
                    unexercised: &[("nested", "needs a live cell")],
                    inputs: &[],
                },
                &[]
            ),
            ["stale exemption: nested — it answered on a pool of one"]
        );
    }
}
