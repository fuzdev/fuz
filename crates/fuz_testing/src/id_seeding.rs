//! The seeded-foreign runner: each masked id field a spec takes answers a real
//! row the caller can't reach exactly as it answers a nil id, and the
//! caller's own row answers otherwise — every call on the pool census's pool
//! of one, held to its offenses.
//!
//! Twin of `fuz_app`'s `testing/cross_backend/id_seeding.ts`, which runs the
//! same claim over the wire; the coverage lines both emit are word for word
//! the same, in the same order. The TS twin also refuses a name-detected
//! field without a seeder `nil` at coverage time; a Rust spec carries no
//! input schema to detect a name by, so here such a field fails when it runs
//! (`no nil for …`). Each twin has a line the other can't: Rust refuses a
//! method named twice in a table, which a TS record can't hold.
//!
//! A field is **masked** when its effective kind (the declared
//! [`IdAccess`], an override applied) is `view`, `edit`, `manage`, `member`,
//! `own`, or `self_or_admin`, or `bound` to a masked field. `admin`,
//! `target`, `public`, and `possession` stay declared, not tested; a
//! `delegated` field is tested under its override's kind. WebSocket-only
//! specs (the room verbs) are out of scope, as they are off the TS twin's RPC
//! surface.
//!
//! Per method an [`IdSeeder`] seeds two worlds, A and B — accounts from the
//! seed helpers, rows through the public verbs as their owner (the one
//! exception, the `actor_search` world's scoped grant, is written direct:
//! the spine's test registry has no role to assign there) — then the
//! runner calls as A's owner:
//!
//! 1. for each masked field, **foreign** (A's params with that field taken
//!    from B's, `[b]` for an array path) and **nil** (that field nil, `[nil]`):
//!    the two answers must be equal, the result or the error's `{code,
//!    message, data}`, compared exactly;
//! 2. **control** — A's params unchanged, once per arm, last: it must answer
//!    otherwise than every nil of its arm.
//!
//! No answer may be a server error. Every foreign, nil, and control call
//! runs through the pool census's rig (a world's own seeding calls dispatch
//! plainly), so a handler that waits on a second client, holds a client
//! across its peer, keeps one, or panics past its first lookup fails here
//! too — the census itself reaches only each handler's first answer. A
//! field's nil comes from A's value: the nil UUID for a UUID, an API token
//! id's body zeroed, a hash's 64 hex digits zeroed; otherwise the seeder's
//! `nil`. A world's owner holds no global `admin` or `keeper` unless the
//! seeder's `admin_owner` says why.
//!
//! After each method the runner deletes what its worlds left, from every table
//! that held no row when the run began, so a seeder builds its worlds afresh
//! on each call and shares none between methods; rows seeded before the run
//! stay.
//!
//! The spine's seeders ([`SPINE_ID_SEEDERS`]) are inherited; a consumer's
//! own seeder at an inherited key replaces the spine's only with
//! `replaces_inherited` saying why, and a skip drops an inherited one.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test harness: a seeding fault panics loudly naming the step, and the in-tests carve-out doesn't reach a library module"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::future::BoxFuture;
use fuz_actions::ActionSpec;
use fuz_actions::server::AppBackend;
use fuz_auth::{CredentialType, IdAccess, ROLE_ADMIN, ROLE_KEEPER, ResolvedAuth};
use fuz_db::Pool;
use serde_json::{Value, json};
use tokio_postgres::error::SqlState;
use uuid::Uuid;

use crate::pool_census::{CensusRig, CensusedCall};
use crate::rate_limit_census::{RATE_LIMIT_CENSUS_SKIPPED_PREFIX, has_reason};

/// An account a world seeded, with the session credential the runner and
/// the world's own calls use.
#[derive(Debug, Clone)]
pub struct IdSeedingAccount {
    /// The account's id.
    pub account_id: Uuid,
    /// Its one actor's id.
    pub actor_id: Uuid,
    /// Its username, the actor's name too.
    pub username: String,
    auth: ResolvedAuth,
}

/// A world an [`IdWorldSeeder`] built: who owns it, and the handles its
/// params read.
#[derive(Debug, Clone)]
pub struct IdSeededWorld {
    /// The principal the runner calls as.
    pub owner: IdSeedingAccount,
    /// Free-form handles the params builder reads (row ids, tokens).
    pub rows: BTreeMap<&'static str, String>,
}

impl IdSeededWorld {
    /// The handle at `key`.
    ///
    /// # Panics
    ///
    /// When the world holds no such handle.
    #[must_use]
    pub fn row(&self, key: &str) -> &str {
        self.rows
            .get(key)
            .unwrap_or_else(|| panic!("id seeding: the world holds no row '{key}'"))
    }
}

/// What a world seeder seeds through: the census's pool, and a dispatcher
/// over the specs under test.
pub struct IdSeedingContext<'a> {
    backend: &'a AppBackend,
    rig: &'a CensusRig,
    seeded: &'a AtomicUsize,
}

impl std::fmt::Debug for IdSeedingContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdSeedingContext").finish_non_exhaustive()
    }
}

impl IdSeedingContext<'_> {
    /// The pool the worlds are seeded on.
    #[must_use]
    pub const fn pool(&self) -> &Pool {
        &self.backend.pool
    }

    /// A fresh account with one actor, holding each global role of `roles`,
    /// named `{prefix}_{n}`.
    ///
    /// # Panics
    ///
    /// On a seeding fault.
    pub async fn account(&self, prefix: &str, roles: &[&str]) -> IdSeedingAccount {
        let n = self.seeded.fetch_add(1, Ordering::Relaxed);
        let username = format!("{prefix}_{n}");
        let pool = self.pool();
        let (account_id, actor_id) = crate::seed_account_actor(pool, &username).await;
        for role in roles {
            crate::grant_role(pool, actor_id, role).await;
        }
        let auth = crate::resolve_test_credential(pool, account_id, CredentialType::Session).await;
        IdSeedingAccount {
            account_id,
            actor_id,
            username,
            auth,
        }
    }

    /// Put an embedded fact `holder` holds, as `_testing_put_fact` does (a
    /// real upload's row and holder), and return its prefixed hash — or
    /// `None` when the backend migrated no fact tables.
    ///
    /// # Panics
    ///
    /// On a database fault.
    pub async fn put_held_fact(&self, holder: &IdSeedingAccount) -> Option<String> {
        let client = self.pool().get().await.expect("pool.get");
        let has_facts: bool = client
            .query_one("SELECT to_regclass('fact_holder') IS NOT NULL", &[])
            .await
            .expect("probe the fact tables")
            .get(0);
        if !has_facts {
            return None;
        }
        let content = format!("id seeding fact {}", holder.actor_id);
        let hash = fuz_crypto::ContentHash::blake3(content.as_bytes()).to_prefixed();
        let size = i64::try_from(content.len()).expect("a short fact");
        client
            .execute(
                "INSERT INTO fact (hash, bytes, size) VALUES ($1, $2, $3)",
                &[&hash, &content.as_bytes(), &size],
            )
            .await
            .expect("put the fact");
        client
            .execute(
                "INSERT INTO fact_holder (actor_id, hash) VALUES ($1, $2)",
                &[&holder.actor_id, &hash],
            )
            .await
            .expect("hold the fact");
        Some(hash)
    }

    /// Call `method` as `caller` and return its result.
    ///
    /// # Panics
    ///
    /// When the call fails, naming it.
    pub async fn call(&self, caller: &IdSeedingAccount, method: &str, params: Value) -> Value {
        match crate::perform_with_auth(self.rig.options(), method, params, Some(&caller.auth)).await
        {
            Ok(output) => output.to_value().expect("the output renders"),
            Err(error) => panic!("id seeding: {method} failed while seeding: {error:?}"),
        }
    }
}

/// Build one world through the backend's public verbs, with fresh accounts —
/// called twice per method, so the two worlds share nothing, and their rows
/// are gone by the next method's.
pub type IdWorldSeeder = for<'c> fn(&'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld>;

/// How to seed a method's worlds and name their rows. Twin of `fuz_app`'s
/// `IdSeeder`.
#[derive(Debug, Clone, Copy)]
pub struct IdSeeder {
    /// Builds one world; a family of methods shares one.
    pub world: IdWorldSeeder,
    /// The control call's params, one per arm: one arm unless the input takes
    /// exactly one of its masked fields, or its masked fields jointly narrow a
    /// result (a filter beside the owner's others answers empty whatever the
    /// mask does). Each field is tested in the first arm naming it.
    pub params: fn(&IdSeededWorld) -> Vec<Value>,
    /// `(path, nil)` for a field whose value has no nil of its own shape.
    pub nil: &'static [(&'static str, &'static str)],
    /// Why the world's owner holds a global `admin` or `keeper` role.
    pub admin_owner: Option<&'static str>,
    /// `(path, reason)` for a masked field the params may leave out; one they
    /// name is tested all the same.
    pub unseeded: &'static [(&'static str, &'static str)],
    /// Why this seeder replaces the spine's at the same key; required at an
    /// inherited key, refused elsewhere.
    pub replaces_inherited: Option<&'static str>,
}

impl IdSeeder {
    /// A seeder of `world` with `params`, and nothing else.
    #[must_use]
    pub const fn new(world: IdWorldSeeder, params: fn(&IdSeededWorld) -> Vec<Value>) -> Self {
        Self {
            world,
            params,
            nil: &[],
            admin_owner: None,
            unseeded: &[],
            replaces_inherited: None,
        }
    }
}

/// What a run takes beyond the backend and its specs. Twin of the
/// `describe_spine_cross_suites` options `id_seeders` and `id_seeding_skips`.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdSeedingOptions<'a> {
    /// `(method, seeder)` — the consumer's own; [`SPINE_ID_SEEDERS`] is inherited.
    pub seeders: &'a [(&'a str, IdSeeder)],
    /// `(method, reason)` for a masked method the consumer can't seed; an
    /// entry for an inherited method drops the spine's seeder there.
    pub skips: &'a [(&'a str, &'a str)],
    /// `(method.field, kind)` restating a field's kind for this mounting —
    /// a `delegated` field is tested under it. A backend on the default offer
    /// predicate passes none: the TS twin's default overrides restate its two
    /// `delegated` fields as `admin` kinds, untested either way.
    pub overrides: &'a [(&'a str, IdAccess)],
}

/// A masked field of a spec.
#[derive(Debug, Clone)]
struct MaskedField {
    path: &'static str,
    token: String,
}

fn find<'a, T>(table: &'a [(&str, T)], key: &str) -> Option<&'a T> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

const fn is_masked_kind(access: &IdAccess) -> bool {
    matches!(
        access,
        IdAccess::View
            | IdAccess::Edit
            | IdAccess::Manage
            | IdAccess::Member
            | IdAccess::Own(_)
            | IdAccess::SelfOrAdmin
    )
}

/// The masked fields of `spec`, in path order (byte order).
fn find_masked_id_fields(spec: &ActionSpec, overrides: &[(&str, IdAccess)]) -> Vec<MaskedField> {
    let effective: Vec<(&'static str, IdAccess)> = spec
        .id_access
        .iter()
        .map(|(path, access)| {
            let key = format!("{}.{path}", spec.method);
            (*path, find(overrides, &key).copied().unwrap_or(*access))
        })
        .collect();
    let mut masked: Vec<MaskedField> = effective
        .iter()
        .filter(|(_, access)| match access {
            IdAccess::Bound { to } => find(&effective, to).is_some_and(is_masked_kind),
            other => is_masked_kind(other),
        })
        .map(|(path, access)| MaskedField {
            path,
            token: access.token(),
        })
        .collect();
    masked.sort_by(|a, b| a.path.cmp(b.path));
    masked
}

/// The specs the runner covers, each method once: no testing backdoor, no
/// WebSocket-only spec.
fn mounted(specs: &[ActionSpec]) -> BTreeMap<&'static str, &ActionSpec> {
    let protocol: Vec<&str> = fuz_actions::PROTOCOL_ACTION_SPECS()
        .iter()
        .map(|spec| spec.method)
        .collect();
    let mut mounted = BTreeMap::new();
    for spec in specs {
        if !spec.method.starts_with(RATE_LIMIT_CENSUS_SKIPPED_PREFIX)
            && !spec.ws_only
            && !protocol.contains(&spec.method)
        {
            mounted.entry(spec.method).or_insert(spec);
        }
    }
    mounted
}

/// The seeder a mounted method runs under: the consumer's own, else the
/// spine's unless skipped.
fn seeder_for(method: &str, options: &IdSeedingOptions<'_>) -> Option<IdSeeder> {
    find(options.seeders, method).copied().or_else(|| {
        find(SPINE_ID_SEEDERS, method)
            .filter(|_| find(options.skips, method).is_none())
            .copied()
    })
}

/// The coverage check's pure half: one line per offense, in the TS twin's
/// order and words — table lines in table order, method lines by method,
/// stale lines in table order.
#[must_use]
pub fn check_id_seeding_coverage(
    specs: &[ActionSpec],
    options: &IdSeedingOptions<'_>,
) -> Vec<String> {
    let mut problems = Vec::new();

    // table lines
    for (table, keys) in [
        (
            "id seeder",
            options.seeders.iter().map(|(m, _)| *m).collect::<Vec<_>>(),
        ),
        (
            "id seeding skip",
            options.skips.iter().map(|(m, _)| *m).collect(),
        ),
        (
            "id-access override",
            options.overrides.iter().map(|(k, _)| *k).collect(),
        ),
    ] {
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                problems.push(format!("duplicate {table}: {key} — name it once"));
            }
        }
    }
    for (method, reason) in options.skips {
        if !has_reason(reason) {
            problems.push(format!("id seeding skip without a reason: {method}"));
        }
        if find(options.seeders, method).is_some() {
            problems.push(format!("id seeding skip beside a seeder: {method}"));
        }
    }
    for (method, seeder) in options.seeders {
        let inherited = find(SPINE_ID_SEEDERS, method).is_some();
        match seeder.replaces_inherited {
            None if inherited => problems.push(format!(
                "id seeder already inherited: {method} — the spine seeds it; pass only your own, or replaces_inherited with its reason"
            )),
            Some(reason) if !has_reason(reason) => {
                problems.push(format!("replaces_inherited without a reason: {method}"));
            }
            Some(_) if !inherited => problems.push(format!(
                "stale replaces_inherited: {method} — the spine seeds no {method}"
            )),
            None | Some(_) => {}
        }
    }
    for (method, seeder) in SPINE_ID_SEEDERS.iter().chain(options.seeders) {
        if seeder.admin_owner.is_some_and(|reason| !has_reason(reason)) {
            problems.push(format!("admin_owner without a reason: {method}"));
        }
        for (path, reason) in seeder.unseeded {
            if !has_reason(reason) {
                problems.push(format!("unseeded without a reason: {method}.{path}"));
            }
        }
    }

    // method lines
    let mounted = mounted(specs);
    let mut masked_by_method: BTreeMap<&str, Vec<MaskedField>> = BTreeMap::new();
    for (method, spec) in &mounted {
        let masked = find_masked_id_fields(spec, options.overrides);
        let Some(seeder) = seeder_for(method, options) else {
            if !masked.is_empty() && find(options.skips, method).is_none() {
                let paths: Vec<&str> = masked.iter().map(|f| f.path).collect();
                problems.push(format!(
                    "no id seeder: {method} ({}) — add an id seeder or an id_seeding_skips entry with its reason",
                    paths.join(", ")
                ));
            }
            masked_by_method.insert(method, masked);
            continue;
        };
        let is_masked = |path: &str| masked.iter().any(|f| f.path == path);
        for (path, _) in seeder.nil {
            if !is_masked(path) {
                problems.push(format!(
                    "stale nil entry: {method}.{path} — {method} has no masked id field {path}"
                ));
            }
        }
        for (path, _) in seeder.unseeded {
            if !is_masked(path) {
                problems.push(format!(
                    "stale unseeded entry: {method}.{path} — {method} has no masked id field {path}"
                ));
            }
        }
        masked_by_method.insert(method, masked);
    }

    // stale lines
    for (method, _) in options.seeders {
        if !mounted.contains_key(method) {
            problems.push(format!(
                "stale id seeder: {method} — no such method is mounted"
            ));
        }
    }
    for (method, _) in options.skips {
        match masked_by_method.get(method) {
            None => problems.push(format!(
                "stale id seeding skip: {method} — no such method is mounted"
            )),
            Some(masked) if masked.is_empty() => problems.push(format!(
                "stale id seeding skip: {method} — {method} has no masked id field"
            )),
            Some(_) => {}
        }
    }
    problems
}

// -- params paths -------------------------------------------------------------

/// The value at a field path; for a path ending in `[]`, the array's first
/// element.
fn get_field<'v>(params: &'v Value, path: &str) -> Option<&'v Value> {
    let mut value = params;
    for step in path.split('.') {
        let (key, array) = step
            .strip_suffix("[]")
            .map_or((step, false), |key| (key, true));
        value = value.get(key)?;
        if array {
            value = value.get(0)?;
        }
    }
    Some(value)
}

/// A copy of `params` with the value at a field path replaced — for a path
/// ending in `[]`, the whole array becomes `[value]`.
fn with_field(params: &Value, path: &str, value: Value) -> Value {
    let mut copy = params.clone();
    let steps: Vec<&str> = path.split('.').collect();
    let mut target = &mut copy;
    for (index, step) in steps.iter().enumerate() {
        let (key, array) = step
            .strip_suffix("[]")
            .map_or((*step, false), |key| (key, true));
        let last = index == steps.len() - 1;
        let slot = target
            .get_mut(key)
            .unwrap_or_else(|| panic!("id seeding: params have no {path}"));
        if last {
            *slot = if array { json!([value]) } else { value };
            break;
        }
        target = if array {
            slot.get_mut(0)
                .unwrap_or_else(|| panic!("id seeding: params have no {path}"))
        } else {
            slot
        };
    }
    copy
}

/// The nil of an id by its shape: the nil UUID for a UUID, an API token id's
/// body zeroed, a hash's 64 hex digits zeroed.
fn nil_of(value: &str) -> Option<String> {
    if Uuid::parse_str(value).is_ok() && value.len() == 36 {
        return Some(Uuid::nil().to_string());
    }
    if let Some(body) = value.strip_prefix(fuz_auth::API_TOKEN_ID_PREFIX) {
        return Some(format!(
            "{}{}",
            fuz_auth::API_TOKEN_ID_PREFIX,
            "0".repeat(body.len())
        ));
    }
    let bytes = value.as_bytes();
    (0..=bytes.len().checked_sub(64)?).find_map(|start| {
        bytes[start..start + 64]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            .then(|| {
                format!(
                    "{}{}{}",
                    &value[..start],
                    "0".repeat(64),
                    &value[start + 64..]
                )
            })
    })
}

// -- the runner ---------------------------------------------------------------

/// An answer as the runner compares it: the result, or the error.
fn to_answer(call: CensusedCall) -> Result<Value, String> {
    match call {
        CensusedCall::Answered(Ok(output)) => {
            Ok(json!({"result": output.to_value().expect("the output renders")}))
        }
        CensusedCall::Answered(Err(error)) => Ok(json!({
            "status": fuz_http::error_code_to_http_status(error.code).as_u16(),
            "error": serde_json::to_value(&error).expect("the error renders"),
        })),
        CensusedCall::Asked => Err("asked its client, so it gave no answer to compare".to_owned()),
        CensusedCall::Offended(offense) => Err(offense.name().to_owned()),
    }
}

fn is_server_error(answer: &Value) -> bool {
    answer["status"]
        .as_u64()
        .is_some_and(|status| status >= 500)
}

/// Whether `owner` holds a global `admin` or `keeper` grant, and which.
async fn global_admin_role(pool: &Pool, owner: &IdSeedingAccount) -> Option<String> {
    let client = pool.get().await.expect("pool.get");
    fuz_auth::actor_queries::query_role_grant_summaries_for_actor(&client, &owner.actor_id)
        .await
        .expect("read the owner's grants")
        .into_iter()
        .find(|g| g.scope_id.is_none() && (g.role == ROLE_ADMIN || g.role == ROLE_KEEPER))
        .map(|g| g.role)
}

/// One method's run; its problem lines.
async fn run_method(
    rig: &CensusRig,
    context: &IdSeedingContext<'_>,
    method: &'static str,
    seeder: IdSeeder,
    masked: &[MaskedField],
) -> Vec<String> {
    let mut problems = Vec::new();
    let a = (seeder.world)(context).await;
    let call = |params: Value| rig.call(method, params, Some(a.owner.auth.clone()));
    if masked.is_empty() {
        for params in (seeder.params)(&a) {
            match to_answer(call(params).await) {
                Ok(answer) if is_server_error(&answer) => {
                    problems.push(format!("{method}: control answered {answer}"));
                }
                Ok(_) => {}
                Err(offense) => problems.push(format!("{method}: {offense} on its control call")),
            }
        }
        return problems;
    }
    let b = (seeder.world)(context).await;
    if seeder.admin_owner.is_none()
        && let Some(role) = global_admin_role(context.pool(), &a.owner).await
    {
        problems.push(format!(
            "world owner holds admin or keeper: {method} ({role}) — state why in admin_owner"
        ));
        return problems;
    }
    let arms_a = (seeder.params)(&a);
    let arms_b = (seeder.params)(&b);
    if arms_a.len() != arms_b.len() {
        problems.push(format!(
            "{method}: the two worlds' params have different arms"
        ));
        return problems;
    }
    let mut nils: Vec<Vec<(&str, Value)>> = vec![Vec::new(); arms_a.len()];
    for field in masked {
        let arm = arms_a
            .iter()
            .position(|p| get_field(p, field.path).is_some());
        let Some(arm) = arm else {
            if find(seeder.unseeded, field.path).is_none() {
                problems.push(format!(
                    "masked field unseeded: {method}.{} — name it in the seeder's params or its unseeded table",
                    field.path
                ));
            }
            continue;
        };
        let key = format!("{method}.{}", field.path);
        let value_a = get_field(&arms_a[arm], field.path)
            .cloned()
            .unwrap_or_default();
        let Some(value_b) = get_field(&arms_b[arm], field.path).cloned() else {
            problems.push(format!(
                "masked field unseeded: {key} — name it in the seeder's params or its unseeded table"
            ));
            continue;
        };
        if value_a == value_b {
            problems.push(format!(
                "{key}: the two worlds name the same row — each world must seed its own"
            ));
            continue;
        }
        let nil = find(seeder.nil, field.path)
            .map(|nil| (*nil).to_owned())
            .or_else(|| value_a.as_str().and_then(nil_of));
        let Some(nil) = nil else {
            problems.push(format!(
                "no nil for {key}: its value has no nil of its shape — give the seeder's nil"
            ));
            continue;
        };
        if value_a.as_str() == Some(nil.as_str()) {
            problems.push(format!(
                "{key}: its nil is the owner's own value — give the seeder's nil"
            ));
            continue;
        }
        let foreign = to_answer(call(with_field(&arms_a[arm], field.path, value_b)).await);
        let nil_answer =
            to_answer(call(with_field(&arms_a[arm], field.path, Value::String(nil))).await);
        match (foreign, nil_answer) {
            (Err(offense), _) => problems.push(format!("{key}: {offense} on its foreign call")),
            (_, Err(offense)) => problems.push(format!("{key}: {offense} on its nil call")),
            (Ok(_), Ok(nil_answer)) if is_server_error(&nil_answer) => {
                problems.push(format!("{key}: a nil id answered {nil_answer}"));
            }
            (Ok(foreign), Ok(nil_answer)) if foreign != nil_answer => problems.push(format!(
                "{key} ({}): a foreign id answers differently from nil — a mask bug or contract drift\n  foreign: {foreign}\n  nil:     {nil_answer}",
                field.token
            )),
            (Ok(_), Ok(nil_answer)) => nils[arm].push((field.path, nil_answer)),
        }
    }
    if nils.iter().all(Vec::is_empty) && problems.is_empty() {
        let paths: Vec<&str> = masked.iter().map(|f| f.path).collect();
        problems.push(format!(
            "{method}: no masked field was named — the params name none of {}",
            paths.join(", ")
        ));
    }
    for (params, arm_nils) in arms_a.into_iter().zip(&nils) {
        match to_answer(call(params).await) {
            Err(offense) => problems.push(format!("{method}: {offense} on its control call")),
            Ok(control) if is_server_error(&control) => {
                problems.push(format!("{method}: control answered {control}"));
            }
            Ok(control) => {
                for (path, nil_answer) in arm_nils {
                    if control == *nil_answer {
                        problems.push(format!(
                            "{method}.{path}: the owner's own row answers as nil — the world doesn't plant what the params name\n  control: {control}"
                        ));
                    }
                }
            }
        }
    }
    problems
}

/// The tables a run clears after each method: those holding no row when it
/// began. A table that held one, a migration's or the caller's, is left alone.
///
/// Each method seeds worlds of its own, so no method reads an earlier one's,
/// and rows left behind slow every later query: pglet joins whole tables, so a
/// run's time would grow much faster than its methods. The rows go by table,
/// not by deleting the seeded accounts, since a consumer's foreign key to
/// `actor` may restrict, and a row naming no actor would stay.
struct ScratchTables(Vec<String>);

impl ScratchTables {
    /// The empty tables of `pool`'s schema.
    async fn read(pool: &Pool) -> Self {
        let client = pool.get().await.expect("pool.get");
        let tables = client
            .query(
                "SELECT table_name::text FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'
                 ORDER BY table_name",
                &[],
            )
            .await
            .expect("list the tables");
        let mut empty = Vec::new();
        for table in tables {
            let table: String = table.get(0);
            let held = client
                .query_opt(&format!("SELECT 1 FROM \"{table}\" LIMIT 1"), &[])
                .await
                .unwrap_or_else(|e| panic!("id seeding: read {table}: {e:?}"));
            if held.is_none() {
                empty.push(table);
            }
        }
        Self(empty)
    }

    /// Delete every row of the tables. One whose rows another table's still
    /// reference waits for a later pass; one referenced from a table left
    /// alone keeps its rows, which costs time and nothing else.
    async fn clear(&self, pool: &Pool) {
        let client = pool.get().await.expect("pool.get");
        let mut left: Vec<&str> = self.0.iter().map(String::as_str).collect();
        loop {
            let mut blocked = Vec::new();
            for &table in &left {
                match client
                    .execute(&format!("DELETE FROM \"{table}\""), &[])
                    .await
                {
                    Ok(_) => {}
                    // `ON DELETE RESTRICT` has a code of its own from PostgreSQL 18 on
                    Err(e)
                        if matches!(
                            e.code(),
                            Some(&SqlState::FOREIGN_KEY_VIOLATION | &SqlState::RESTRICT_VIOLATION)
                        ) =>
                    {
                        blocked.push(table);
                    }
                    Err(e) => panic!("id seeding: clear {table}: {e:?}"),
                }
            }
            if blocked.is_empty() || blocked.len() == left.len() {
                return;
            }
            left = blocked;
        }
    }
}

/// The runner: the coverage lines, then every seeded method's lines.
///
/// Builds the specs with `specs` over `backend`, as the pool census does,
/// and calls every seeded method in turn, as the module doc describes.
///
/// # Panics
///
/// As [`crate::check_pool_census`] on the backend's pool, and on a seeding
/// fault.
pub async fn check_id_seeding<F>(
    backend: &AppBackend,
    specs: F,
    options: &IdSeedingOptions<'_>,
) -> Vec<String>
where
    F: FnOnce(&AppBackend) -> Vec<ActionSpec>,
{
    let specs = specs(backend);
    let mut problems = check_id_seeding_coverage(&specs, options);
    let plan: Vec<(&'static str, IdSeeder, Vec<MaskedField>)> = mounted(&specs)
        .into_iter()
        .filter_map(|(method, spec)| {
            seeder_for(method, options).map(|seeder| {
                (
                    method,
                    seeder,
                    find_masked_id_fields(spec, options.overrides),
                )
            })
        })
        .collect();
    crate::pool_census::assert_census_pool(&backend.pool).await;
    let rig = CensusRig::new(backend, specs);
    let scratch = ScratchTables::read(&backend.pool).await;
    let seeded = AtomicUsize::new(0);
    let context = IdSeedingContext {
        backend,
        rig: &rig,
        seeded: &seeded,
    };
    for (method, seeder, masked) in plan {
        problems.extend(run_method(&rig, &context, method, seeder, &masked).await);
        // no detached write lands after the clear
        backend.background_writes().drain().await;
        if !crate::pool_census::settled(&backend.pool).await {
            problems.push(format!(
                "{method}: the pool hands out no client after its run — the methods after it didn't run"
            ));
            return problems;
        }
        scratch.clear(&backend.pool).await;
    }
    problems
}

/// Assert the runner over the specs `specs` builds over `backend`, listing
/// every problem.
///
/// `backend` is the pool census's: a pool of one client over a migrated
/// database (`crate::TestAppBackendOptions::pool_max_size`).
///
/// # Panics
///
/// With `id seeding failed:` and one line per problem; and as
/// [`check_id_seeding`].
pub async fn assert_id_seeding<F>(backend: &AppBackend, specs: F, options: &IdSeedingOptions<'_>)
where
    F: FnOnce(&AppBackend) -> Vec<ActionSpec>,
{
    let problems = check_id_seeding(backend, specs, options).await;
    assert!(
        problems.is_empty(),
        "id seeding failed:\n  {}",
        problems.join("\n  ")
    );
}

// -- the spine's seeders ------------------------------------------------------

fn rows<const N: usize>(entries: [(&'static str, String); N]) -> BTreeMap<&'static str, String> {
    entries.into_iter().collect()
}

fn text(value: &Value, pointer: &str) -> String {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("id seeding: no {pointer} in {value}"))
        .to_owned()
}

/// A fresh account and its own session id.
fn session_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let owner = ctx.account("seeded_session", &[]).await;
        let listed = ctx.call(&owner, "account_session_list", Value::Null).await;
        let session = listed["sessions"]
            .as_array()
            .and_then(|s| s.iter().find(|s| s["is_current"] == true))
            .expect("id seeding: the fresh account lists its current session");
        let session_id = text(session, "/id");
        IdSeededWorld {
            owner,
            rows: rows([("session_id", session_id)]),
        }
    })
}

/// A fresh account and an API token it created.
fn token_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let owner = ctx.account("seeded_token", &[]).await;
        let token = ctx
            .call(
                &owner,
                "account_token_create",
                json!({"name": "id seeding", "scope": {"kind": "full"}, "lifetime": {"kind": "eternal"}}),
            )
            .await;
        IdSeededWorld {
            owner,
            rows: rows([("token_id", text(&token, "/id"))]),
        }
    })
}

/// A fresh account, its own account id.
fn account_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let owner = ctx.account("seeded_account", &[]).await;
        let account_id = owner.account_id.to_string();
        IdSeededWorld {
            owner,
            rows: rows([("account_id", account_id)]),
        }
    })
}

/// A fresh account holding a pending `admin` offer from a fresh admin.
fn offer_recipient_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let grantor = ctx.account("seeded_grantor", &[ROLE_ADMIN]).await;
        let owner = ctx.account("seeded_recipient", &[]).await;
        let offered = ctx
            .call(
                &grantor,
                "role_grant_offer_create",
                json!({"to_account_id": owner.account_id, "role": ROLE_ADMIN}),
            )
            .await;
        IdSeededWorld {
            owner,
            rows: rows([("offer_id", text(&offered, "/offer/id"))]),
        }
    })
}

/// A fresh admin with a pending offer it made to a fresh account.
fn offer_grantor_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let owner = ctx.account("seeded_grantor", &[ROLE_ADMIN]).await;
        let recipient = ctx.account("seeded_recipient", &[]).await;
        let offered = ctx
            .call(
                &owner,
                "role_grant_offer_create",
                json!({"to_account_id": recipient.account_id, "role": ROLE_ADMIN}),
            )
            .await;
        IdSeededWorld {
            owner,
            rows: rows([("offer_id", text(&offered, "/offer/id"))]),
        }
    })
}

/// A fresh account owning a private root cell with a private child, the
/// child an item of the root and its `link` field, and a viewer grant on the
/// root to another fresh account's actor. Where the backend migrated the fact
/// tables, the child's data attaches a fact the owner holds, at
/// `rows.fact_ref`, which `cell_list` filters by.
///
/// Where the TS twin differs, it changes nothing tested: its grantee is the
/// keeper's actor and its offer grantor the keeper, and it gives the child a
/// `kind` the reference spines' gated create admits, which the spine's own
/// specs here don't mount.
fn cell_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let owner = ctx.account("seeded_cell_owner", &[]).await;
        let grantee = ctx.account("seeded_grantee", &[]).await;
        let root = ctx
            .call(&owner, "cell_create", json!({"data": {"seeded": "root"}}))
            .await;
        let root_id = text(&root, "/cell/id");
        let fact_ref = ctx.put_held_fact(&owner).await;
        let mut data = json!({"seeded": "child"});
        if let Some(fact_ref) = &fact_ref {
            data["attachment"] = json!(fact_ref);
        }
        let child = ctx
            .call(
                &owner,
                "cell_create",
                json!({"data": data, "parent_id": root_id}),
            )
            .await;
        let child_id = text(&child, "/cell/id");
        ctx.call(
            &owner,
            "cell_item_insert",
            json!({"parent_id": root_id, "child_id": child_id, "position": "a0"}),
        )
        .await;
        ctx.call(
            &owner,
            "cell_field_set",
            json!({"source_id": root_id, "name": "link", "target_id": child_id}),
        )
        .await;
        let grant = ctx
            .call(
                &owner,
                "cell_grant_create",
                json!({"cell_id": root_id, "level": "viewer", "principal": {"kind": "actor", "actor_id": grantee.actor_id}}),
            )
            .await;
        let actor_id = owner.actor_id.to_string();
        let mut rows = rows([
            ("root_id", root_id),
            ("child_root_id", text(&child, "/cell/root_id")),
            ("child_id", child_id),
            ("actor_id", actor_id),
            ("grantee_actor_id", grantee.actor_id.to_string()),
            ("grant_id", text(&grant, "/grant/id")),
        ]);
        if let Some(fact_ref) = fact_ref {
            rows.insert("fact_ref", fact_ref);
        }
        IdSeededWorld { owner, rows }
    })
}

/// [`cell_world`] plus an open proposal its owner authored on the child (the
/// owner is also the root's reviewer) and a decision on the child's create
/// review, both written direct: the spine's own specs mount no contribution
/// authorizer, so no write stages and no contribution is reviewable through
/// the verbs. The proposal is at `rows.proposal_id`.
fn cell_proposal_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let mut world = cell_world(ctx).await;
        let child_id: Uuid = world.row("child_id").parse().expect("child id");
        let root_id: Uuid = world.row("root_id").parse().expect("root id");
        let client = ctx.pool().get().await.expect("pool.get");
        let proposal_id: Uuid = client
            .query_one(
                "INSERT INTO cell_proposal (cell_id, root_id, created_by, base_revision, ops, state)
                 VALUES ($1, $2, $3, 0, '[]'::jsonb, 'open') RETURNING id",
                &[&child_id, &root_id, &world.owner.actor_id],
            )
            .await
            .expect("seed proposal")
            .get(0);
        client
            .execute(
                "INSERT INTO cell_review_decision (cell_id, decided_by, verdict, decided_revision)
                 VALUES ($1, $2, 'admit', 0)",
                &[&child_id, &world.owner.actor_id],
            )
            .await
            .expect("seed decision");
        world.rows.insert("proposal_id", proposal_id.to_string());
        world
    })
}

/// The role the `actor_search` world grants in its scope: `fuz_app`'s
/// `SPINE_PARTICIPANT_ROLE`. Written direct, so a consumer's registry needn't
/// hold it; a consumer whose `actor_search` reads only its own roles
/// replaces this seeder.
const SEEDED_SCOPE_ROLE: &str = "participant";

/// A fresh account and a fresh member, both granted a role in a fresh
/// `space` scope; the member's username starts `seeded_member_`.
fn actor_search_world<'c>(ctx: &'c IdSeedingContext<'c>) -> BoxFuture<'c, IdSeededWorld> {
    Box::pin(async move {
        let scope_id = Uuid::new_v4();
        let owner = ctx.account("seeded_owner", &[]).await;
        let member = ctx.account("seeded_member", &[]).await;
        for account in [&owner, &member] {
            crate::grant_scoped_role(
                ctx.pool(),
                account.actor_id,
                SEEDED_SCOPE_ROLE,
                "space",
                scope_id,
            )
            .await;
        }
        IdSeededWorld {
            rows: rows([
                ("scope_id", scope_id.to_string()),
                ("member_actor_id", member.actor_id.to_string()),
            ]),
            owner,
        }
    })
}

const CELL_LIST_REF_UNSEEDED: &str =
    "a fact ref needs a fact the owner holds, which a backend without the fact tables can't hold";

macro_rules! cell_seeder {
    ($params:expr) => {
        IdSeeder::new(cell_world, $params)
    };
}

/// The spine's seeders, inherited by every consumer: sessions, tokens, the
/// account, offers, cells and their relations and grants, and
/// `actor_search`. Twin of `fuz_app`'s `SPINE_ID_SEEDERS`.
pub const SPINE_ID_SEEDERS: &[(&str, IdSeeder)] = &[
    (
        "account_session_revoke",
        IdSeeder::new(session_world, |w| {
            vec![json!({"session_id": w.row("session_id")})]
        }),
    ),
    (
        "account_token_revoke",
        IdSeeder::new(token_world, |w| {
            vec![json!({"token_id": w.row("token_id")})]
        }),
    ),
    (
        "account_delete",
        IdSeeder::new(account_world, |w| {
            vec![json!({"account_id": w.row("account_id")})]
        }),
    ),
    (
        "role_grant_offer_list",
        IdSeeder::new(account_world, |w| {
            vec![json!({"account_id": w.row("account_id")})]
        }),
    ),
    (
        "role_grant_offer_history",
        IdSeeder::new(account_world, |w| {
            vec![json!({"account_id": w.row("account_id")})]
        }),
    ),
    (
        "role_grant_offer_accept",
        IdSeeder::new(offer_recipient_world, |w| {
            vec![json!({"offer_id": w.row("offer_id")})]
        }),
    ),
    (
        "role_grant_offer_decline",
        IdSeeder::new(offer_recipient_world, |w| {
            vec![json!({"offer_id": w.row("offer_id")})]
        }),
    ),
    (
        "role_grant_offer_retract",
        IdSeeder {
            admin_owner: Some(
                "the default offer predicate admits only a global admin as grantor; retract is keyed to the grantor's actor alone, with no admin reach",
            ),
            ..IdSeeder::new(offer_grantor_world, |w| {
                vec![json!({"offer_id": w.row("offer_id")})]
            })
        },
    ),
    (
        "cell_create",
        cell_seeder!(|w| vec![
            json!({"data": {"seeded": "created"}, "parent_id": w.row("root_id")})
        ]),
    ),
    (
        "cell_get",
        cell_seeder!(|w| vec![json!({"id": w.row("root_id")})]),
    ),
    (
        "cell_update",
        cell_seeder!(|w| vec![json!({"cell_id": w.row("root_id"), "data": {"seeded": "updated"}})]),
    ),
    (
        "cell_delete",
        cell_seeder!(|w| vec![json!({"cell_id": w.row("root_id")})]),
    ),
    (
        "cell_list",
        IdSeeder {
            unseeded: &[("ref", CELL_LIST_REF_UNSEEDED)],
            // one filter per arm: `cell_list` ANDs its filters
            ..cell_seeder!(|w| {
                let mut arms = vec![
                    json!({"ids": [w.row("child_id")]}),
                    json!({"created_by": w.row("actor_id")}),
                    json!({"root_id": w.row("child_root_id")}),
                ];
                if let Some(fact_ref) = w.rows.get("fact_ref") {
                    arms.push(json!({"ref": fact_ref}));
                }
                arms
            })
        },
    ),
    (
        "cell_clone",
        cell_seeder!(|w| vec![json!({"source_id": w.row("root_id")})]),
    ),
    (
        "cell_review",
        cell_seeder!(|w| vec![
            json!({"cell_id": w.row("child_id"), "verdict": "admit", "expected_revision": 0})
        ]),
    ),
    (
        "cell_policy_set",
        cell_seeder!(|w| vec![json!({"cell_id": w.row("root_id"), "policy": null})]),
    ),
    (
        "cell_grant_create",
        cell_seeder!(|w| vec![
            json!({"cell_id": w.row("root_id"), "level": "editor", "principal": {"kind": "actor", "actor_id": w.row("grantee_actor_id")}})
        ]),
    ),
    (
        "cell_grant_revoke",
        cell_seeder!(|w| vec![json!({"grant_id": w.row("grant_id")})]),
    ),
    (
        "cell_grant_list",
        cell_seeder!(|w| vec![json!({"cell_id": w.row("root_id")})]),
    ),
    (
        "cell_proposal_list",
        IdSeeder::new(cell_proposal_world, |w| {
            vec![
                json!({"cell_id": w.row("child_id")}),
                json!({"root_id": w.row("root_id")}),
            ]
        }),
    ),
    (
        "cell_proposal_withdraw",
        IdSeeder::new(cell_proposal_world, |w| {
            vec![json!({"proposal_id": w.row("proposal_id")})]
        }),
    ),
    (
        "cell_proposal_review",
        IdSeeder::new(cell_proposal_world, |w| {
            vec![
                json!({"proposal_id": w.row("proposal_id"), "verdict": "reject", "expected_revision": 0}),
            ]
        }),
    ),
    (
        "cell_review_list",
        IdSeeder::new(cell_proposal_world, |w| {
            vec![json!({"cell_id": w.row("child_id")})]
        }),
    ),
    (
        "cell_audit_list",
        cell_seeder!(|w| vec![json!({"cell_id": w.row("root_id")})]),
    ),
    (
        "cell_field_set",
        cell_seeder!(|w| vec![
            json!({"source_id": w.row("root_id"), "name": "other", "target_id": w.row("child_id")})
        ]),
    ),
    (
        "cell_field_delete",
        cell_seeder!(|w| vec![json!({"source_id": w.row("root_id"), "name": "link"})]),
    ),
    (
        "cell_field_list",
        cell_seeder!(|w| vec![
            json!({"source_id": w.row("root_id")}),
            json!({"target_id": w.row("child_id")})
        ]),
    ),
    (
        "cell_item_insert",
        cell_seeder!(|w| vec![
            json!({"parent_id": w.row("root_id"), "child_id": w.row("child_id"), "position": "a1"})
        ]),
    ),
    (
        "cell_item_move",
        cell_seeder!(|w| vec![
            json!({"parent_id": w.row("root_id"), "position": "a0", "new_position": "a2"})
        ]),
    ),
    (
        "cell_item_delete",
        cell_seeder!(|w| vec![json!({"parent_id": w.row("root_id"), "position": "a0"})]),
    ),
    (
        "cell_item_list",
        cell_seeder!(|w| vec![
            json!({"parent_id": w.row("root_id")}),
            json!({"child_id": w.row("child_id")})
        ]),
    ),
    (
        "actor_search",
        IdSeeder::new(actor_search_world, |w| {
            vec![json!({"query": "seeded_member_", "scope_ids": [w.row("scope_id")]})]
        }),
    ),
];

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fuz_actions::ActionSpec;
    use fuz_auth::{AuthSpec, CredentialGate, IdAccess};
    use fuz_http::InputShape;
    use serde_json::{Value, json};

    use super::{
        IdSeeder, IdSeedingOptions, SPINE_ID_SEEDERS, ScratchTables, check_id_seeding_coverage,
        get_field, nil_of, with_field,
    };

    fn spec(method: &'static str, id_access: fuz_auth::IdAccessDecls) -> ActionSpec {
        ActionSpec::read_only(
            method,
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            Arc::new(|_params, _ctx| Box::pin(async { Ok(Value::Null) })),
        )
        .with_id_access(id_access)
    }

    fn seeder() -> IdSeeder {
        SPINE_ID_SEEDERS[0].1
    }

    fn masked() -> ActionSpec {
        spec("masked", &[("cell_id", IdAccess::View)])
    }

    #[test]
    fn nils_follow_the_value_shape() {
        assert_eq!(
            nil_of("8eea6779-9431-4166-ac11-c7e76ec8cc8c").unwrap(),
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(nil_of("tok_abcDEF123").unwrap(), "tok_000000000");
        let hash = "a".repeat(64);
        assert_eq!(
            nil_of(&format!("blake3:{hash}")).unwrap(),
            format!("blake3:{}", "0".repeat(64))
        );
        assert_eq!(nil_of("room"), None);
    }

    #[test]
    fn paths_read_and_write_arrays_and_nesting() {
        let params = json!({"a": "x", "principal": {"actor_id": "p"}, "ids": ["1", "2"]});
        assert_eq!(get_field(&params, "principal.actor_id"), Some(&json!("p")));
        assert_eq!(get_field(&params, "ids[]"), Some(&json!("1")));
        assert_eq!(get_field(&params, "missing"), None);
        assert_eq!(
            with_field(&params, "ids[]", json!("n"))["ids"],
            json!(["n"])
        );
        assert_eq!(params["ids"], json!(["1", "2"]));
    }

    #[test]
    fn bound_follows_its_target() {
        let s = spec(
            "m",
            &[
                ("scope", IdAccess::Manage),
                ("in_scope", IdAccess::Bound { to: "scope" }),
                ("who", IdAccess::Target),
                ("whose", IdAccess::Bound { to: "who" }),
            ],
        );
        let paths: Vec<&str> = super::find_masked_id_fields(&s, &[])
            .iter()
            .map(|f| f.path)
            .collect();
        assert_eq!(paths, ["in_scope", "scope"]);
    }

    #[test]
    fn a_masked_method_needs_a_seeder_or_a_skip() {
        assert_eq!(
            check_id_seeding_coverage(&[masked()], &IdSeedingOptions::default()),
            [
                "no id seeder: masked (cell_id) — add an id seeder or an id_seeding_skips entry with its reason"
            ]
        );
        let seeders = [("masked", seeder())];
        let options = IdSeedingOptions {
            seeders: &seeders,
            ..IdSeedingOptions::default()
        };
        assert!(check_id_seeding_coverage(&[masked()], &options).is_empty());
    }

    #[test]
    fn an_inherited_key_is_replaced_only_with_a_reason() {
        let run = |replaces: Option<&'static str>, method: &'static str| {
            let seeders = [(
                method,
                IdSeeder {
                    replaces_inherited: replaces,
                    ..seeder()
                },
            )];
            let options = IdSeedingOptions {
                seeders: &seeders,
                ..IdSeedingOptions::default()
            };
            check_id_seeding_coverage(&[spec(method, &[("id", IdAccess::View)])], &options)
        };
        assert!(run(Some("a world of its own"), "cell_get").is_empty());
        assert_eq!(
            run(Some(" "), "cell_get"),
            ["replaces_inherited without a reason: cell_get"]
        );
        assert_eq!(
            run(Some("why"), "masked"),
            ["stale replaces_inherited: masked — the spine seeds no masked"]
        );
    }

    #[test]
    fn a_table_names_each_key_once() {
        let seeders = [("masked", seeder()), ("masked", seeder())];
        let options = IdSeedingOptions {
            seeders: &seeders,
            ..IdSeedingOptions::default()
        };
        assert_eq!(
            check_id_seeding_coverage(&[masked()], &options),
            ["duplicate id seeder: masked — name it once"]
        );
    }

    #[test]
    fn table_and_stale_lines_match_the_twin() {
        let seeders = [
            (
                "masked",
                IdSeeder {
                    admin_owner: Some(" "),
                    unseeded: &[("cell_id", ""), ("other_id", "why")],
                    nil: &[("gone_id", "")],
                    ..seeder()
                },
            ),
            ("gone", seeder()),
            ("cell_get", seeder()),
        ];
        let skips = [("masked", ""), ("absent", "why")];
        let options = IdSeedingOptions {
            seeders: &seeders,
            skips: &skips,
            overrides: &[],
        };
        assert_eq!(
            check_id_seeding_coverage(&[masked()], &options),
            [
                "id seeding skip without a reason: masked",
                "id seeding skip beside a seeder: masked",
                "id seeder already inherited: cell_get — the spine seeds it; pass only your own, or replaces_inherited with its reason",
                "admin_owner without a reason: masked",
                "unseeded without a reason: masked.cell_id",
                "stale nil entry: masked.gone_id — masked has no masked id field gone_id",
                "stale unseeded entry: masked.other_id — masked has no masked id field other_id",
                "stale id seeder: gone — no such method is mounted",
                "stale id seeder: cell_get — no such method is mounted",
                "stale id seeding skip: absent — no such method is mounted",
            ]
        );
    }

    /// The clear empties the tables that held nothing at the read, whatever
    /// order their restricting foreign keys need, and keeps every row of one
    /// that did, with what such a row references.
    #[tokio::test]
    async fn the_clear_keeps_tables_that_held_rows() {
        let db = crate::fresh_test_db(crate::TestingDbOptions {
            suite: "fuz_testing",
            migrations: &[],
            setup_sql: Some(
                "CREATE TABLE a_parent (id int PRIMARY KEY);
                 CREATE TABLE b_child (id int PRIMARY KEY, parent_id int REFERENCES a_parent (id) ON DELETE RESTRICT);
                 CREATE TABLE c_pinned (id int PRIMARY KEY);
                 CREATE TABLE kept (id int PRIMARY KEY, pinned_id int REFERENCES c_pinned (id));
                 INSERT INTO kept VALUES (1, NULL);",
            ),
            engine: crate::TestEngine::Any,
        })
        .await;
        let scratch = ScratchTables::read(&db).await;
        assert_eq!(scratch.0, ["a_parent", "b_child", "c_pinned"]);
        let client = db.get().await.unwrap();
        client
            .batch_execute(
                "INSERT INTO a_parent VALUES (1);
                 INSERT INTO b_child VALUES (1, 1);
                 INSERT INTO c_pinned VALUES (1);
                 INSERT INTO kept VALUES (2, 1);",
            )
            .await
            .unwrap();
        scratch.clear(&db).await;
        for (table, rows) in [
            ("a_parent", 0),
            ("b_child", 0),
            ("c_pinned", 1),
            ("kept", 2),
        ] {
            let count: i64 = client
                .query_one(&format!("SELECT count(*) FROM {table}"), &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, rows, "{table}");
        }
    }
}
