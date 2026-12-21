//! Queries against the `auth_session` table, plus the one composite every
//! session-creation site goes through ([`create_capped_session`]).
//!
//! Server-side sessions: blake3 hash of the random token is the primary
//! key (`id`), the raw token never touches the DB. Mirrors `fuz_app`'s
//! `session_queries.ts`, whose `create_capped_session` is this composite's
//! twin — neither touches a response; each creation site does its own thing
//! with the returned token.

use serde::Serialize;

use crate::credential_deadline::{EXPIRES_IN_MS_SQL, remaining_from_db_ms};
use crate::hash::hash_session_token;
use crate::session_cookie::{SESSION_AGE_MAX, generate_session_token};
use crate::session_schema::{AuthSessionRow, SessionListRow};
use fuz_db::list_page::{
    ListPage, ListPageIdKind, ListPagePosition, ListPageQueryError, list_page_after_sql,
    list_page_micros_sql, list_page_order_sql, to_list_page,
};

use crate::account_schema::ADMIN_SESSION_LIST_CURSOR_GRAMMAR;
use fuz_db::{col, iso8601_timestamp_expr, qualify_columns};

/// The `auth_session` table's columns.
///
/// Twin of `fuz_app`'s `AUTH_SESSION_COLUMNS` (same names, same order). The
/// PG-gated `columns` integration test asserts this names every live
/// column.
pub const AUTH_SESSION_COLUMNS: [&str; 4] = ["id", "account_id", "created_at", "expires_at"];

/// The [`AdminSession`] projection — [`AUTH_SESSION_COLUMNS`] qualified by
/// `alias` with the timestamps as ISO-8601 wire strings; the admin listing
/// appends the joined `username` after it. Decoded positionally by
/// [`decode_admin_session_row`].
fn auth_session_columns(alias: &str) -> String {
    qualify_columns(
        &AUTH_SESSION_COLUMNS,
        alias,
        iso8601_timestamp_expr(&AUTH_SESSION_COLUMNS, &["created_at", "expires_at"], alias),
    )
}

/// Decode [`auth_session_columns`] + the trailing joined `username`
/// positionally.
fn decode_admin_session_row(row: &tokio_postgres::Row) -> AdminSession {
    AdminSession {
        id: row.get(col!(AUTH_SESSION_COLUMNS, "id")),
        account_id: row.get(col!(AUTH_SESSION_COLUMNS, "account_id")),
        created_at: row.get(col!(AUTH_SESSION_COLUMNS, "created_at")),
        expires_at: row.get(col!(AUTH_SESSION_COLUMNS, "expires_at")),
        username: row.get(AUTH_SESSION_COLUMNS.len()),
    }
}

/// The [`SessionListRow`] column list — [`AUTH_SESSION_COLUMNS`] minus
/// `account_id` (the caller scopes by it). A literal so
/// [`decode_session_list_row`] can `col!` into it; the unit test pins it to
/// the `omit_columns` derivation.
const SESSION_LIST_COLUMNS: [&str; 3] = ["id", "created_at", "expires_at"];

/// The [`SessionListRow`] projection ([`SESSION_LIST_COLUMNS`]), timestamps
/// as ISO-8601 wire strings.
fn session_list_columns() -> String {
    qualify_columns(
        &SESSION_LIST_COLUMNS,
        "auth_session",
        iso8601_timestamp_expr(
            &SESSION_LIST_COLUMNS,
            &["created_at", "expires_at"],
            "auth_session",
        ),
    )
}

/// Decode the [`session_list_columns`] projection positionally.
fn decode_session_list_row(row: &tokio_postgres::Row) -> SessionListRow {
    SessionListRow {
        id: row.get(col!(SESSION_LIST_COLUMNS, "id")),
        created_at: row.get(col!(SESSION_LIST_COLUMNS, "created_at")),
        expires_at: row.get(col!(SESSION_LIST_COLUMNS, "expires_at")),
    }
}

/// Per-account concurrent-session cap enforced at every session-creation
/// site. Matches `fuz_app`'s `DEFAULT_MAX_SESSIONS`.
///
/// A `const`, not a field on `AccountRouteState`, for the same reason
/// [`crate::account_action_specs::DEFAULT_MAX_TOKENS`] is one: the struct has
/// no `Default`, so a new field is a breaking change across every exhaustive
/// literal in every consumer workspace, and no consumer overrides the TS
/// twin's value. The TS side keeps the knob (`max_sessions`, `null` =
/// unlimited) because its option struct is partial; both spines ship 5, so
/// the observable behavior converges. Retuning is a one-line edit here plus
/// the TS default.
///
/// 5 is adopted from the TS twin rather than re-derived: it already carries a
/// test matrix and doc claims, and it clears the multi-device stressor that
/// motivated the number (phone + laptop + shared desktop + spare, with room
/// for a second browser profile). Sessions are browser-grain — CLI and
/// machine clients authenticate with API tokens, which have their own
/// [`DEFAULT_MAX_TOKENS`](crate::account_action_specs::DEFAULT_MAX_TOKENS)
/// cap of 10 — so nothing programmatic churns against this bound.
pub const DEFAULT_MAX_SESSIONS: i64 = 5;

/// Wire-shape admin-facing session row — mirrors TS `AdminSessionJson`.
///
/// `AuthSessionJson`'s row fields (`{id, account_id, created_at,
/// expires_at}`, without `is_current`) plus the joined-in `username` so the
/// admin UI can label rows without a follow-up `account_lookup`. `id` is
/// the blake3 hash (`TEXT PRIMARY KEY`), not a UUID — matches TS
/// `AuthSessionJson.id`, a `SessionId` (a branded `Blake3Hash`, 64 lowercase
/// hex digits).
#[derive(Debug, Clone, Serialize)]
pub struct AdminSession {
    pub id: String,
    pub account_id: uuid::Uuid,
    pub created_at: String,
    pub expires_at: String,
    pub username: String,
}

/// Whether the session that authorized a credential mint still lives, read in
/// the mint's transaction after
/// [`query_account_lock_live`](crate::account_queries::query_account_lock_live).
///
/// The session was resolved before the transaction, so a password change can
/// commit in between and revoke it. The account lock orders the two — the
/// change writes the account row before it revokes — so this read either sees
/// the change's revoke (it committed before the lock was granted) or runs
/// ahead of it (the change then waits on the lock, and its revoke takes what
/// the mint wrote). The row is not locked: a plain revoke of one session
/// touches no account row, and a token minted just before a logout outlives
/// it anyway, so ordering against one buys nothing. Twin of `fuz_app`'s
/// `query_session_is_live`.
///
/// Returns `true` when the session exists, belongs to the account, and has
/// not expired.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_is_live(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    session_hash: &str,
    account_id: &uuid::Uuid,
) -> Result<bool, tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT id FROM auth_session WHERE id = $1 AND account_id = $2 AND expires_at > NOW()",
            &[&session_hash, account_id],
        )
        .await?;
    Ok(row.is_some())
}

/// The password hash of the account a live session belongs to — the hash a
/// password change verifies `current_password` against.
///
/// The change's credential was resolved before this read, so a change, a
/// delete or a purge can commit in between. Each revokes the account's
/// sessions in the transaction of its write, so while the session lives, the
/// stored hash is the one the session was resolved under; once it is gone,
/// the credential died mid-request and there is no hash to verify. Bound to
/// the session in one statement, the read answers one or the other, never a
/// later change's hash beside a dead session. The read is no lock: a session
/// that dies after it is caught by the change's transaction, which takes the
/// account row and then reads the session again ([`query_session_is_live`]).
/// No tombstone filter: a delete revokes the sessions, and the change's
/// transaction refuses a tombstone itself. Twin of `fuz_app`'s
/// `query_session_live_password_hash`.
///
/// Returns the account's password hash, or `None` when the session is no
/// longer live.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_live_password_hash(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    session_hash: &str,
    account_id: &uuid::Uuid,
) -> Result<Option<String>, tokio_postgres::Error> {
    let row = client
        .query_opt(
            "SELECT a.password_hash FROM auth_session s JOIN account a ON a.id = s.account_id
             WHERE s.id = $1 AND s.account_id = $2 AND s.expires_at > NOW()",
            &[&session_hash, account_id],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

/// Look up a valid (non-expired) session by its token hash, with how long it
/// has left.
///
/// The remaining lifetime is read in the same statement that checks the
/// expiry, on the database clock ([`crate::ResolvedAuth::credential_deadline`]), so it
/// agrees with the check whatever the server's clock says.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_get_valid(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    token_hash: &str,
) -> Result<Option<AuthSessionRow>, tokio_postgres::Error> {
    let sql = format!(
        "SELECT account_id, {EXPIRES_IN_MS_SQL} FROM auth_session WHERE id = $1 AND expires_at > NOW()"
    );
    let row = client.query_opt(&sql, &[&token_hash]).await?;

    Ok(row.map(|r| AuthSessionRow {
        account_id: r.get(0),
        expires_in: remaining_from_db_ms(r.get(1)),
    }))
}

/// A session minted by [`create_capped_session`]: the raw token for the
/// caller's cookie, and the sessions the cap evicted to make room for it.
///
/// `Debug` redacts the raw token; the evicted ids are hashes and stay visible.
#[must_use = "the evicted sessions' live connections must be closed — see `CappedSession::evicted`"]
pub struct CappedSession {
    /// The raw session token — never stored; its blake3 hash is the row id.
    pub token: String,
    /// The ids (token hashes) of the sessions the cap evicted, as
    /// [`query_session_enforce_limit`] returned them — the keys
    /// [`ConnectionCloseTarget::Session`] closes by. Deleting the
    /// rows does not end the connections they opened: a WebSocket keeps the
    /// authority it resolved at upgrade and an SSE stream never rechecks, so
    /// the caller closes each one once the transaction has committed.
    ///
    /// [`ConnectionCloseTarget::Session`]: crate::ConnectionCloseTarget::Session
    pub evicted: Vec<String>,
}

impl std::fmt::Debug for CappedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CappedSession")
            .field("token", &"<redacted>")
            .field("evicted", &self.evicted)
            .finish()
    }
}

impl CappedSession {
    /// The token of a session minted for an account created in the same
    /// transaction or call — bootstrap, signup, and `_testing_reset`'s seed.
    ///
    /// The cap eviction is structurally a no-op there: the account was just
    /// minted, so this is its only session, and there is no evicted session
    /// whose connections need closing (hence no `ConnectionCloser` at those
    /// sites). Debug builds assert it.
    #[must_use]
    pub fn into_token_for_new_account(self) -> String {
        debug_assert!(
            self.evicted.is_empty(),
            "a session for an account minted in this transaction or call evicted {:?}",
            self.evicted
        );
        self.token
    }
}

/// Mint a session for `account_id` under the per-account cap, returning the
/// raw token for the caller to put in a cookie and the sessions the cap
/// evicted.
///
/// The **only** way production code creates a session — login, bootstrap,
/// signup, and `_testing_reset`'s seed route through here, and the raw INSERT
/// it wraps is module-private. `fuz_testing`'s `mint_session_cookie` and
/// `_testing_mint_session` insert directly, uncapped, on purpose. It exists
/// because the pair it performs must not come apart: an INSERT without the
/// eviction is the missing cap, not a smaller version of it, and a hand-written
/// copy of the pair at each creation site is one chance per site to write the
/// first and forget the second.
///
/// Runs in whatever transaction the caller has open — and the caller **must**
/// have one, since the pair is only atomic inside it. See
/// [`query_session_enforce_limit`] for what that buys and what it doesn't.
/// After that transaction commits, the caller closes the live connections of
/// every [`CappedSession::evicted`] session (login does, through its
/// `ConnectionCloser`); a site that mints for an account created in the same
/// transaction can evict nothing, since no other session can reference it.
///
/// A caller minting for an existing account first takes its row lock in the
/// same transaction ([`query_account_lock_verified`]) and refuses on `false`:
/// a password change or a delete in flight is ordered against the mint, and
/// the account's mints take turns, which the cap counts on
/// ([`query_session_enforce_limit`]). A site minting for an account created
/// in its own transaction needs none.
///
/// [`query_account_lock_verified`]: crate::account_queries::query_account_lock_verified
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn create_capped_session(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: &uuid::Uuid,
) -> Result<CappedSession, tokio_postgres::Error> {
    let token = generate_session_token();
    let token_hash = hash_session_token(&token);
    query_create_session(client, token_hash.as_str(), account_id).await?;
    let evicted = query_session_enforce_limit(
        client,
        account_id,
        token_hash.as_str(),
        DEFAULT_MAX_SESSIONS,
    )
    .await?;
    Ok(CappedSession { token, evicted })
}

// the literal in `query_create_session` is the cookie's lifetime
const _: () = assert!(
    SESSION_AGE_MAX == 2_592_000,
    "update the session insert's interval"
);

/// Create a new auth session, expiring [`SESSION_AGE_MAX`] seconds after the
/// database's `NOW()`. Elapsed seconds, not `'30 days'`: a day interval is
/// calendar time in the session's time zone, so a session crossing a DST
/// change would live an hour more or less. Twin of `fuz_app`'s
/// `query_create_session` (`AUTH_SESSION_LIFETIME_SQL`), same statement.
///
/// **Private on purpose** — the raw INSERT without the cap is the defect
/// [`create_capped_session`] exists to prevent, so it isn't reachable from
/// outside this module and no production path creates a session that skips
/// the eviction. Make it `pub` again only alongside a caller that has a stated
/// reason to want an uncapped session.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
async fn query_create_session(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    token_hash: &str,
    account_id: &uuid::Uuid,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute(
            "INSERT INTO auth_session (id, account_id, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '2592000 seconds')",
            &[&token_hash, account_id],
        )
        .await?;
    Ok(())
}

/// Evict the oldest sessions past `max_sessions` for an account, never the
/// one just minted.
///
/// `keep_id` is the minted session (its token hash), excluded from the
/// eviction candidates: the cap keeps it and the newest `max_sessions - 1`
/// others. A `max_sessions` below 1 keeps `keep_id` alone.
///
/// Returns the evicted sessions' ids — the token hashes their live connections
/// are registered under, so the caller can close them once the transaction
/// commits (see [`CappedSession::evicted`]). Mirrors `fuz_app`'s
/// `query_session_enforce_limit` (whose `DELETE … RETURNING id` it shares),
/// and is the session twin of [`query_api_token_enforce_limit`].
///
/// Among the others, ordering is `created_at DESC, id DESC`. The `id` leg is
/// a **stability** tie-breaker, not a recency one: `created_at` defaults to
/// `NOW()`, which is the *transaction* timestamp, so two sessions born in one
/// transaction — or in two transactions that started in the same microsecond
/// — tie, and an untied `OFFSET` may keep a different set on two evaluations
/// of the same rows. `id` is the blake3 token hash, so the tie-break is
/// arbitrary but deterministic. Neither the ordering nor the account lock
/// makes the row just inserted a survivor: a login whose transaction began
/// before another's but took the account lock after it carries the older
/// timestamp. The `keep_id` exclusion does.
///
/// Expired-but-unreaped rows count toward the cap (the predicate is
/// `account_id` alone), matching the TS twin.
///
/// The victims are locked in id order before the delete (`ORDER BY id FOR
/// UPDATE`), as every multi-row delete of `auth_session` rows locks them: a
/// revoke-all or the expiry sweep reaching the same rows waits on the
/// eviction, or the eviction on it, instead of the two deadlocking in
/// whatever orders their plans walk ([`query_session_revoke_all_for_account`]).
///
/// # Race safety
///
/// Caller must wrap this and the preceding INSERT in one transaction. **A
/// transaction is necessary but not sufficient.** It makes one creator's
/// INSERT + evict pair atomic; it does not serialize concurrent creators.
/// Under Read Committed two transactions cannot see each other's uncommitted
/// session row, so each computes its `OFFSET` against a stale count, each
/// preserves its own row, and both commit above `max_sessions` — and their
/// two `DELETE`s lock the same old rows in orders the plan picks, so they can
/// deadlock. A creator for an existing account first takes its account row
/// `FOR NO KEY UPDATE`
/// ([`query_account_lock_verified`](crate::account_queries::query_account_lock_verified)),
/// which makes the creators of one account take turns, each counting the rows
/// the one before committed. A creator for an account its own transaction
/// just made needs none — no other can reach the account.
///
/// [`query_api_token_enforce_limit`]: crate::api_token_queries::query_api_token_enforce_limit
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_enforce_limit(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: &uuid::Uuid,
    keep_id: &str,
    max_sessions: i64,
) -> Result<Vec<String>, tokio_postgres::Error> {
    // the others kept beside `keep_id`
    let kept_others = max_sessions.saturating_sub(1).max(0);
    let rows = client
        .query(
            "DELETE FROM auth_session
             WHERE id IN (
               SELECT id FROM auth_session
               WHERE id IN (
                 SELECT id FROM auth_session
                 WHERE account_id = $1 AND id <> $2
                 ORDER BY created_at DESC, id DESC
                 OFFSET $3
               )
               ORDER BY id
               FOR UPDATE
             )
             RETURNING id",
            &[account_id, &keep_id, &kept_others],
        )
        .await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

/// Delete a session by token hash.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_revoke_by_hash_unscoped(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    token_hash: &str,
) -> Result<(), tokio_postgres::Error> {
    client
        .execute("DELETE FROM auth_session WHERE id = $1", &[&token_hash])
        .await?;
    Ok(())
}

/// Delete a session by token hash, scoped to an account.
///
/// Returns `true` when a row was deleted (IDOR guard: ID-bearing
/// requests for someone else's session see `false` rather than a leak).
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_revoke_for_account(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    token_hash: &str,
    account_id: &uuid::Uuid,
) -> Result<bool, tokio_postgres::Error> {
    let count = client
        .execute(
            "DELETE FROM auth_session WHERE id = $1 AND account_id = $2",
            &[&token_hash, account_id],
        )
        .await?;
    Ok(count > 0)
}

/// Delete every expired session, returning the ids (token hashes) of the rows
/// it deleted. Mirrors TS `query_session_cleanup_expired`.
///
/// The ids are the keys [`ConnectionCloseTarget::Session`] closes
/// by. A row past `expires_at` already fails [`query_session_get_valid`], but
/// deleting it does not end the connections it opened: a WebSocket keeps the
/// authority it resolved at upgrade and an SSE stream never rechecks. The row
/// was also the only per-session handle on those connections —
/// `account_session_revoke` closes only for a row it deleted — so the caller
/// closes each returned session's connections once the delete has committed.
/// [`crate::auth_cleanup::cleanup_expired_sessions`] is that caller; reach for
/// it rather than this query.
///
/// One statement, so the returned ids are exactly the rows this call removed:
/// a concurrent pass gets a disjoint set. Run it in a transaction, as the
/// caller above does, so the ids are read before the delete commits — on an
/// autocommit client a connection lost on the response leaves the rows
/// deleted and their ids unread. Served by
/// `idx_auth_session_expires`. The rows are locked in id order before the
/// delete, as every multi-row delete of `auth_session` rows locks them
/// ([`query_session_revoke_all_for_account`]).
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
///
/// [`ConnectionCloseTarget::Session`]: crate::ConnectionCloseTarget::Session
pub async fn query_session_cleanup_expired(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
) -> Result<Vec<String>, tokio_postgres::Error> {
    let rows = client
        .query(
            "DELETE FROM auth_session
             WHERE id IN (SELECT id FROM auth_session WHERE expires_at <= NOW() ORDER BY id FOR UPDATE)
             RETURNING id",
            &[],
        )
        .await?;
    Ok(rows.iter().map(|r| r.get(0)).collect())
}

/// Delete all sessions for an account, returning the deletion count.
///
/// Locks its rows in id order before it deletes them (`ORDER BY id FOR
/// UPDATE`), as every multi-row delete of `auth_session` rows does — the
/// cap's eviction, the expiry sweep, the revoke-all — so two of them reaching
/// the same rows wait one on the other instead of deadlocking in the opposite
/// orders their plans would otherwise walk. Twin of `fuz_app`'s
/// `query_session_revoke_all_for_account`.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_revoke_all_for_account(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: &uuid::Uuid,
) -> Result<u64, tokio_postgres::Error> {
    client
        .execute(
            "DELETE FROM auth_session
             WHERE id IN (SELECT id FROM auth_session WHERE account_id = $1 ORDER BY id FOR UPDATE)",
            &[account_id],
        )
        .await
}

/// A page of the active sessions across all accounts, usernames joined in.
///
/// Newest first (`fuz_db::list_page`, the id a session's token digest),
/// `limit` at most, after `after` when given. Mirrors `fuz_app`'s
/// `query_session_list_all_active`.
///
/// Only live sessions are listed: the `expires_at` filter stays in the
/// `WHERE` beside the page predicate, so a cursor names a position only.
/// Cross-account read — auth is enforced upstream via `roles: [ROLE_ADMIN]`
/// on the action spec.
///
/// # Errors
///
/// [`ListPageQueryError::Postgres`] from the underlying client, or
/// [`ListPageQueryError::OutOfRange`] when the next page's row has a
/// `created_at` no cursor can carry.
pub async fn query_session_list_all_active(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    limit: i64,
    after: Option<&ListPagePosition>,
) -> Result<ListPage<AdminSession>, ListPageQueryError> {
    let sql = format!(
        "SELECT {columns}, a.username, {micros}
         FROM auth_session s
         JOIN account a ON a.id = s.account_id
         WHERE s.expires_at > NOW(){filter}
         ORDER BY {order}
         LIMIT $1",
        columns = auth_session_columns("s"),
        micros = list_page_micros_sql("s"),
        filter = if after.is_some() {
            format!(
                " AND {}",
                list_page_after_sql("s", 2, 3, ListPageIdKind::Hash)
            )
        } else {
            String::new()
        },
        order = list_page_order_sql("s"),
    );
    let fetch = limit.saturating_add(1);
    let rows = match after {
        Some(after) => {
            client
                .query(sql.as_str(), &[&fetch, &after.micros, &after.id])
                .await?
        }
        None => client.query(sql.as_str(), &[&fetch]).await?,
    };
    let rows = rows
        .iter()
        .map(|row| {
            let session = decode_admin_session_row(row);
            let position = ListPagePosition {
                micros: row.get(AUTH_SESSION_COLUMNS.len() + 1),
                id: session.id.clone(),
            };
            (session, position)
        })
        .collect();
    Ok(to_list_page(
        rows,
        usize::try_from(limit).unwrap_or(0),
        ADMIN_SESSION_LIST_CURSOR_GRAMMAR.tags[0],
    )?)
}

/// List sessions for an account (for `account_session_list`).
///
/// Ordered by `created_at DESC` with a 50-row cap, matching
/// `fuz_app`'s `query_session_list_for_account`.
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_session_list_for_account(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account_id: &uuid::Uuid,
) -> Result<Vec<SessionListRow>, tokio_postgres::Error> {
    let sql = format!(
        "SELECT {columns}
         FROM auth_session
         WHERE account_id = $1
         ORDER BY created_at DESC, id DESC
         LIMIT 50",
        columns = session_list_columns(),
    );
    let rows = client.query(&sql, &[account_id]).await?;
    Ok(rows.iter().map(decode_session_list_row).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_db::omit_columns;

    #[test]
    fn session_list_columns_pin_to_the_derivation() {
        assert_eq!(
            SESSION_LIST_COLUMNS.to_vec(),
            omit_columns(&AUTH_SESSION_COLUMNS, &["account_id"])
        );
    }

    #[test]
    fn capped_session_debug_redacts_the_token() {
        let secret = "raw-session-token-Vb8nQ3";
        let session = CappedSession {
            token: secret.to_owned(),
            evicted: vec!["evicted-hash".to_owned()],
        };
        let rendered = format!("{session:?}");
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("evicted-hash"), "{rendered}");
    }
}
