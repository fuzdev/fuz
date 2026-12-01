//! Prefix-based actor search.
//!
//! Sibling to
//! `actor_queries::query_actors_by_ids` — that resolves a batch of ids to
//! labels; this resolves a partial name to candidate actors, same row shape
//! ([`ActorLookupRow`]). Mirrors `fuz_app`'s `auth/actor_search_queries.ts`.
//!
//! Case-insensitive LIKE-prefix on `actor.name`. LIKE wildcards (`%`, `_`,
//! `\`) in the query are escaped at this layer so the prefix-only contract
//! holds — an unescaped `%xyz` would widen to full-LIKE and defeat the
//! per-call cap as a binding bound.
//!
//! ## Reach
//!
//! [`ActorSearchReach`] states whose actors a search may return, so no empty
//! slice can stand for "everyone". Active is
//! [`crate::role_grant_active_sql`], on the searched actor's grant and, for
//! [`ActorSearchReach::HeldScopes`], on the account's own: a revoked or expired
//! grant makes nobody visible and lends no reach. `HeldScopes` checks the
//! account's grants in the search's own statement, so a revoke can't land
//! between the check and the read. A scope is matched by `scope_id` alone — any
//! role, any `scope_kind`. `DISTINCT` collapses an actor holding multiple
//! matching grants into one row.
//!
//! Every reach returns only active actors of active accounts — a soft-deleted
//! actor, or any actor of a soft-deleted account, is
//! never a result. The row shape omits `account_id` / timestamps — same
//! info-leak posture as `actor_queries::query_actors_by_ids`, whose
//! `ACTOR_LOOKUP_PROJECTION` + decoder both paths here share.

use crate::actor_queries::{ACTOR_LOOKUP_PROJECTION, ActorLookupRow, decode_actor_lookup_row};

/// Escape LIKE wildcards (`\`, `%`, `_`) so a user-supplied query can't widen
/// the prefix match to full-LIKE. Paired with `ESCAPE '\'` in the SQL.
fn escape_like_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Whose actors a search may return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorSearchReach<'a> {
    /// Every active actor — no `role_grant` join. The handler admits only an admin.
    All,
    /// Actors holding an active grant on one of the scopes. The handler uses it
    /// for an admin who names scopes.
    Scopes(&'a [uuid::Uuid]),
    /// Actors holding an active grant on a scope where an active actor of
    /// `account_id` holds one itself. With none held, no rows.
    HeldScopes {
        /// The searching account.
        account_id: uuid::Uuid,
        /// Narrows the held scopes to these; `None` is all of them.
        scope_ids: Option<&'a [uuid::Uuid]>,
    },
}

/// Search actors by case-insensitive prefix on `actor.name`, within `reach`.
///
/// The caller bounds `limit` (the action layer caps at `ACTOR_SEARCH_LIMIT_MAX`).
///
/// # Errors
///
/// Propagates `tokio_postgres::Error` from the underlying client.
pub async fn query_actor_search(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    query: &str,
    reach: ActorSearchReach<'_>,
    limit: i64,
) -> Result<Vec<ActorLookupRow>, tokio_postgres::Error> {
    let escaped_prefix = escape_like_pattern(&query.to_lowercase());
    // Actors with an active role_grant on a scope `in_reach` admits.
    let scoped_sql = |in_reach: &str| {
        format!(
            "SELECT DISTINCT {ACTOR_LOOKUP_PROJECTION}
             FROM actor act
             JOIN account a ON a.id = act.account_id
             JOIN role_grant rg ON rg.actor_id = act.id
               AND {rg_active}
             WHERE act.deleted_at IS NULL
               AND a.deleted_at IS NULL
               AND LOWER(act.name) LIKE $1 || '%' ESCAPE '\\'
               AND {in_reach}
             ORDER BY display_name, id
             LIMIT $2",
            rg_active = crate::role_grant_active_sql("rg"),
        )
    };
    let rows = match reach {
        ActorSearchReach::All => {
            let sql = format!(
                "SELECT {ACTOR_LOOKUP_PROJECTION}
                 FROM actor act
                 JOIN account a ON a.id = act.account_id
                 WHERE act.deleted_at IS NULL
                   AND a.deleted_at IS NULL
                   AND LOWER(act.name) LIKE $1 || '%' ESCAPE '\\'
                 ORDER BY display_name, id
                 LIMIT $2"
            );
            client.query(&sql, &[&escaped_prefix, &limit]).await?
        }
        ActorSearchReach::Scopes(scope_ids) => {
            client
                .query(
                    &scoped_sql("rg.scope_id = ANY($3::uuid[])"),
                    &[&escaped_prefix, &limit, &scope_ids],
                )
                .await?
        }
        ActorSearchReach::HeldScopes {
            account_id,
            scope_ids,
        } => {
            let held = format!(
                "rg.scope_id IN (
                   SELECT own_rg.scope_id
                   FROM role_grant own_rg
                   JOIN actor own_act ON own_act.id = own_rg.actor_id
                   JOIN account own_a ON own_a.id = own_act.account_id
                   WHERE own_a.id = $3
                     AND own_a.deleted_at IS NULL
                     AND own_act.deleted_at IS NULL
                     AND own_rg.scope_id IS NOT NULL
                     AND {own_active}
                 )",
                own_active = crate::role_grant_active_sql("own_rg"),
            );
            match scope_ids {
                None => {
                    client
                        .query(&scoped_sql(&held), &[&escaped_prefix, &limit, &account_id])
                        .await?
                }
                Some(scope_ids) => {
                    let narrowed = format!("{held} AND rg.scope_id = ANY($4::uuid[])");
                    client
                        .query(
                            &scoped_sql(&narrowed),
                            &[&escaped_prefix, &limit, &account_id, &scope_ids],
                        )
                        .await?
                }
            }
        }
    };
    Ok(rows.iter().map(decode_actor_lookup_row).collect())
}

#[cfg(test)]
mod tests {
    use super::escape_like_pattern;

    #[test]
    fn passes_plain_text_through_unchanged() {
        assert_eq!(escape_like_pattern("alice"), "alice");
        assert_eq!(escape_like_pattern(""), "");
    }

    #[test]
    fn escapes_each_like_metacharacter() {
        // `%` and `_` are LIKE wildcards; `\` is the escape char itself —
        // all three must be backslash-escaped so the bound stays a literal
        // prefix and `ESCAPE '\'` in the SQL interprets them as data.
        assert_eq!(escape_like_pattern("%"), "\\%");
        assert_eq!(escape_like_pattern("_"), "\\_");
        assert_eq!(escape_like_pattern("\\"), "\\\\");
    }

    #[test]
    fn escapes_wildcards_mixed_with_text() {
        assert_eq!(escape_like_pattern("a%b_c\\d"), "a\\%b\\_c\\\\d");
    }

    #[test]
    fn neutralizes_a_leading_wildcard_prefix_attack() {
        // The threat the escape exists to close: an unescaped `%admin`
        // would widen the prefix match to a full-LIKE substring scan,
        // defeating the per-call cap as a binding bound. Escaped, the `%`
        // is a literal first character, so the match stays prefix-only.
        assert_eq!(escape_like_pattern("%admin"), "\\%admin");
        assert_eq!(escape_like_pattern("_dmin"), "\\_dmin");
    }

    #[test]
    fn does_not_escape_non_metacharacters() {
        // Punctuation that is not a LIKE metacharacter passes through —
        // only `\ % _` are special.
        assert_eq!(escape_like_pattern("a.b-c@d"), "a.b-c@d");
    }
}
