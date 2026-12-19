//! The `cell.review_state` rules: the read rules in SQL (audience admission
//! in pure form too, for the grant verb's refusal), and the review outcome a
//! contribution or a proposal reaches over its decisions.
//!
//! `review_state` is `NULL` or one of the three markers below — the table's
//! `cell_review_state_known` CHECK holds it there. Each rule is still an
//! allowlist over the literals, so a marker this module doesn't name admits
//! nothing.
//!
//! **Audience admission** — [`cell_review_admits_audience`] and
//! [`cell_review_admits_audience_sql`]: unreviewed (`NULL`) or
//! `admitted`. A cell's effective audience is its visibility (or grants)
//! **and** its admission, so the public and `viewer` grant read arms of
//! [`crate::cell_access_sql::can_view_cell_sql`] require it, as does the
//! `shared_with` rule. A grant on a cell that doesn't admit an audience is
//! refused at `cell_grant_create`, through the pure form. The owner and global-admin arms don't: an author keeps reading
//! and editing their own pending or rejected contribution, and an admin
//! reads everything.
//!
//! **Editor admission** — [`cell_review_admits_editor_sql`]: unreviewed,
//! `admitted`, or `pending` — every marker but `rejected`. What an `editor`
//! grant admits under, for writes ([`crate::cell_access_sql::cell_access_sql`]'s
//! edit arm) and reads alike: an editor
//! who could write a pending contribution but not read it would be
//! incoherent. A `viewer` grant stays on audience admission.
//!
//! **Stewardship** — [`cell_review_is_stewardable_sql`]: exactly `pending` or
//! `rejected`, the states in which a reviewer of the governing root reads a
//! contribution its audience can't
//! ([`crate::cell_access_sql::cell_steward_sql`]). An unknown marker is
//! neither admitted nor stewardable, so only its owner and admins read it.
//!
//! Each form is written once here, over the same literal constants; every
//! fragment and query composes them rather than restating the rule.
//!
//! Twin of `fuz_app`'s `db/cell_review.ts`.

/// `cell.review_state` for a gated contribution awaiting a decision.
pub const CELL_REVIEW_PENDING: &str = "pending";

/// `cell.review_state` for a contribution admitted to its audience.
pub const CELL_REVIEW_ADMITTED: &str = "admitted";

/// `cell.review_state` for a rejected contribution.
pub const CELL_REVIEW_REJECTED: &str = "rejected";

/// Whether a cell's `review_state` marker admits it to an audience beyond its
/// owner — unreviewed (`None`) or `admitted`; `pending`, `rejected`, and any
/// unknown marker do not.
#[must_use]
pub fn cell_review_admits_audience(review_state: Option<&str>) -> bool {
    review_state.is_none_or(|m| m == CELL_REVIEW_ADMITTED)
}

/// SQL form of [`cell_review_admits_audience`] over the cell alias
/// `alias` (a parenthesized boolean expression).
#[must_use]
pub fn cell_review_admits_audience_sql(alias: &str) -> String {
    format!("({alias}.review_state IS NULL OR {alias}.review_state = '{CELL_REVIEW_ADMITTED}')")
}

/// Whether a cell's `review_state` marker admits an `editor` grant.
///
/// Over the cell alias `alias` (a parenthesized boolean expression): every
/// marker [`cell_review_admits_audience_sql`] admits, plus `pending`;
/// `rejected` does not.
#[must_use]
pub fn cell_review_admits_editor_sql(alias: &str) -> String {
    format!(
        "({alias}.review_state IS NULL OR {alias}.review_state IN ('{CELL_REVIEW_ADMITTED}', '{CELL_REVIEW_PENDING}'))"
    )
}

/// Whether a cell's `review_state` marker is one its governing root's
/// reviewer stewards — exactly `pending` or `rejected` — over the cell alias
/// `alias`.
#[must_use]
pub fn cell_review_is_stewardable_sql(alias: &str) -> String {
    format!("{alias}.review_state IN ('{CELL_REVIEW_PENDING}', '{CELL_REVIEW_REJECTED}')")
}

#[cfg(test)]
mod tests {
    use super::{
        CELL_REVIEW_ADMITTED, CELL_REVIEW_PENDING, CELL_REVIEW_REJECTED,
        cell_review_admits_audience, cell_review_admits_audience_sql,
        cell_review_admits_editor_sql, cell_review_is_stewardable_sql,
    };

    #[test]
    fn audience_admission_is_an_allowlist() {
        assert!(cell_review_admits_audience(None));
        assert!(cell_review_admits_audience(Some(CELL_REVIEW_ADMITTED)));
        assert!(!cell_review_admits_audience(Some(CELL_REVIEW_PENDING)));
        assert!(!cell_review_admits_audience(Some(CELL_REVIEW_REJECTED)));
        // an unknown marker admits nothing, the retired literal included
        assert!(!cell_review_admits_audience(Some("approved")));
        assert!(!cell_review_admits_audience(Some("Admitted")));
        assert!(!cell_review_admits_audience(Some("")));
    }

    #[test]
    fn audience_admission_sql_names_the_alias() {
        assert_eq!(
            cell_review_admits_audience_sql("c"),
            "(c.review_state IS NULL OR c.review_state = 'admitted')"
        );
    }

    #[test]
    fn editor_admission_sql_is_every_marker_but_rejected() {
        assert_eq!(
            cell_review_admits_editor_sql("c"),
            "(c.review_state IS NULL OR c.review_state IN ('admitted', 'pending'))"
        );
    }

    #[test]
    fn stewardship_sql_is_exactly_pending_or_rejected() {
        assert_eq!(
            cell_review_is_stewardable_sql("c"),
            "c.review_state IN ('pending', 'rejected')"
        );
    }
}
