//! The `cell.review_state` rules: the read rules in pure and SQL form side by
//! side, and the review outcome a contribution or a proposal reaches over its
//! decisions.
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
//! [`crate::can_view_cell`] require it, as do the matching arms of
//! [`crate::cell_queries::query_cell_list`] (general and `shared_with`
//! shapes). The owner and global-admin arms don't: an author keeps reading
//! and editing their own pending or rejected contribution, and an admin
//! reads everything.
//!
//! **Editor admission** — [`cell_review_admits_editor`] and
//! [`cell_review_admits_editor_sql`]: unreviewed, `admitted`, or
//! `pending` — every marker but `rejected`. What an `editor` grant admits
//! under, for writes ([`crate::can_edit_cell`]) and reads alike: an editor
//! who could write a pending contribution but not read it would be
//! incoherent. A `viewer` grant stays on audience admission.
//!
//! **Stewardship** — [`cell_review_is_stewardable`] and
//! [`cell_review_is_stewardable_sql`]: exactly `pending` or `rejected`,
//! the states in which a reviewer of the governing root reads a contribution its
//! audience can't ([`crate::can_steward_cell`]). An unknown marker is neither
//! admitted nor stewardable, so only its owner and admins read it.
//!
//! The pure and SQL forms are written once each here, next to each other,
//! over the same literal constants; every predicate and query composes them
//! rather than restating the rule.
//!
//! **Review outcome** — [`cell_review_outcome`]: the spine's default rule
//! over a target's decisions (a contribution's create review, or one
//! proposal), the latest verdict deciding. `cell.review_state` caches a
//! contribution's outcome; a proposal's outcome applies (`admitted`), closes
//! (`rejected`), or keeps it open (`pending`). A consumer replaces the rule
//! with `CellContributionAuthorize::review_outcome` (`fuz_cell_actions`).
//!
//! Twin of `fuz_app`'s `db/cell_review.ts`.

use crate::cell_review_schema::CellReviewDecisionRow;
use crate::cell_schema::{CellReviewState, CellReviewVerdict};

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

/// Whether a cell's `review_state` marker admits an `editor` grant — every
/// marker [`cell_review_admits_audience`] admits, plus `pending`;
/// `rejected` and any unknown marker do not.
#[must_use]
pub fn cell_review_admits_editor(review_state: Option<&str>) -> bool {
    review_state.is_none_or(|m| m == CELL_REVIEW_ADMITTED || m == CELL_REVIEW_PENDING)
}

/// SQL form of [`cell_review_admits_editor`] over the cell alias `alias`
/// (a parenthesized boolean expression).
#[must_use]
pub fn cell_review_admits_editor_sql(alias: &str) -> String {
    format!(
        "({alias}.review_state IS NULL OR {alias}.review_state IN ('{CELL_REVIEW_ADMITTED}', '{CELL_REVIEW_PENDING}'))"
    )
}

/// Whether a cell's `review_state` marker is one its governing root's reviewer
/// stewards — exactly `pending` or `rejected`.
#[must_use]
pub fn cell_review_is_stewardable(review_state: Option<&str>) -> bool {
    review_state.is_some_and(|m| m == CELL_REVIEW_PENDING || m == CELL_REVIEW_REJECTED)
}

/// SQL form of [`cell_review_is_stewardable`] over the cell alias `alias`.
#[must_use]
pub fn cell_review_is_stewardable_sql(alias: &str) -> String {
    format!("{alias}.review_state IN ('{CELL_REVIEW_PENDING}', '{CELL_REVIEW_REJECTED}')")
}

/// `cell_review_decision.verdict` for an admission.
pub const CELL_REVIEW_VERDICT_ADMIT: &str = "admit";

/// `cell_review_decision.verdict` for a rejection.
pub const CELL_REVIEW_VERDICT_REJECT: &str = "reject";

/// The spine's default review outcome over a target's `decisions`, oldest
/// first: the latest verdict decides — `admit` → `admitted`, `reject` →
/// `rejected` — and no decision leaves the target `pending`.
///
/// One reviewer's word is enough by default; a consumer needing more (two
/// admits, a quorum) overrides `CellContributionAuthorize::review_outcome`.
#[must_use]
pub fn cell_review_outcome(decisions: &[CellReviewDecisionRow]) -> CellReviewState {
    match decisions.last().map(|d| d.verdict) {
        None => CellReviewState::Pending,
        Some(CellReviewVerdict::Admit) => CellReviewState::Admitted,
        Some(CellReviewVerdict::Reject) => CellReviewState::Rejected,
    }
}

/// Whether `cell_review` may decide a contribution marked `current` with
/// `verdict`.
///
/// Any verdict on a `pending` one, and a `reject` on an `admitted` one (the
/// reviewer's takedown). A rejected or unreviewed cell is never decided, and
/// nothing admitted is admitted again.
#[must_use]
pub fn cell_review_is_decidable(current: Option<&str>, verdict: CellReviewVerdict) -> bool {
    match current {
        Some(CELL_REVIEW_PENDING) => true,
        Some(CELL_REVIEW_ADMITTED) => verdict == CellReviewVerdict::Reject,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CELL_REVIEW_ADMITTED, CELL_REVIEW_PENDING, CELL_REVIEW_REJECTED,
        cell_review_admits_audience, cell_review_admits_audience_sql, cell_review_admits_editor,
        cell_review_admits_editor_sql, cell_review_is_stewardable, cell_review_is_stewardable_sql,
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
    fn editor_admission_is_every_marker_but_rejected() {
        assert!(cell_review_admits_editor(None));
        assert!(cell_review_admits_editor(Some(CELL_REVIEW_ADMITTED)));
        assert!(cell_review_admits_editor(Some(CELL_REVIEW_PENDING)));
        assert!(!cell_review_admits_editor(Some(CELL_REVIEW_REJECTED)));
        assert!(!cell_review_admits_editor(Some("approved")));
        assert!(!cell_review_admits_editor(Some("")));
        assert_eq!(
            cell_review_admits_editor_sql("c"),
            "(c.review_state IS NULL OR c.review_state IN ('admitted', 'pending'))"
        );
    }

    #[test]
    fn stewardship_is_exactly_pending_or_rejected() {
        assert!(cell_review_is_stewardable(Some(CELL_REVIEW_PENDING)));
        assert!(cell_review_is_stewardable(Some(CELL_REVIEW_REJECTED)));
        assert!(!cell_review_is_stewardable(None));
        assert!(!cell_review_is_stewardable(Some(CELL_REVIEW_ADMITTED)));
        assert!(!cell_review_is_stewardable(Some("Pending")));
        assert_eq!(
            cell_review_is_stewardable_sql("c"),
            "c.review_state IN ('pending', 'rejected')"
        );
    }

    /// The default outcome: no decision is `pending`, else the latest verdict
    /// decides — an admit after a reject admits, a reject after an admit
    /// rejects (the takedown).
    #[test]
    fn the_default_outcome_is_the_latest_verdict() {
        use crate::cell_review_schema::CellReviewDecisionRow;
        use crate::cell_schema::{CellReviewState, CellReviewVerdict};
        let decision = |verdict| CellReviewDecisionRow {
            id: uuid::Uuid::nil(),
            cell_id: uuid::Uuid::nil(),
            proposal_id: None,
            decided_by: uuid::Uuid::nil(),
            verdict,
            reason: None,
            decided_revision: 0,
            created_at: String::new(),
        };
        let (admit, reject) = (
            decision(CellReviewVerdict::Admit),
            decision(CellReviewVerdict::Reject),
        );
        assert_eq!(super::cell_review_outcome(&[]), CellReviewState::Pending);
        assert_eq!(
            super::cell_review_outcome(&[reject.clone(), admit.clone()]),
            CellReviewState::Admitted
        );
        assert_eq!(
            super::cell_review_outcome(&[admit, reject]),
            CellReviewState::Rejected
        );
    }
}
