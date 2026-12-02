//! How a handler checks the caller's access to an id an action takes.
//!
//! Each action spec declares, per id-carrying input field, the kind of check
//! its handler runs on the row that id names — [`IdAccess`]. The declaration
//! is a claim, not an enforcement: `_testing_action_manifest` reports it as
//! the method's `id_access` column (field path → [`IdAccess::token`]), and
//! `fuz_testing`'s id-access census checks its hygiene. Rust specs carry no
//! input schema, so the Rust census can't find an undeclared id field;
//! `fuz_app`'s twin census walks the TS schema for that, and the
//! cross-backend manifest parity holds the two spines' columns equal.
//!
//! Twin of `fuz_app`'s `id_access.ts`: the same kinds, parameters and tokens.
//! A declaration sits on [`crate::AuthActionEntry::id_access`] for an
//! auth-family method and on `fuz_actions::ActionSpec::with_id_access`
//! everywhere else.
//!
//! **Field paths.** Object keys joined by `.` (`principal.actor_id`), `[]`
//! after a key whose value is an array, once per level (`ids[]`), `{}` after
//! a key whose value is a record. Union options add nothing to a path. Each
//! segment is `[A-Za-z_][A-Za-z0-9_]*` followed by any run of `[]` / `{}`.
//!
//! **`acting`** — the top-level `acting` selector on every actor-axis method
//! is `own:actor`, resolved by the dispatcher, and is never declared per
//! spec.

/// The ownership grain an [`IdAccess::Own`] check compares against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdAccessGrain {
    /// The row belongs to the caller's account.
    Account,
    /// The row belongs to the caller's acting actor.
    Actor,
    /// The row belongs to the caller's own connection (a room membership).
    Connection,
}

impl IdAccessGrain {
    /// Wire name, matching `fuz_app`'s `IdAccessGrain`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Actor => "actor",
            Self::Connection => "connection",
        }
    }
}

/// Where an [`IdAccess::Admin`] gate lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdAccessAdminGate {
    /// The method's role gate is the check: it has at least one role and
    /// every one is `admin` or `keeper`.
    Role,
    /// A handler-level gate on this field alone; the method is open to
    /// non-admins.
    Field,
}

impl IdAccessAdminGate {
    /// Wire name, matching `fuz_app`'s `IdAccessAdminGate`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Role => "role",
            Self::Field => "field",
        }
    }
}

/// The kind of access check a handler runs on the id one input field
/// carries. A closed set; see the module doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdAccess {
    /// The caller can view the row.
    View,
    /// The caller can edit the row.
    Edit,
    /// The caller can manage the row (grants, policy, membership).
    Manage,
    /// The caller is a member of the scope the id names.
    Member,
    /// The row belongs to the caller at the given grain.
    Own(IdAccessGrain),
    /// The id is the caller's own, or the caller is an admin.
    SelfOrAdmin,
    /// Only an admin reaches the id; the gate says where the check lives.
    Admin(IdAccessAdminGate),
    /// The id names the party an action is aimed at (a grantee, an offer
    /// recipient): the caller needs no access to it, only that it exists.
    Target,
    /// Any caller may name the id.
    Public,
    /// Checked through another field of the same method: the id must belong
    /// to the row `to` names, and a mismatch answers as a missing row.
    Bound {
        /// The field path the check runs on.
        to: &'static str,
    },
    /// A predicate the mounting injects decides; the consumer restates its
    /// concrete kind in its TS census overrides.
    Delegated,
    /// Holding the id is the capability (a content hash, a secret).
    Possession,
}

impl IdAccess {
    /// The manifest and census token: `view`, `own:account`, `admin:role`,
    /// `bound:cord_id`, … Twin of `fuz_app`'s `id_access_token`.
    #[must_use]
    pub fn token(&self) -> String {
        match self {
            Self::View => "view".to_owned(),
            Self::Edit => "edit".to_owned(),
            Self::Manage => "manage".to_owned(),
            Self::Member => "member".to_owned(),
            Self::Own(grain) => format!("own:{}", grain.name()),
            Self::SelfOrAdmin => "self_or_admin".to_owned(),
            Self::Admin(gate) => format!("admin:{}", gate.name()),
            Self::Target => "target".to_owned(),
            Self::Public => "public".to_owned(),
            Self::Bound { to } => format!("bound:{to}"),
            Self::Delegated => "delegated".to_owned(),
            Self::Possession => "possession".to_owned(),
        }
    }
}

/// One spec's declarations: `(field path, kind)`, one row per id field.
pub type IdAccessDecls = &'static [(&'static str, IdAccess)];

#[cfg(test)]
mod tests {
    use super::{IdAccess, IdAccessAdminGate, IdAccessGrain};

    #[test]
    fn tokens_match_the_twin_wire_strings() {
        let cases = [
            (IdAccess::View, "view"),
            (IdAccess::Edit, "edit"),
            (IdAccess::Manage, "manage"),
            (IdAccess::Member, "member"),
            (IdAccess::Own(IdAccessGrain::Account), "own:account"),
            (IdAccess::Own(IdAccessGrain::Actor), "own:actor"),
            (IdAccess::Own(IdAccessGrain::Connection), "own:connection"),
            (IdAccess::SelfOrAdmin, "self_or_admin"),
            (IdAccess::Admin(IdAccessAdminGate::Role), "admin:role"),
            (IdAccess::Admin(IdAccessAdminGate::Field), "admin:field"),
            (IdAccess::Target, "target"),
            (IdAccess::Public, "public"),
            (IdAccess::Bound { to: "cord_id" }, "bound:cord_id"),
            (
                IdAccess::Bound {
                    to: "principal.actor_id",
                },
                "bound:principal.actor_id",
            ),
            (IdAccess::Delegated, "delegated"),
            (IdAccess::Possession, "possession"),
        ];
        for (access, token) in cases {
            assert_eq!(access.token(), token, "{access:?}");
        }
    }
}
