//! Closed enumeration of every audit event the spine emits, and what each
//! one's success revokes.
//!
//! An event says nothing about where its row is written: the row's outcome
//! alone decides that ([`crate::route_audit_emit`]).
//!
//! What an event does declare is its [`RevocationScope`]
//! ([`AuditEventType::revocation_scope`]), what a successful row invalidates,
//! so the revocation guard ([`crate::revocation_guard`], closing WebSocket and
//! SSE connections alike) dispatches off one declaration instead of a
//! hand-maintained string list.
//!
//! ## Adding an event
//!
//! 1. Add `Variant => "wire_string"` to the `audit_event_types!`
//!    declaration — that one line yields the variant, its
//!    [`AuditEventType::as_str`] wire string (the `audit_log.event_type`
//!    TEXT value; it must match the TS literal exactly, in `fuz_app`'s
//!    `AUDIT_EVENT_TYPES` (`auth/audit_log_schema.ts`) or, for a cell
//!    event, `cell_audit_events` (`auth/cell_audit_events.ts`)), its
//!    [`AuditEventType::from_wire`] parse arm, and its
//!    [`AuditEventType::ALL`] entry.
//! 2. Give it a scope in [`AuditEventType::revocation_scope`], whose match has
//!    no wildcard, so the crate doesn't compile until it has one.
//! 3. Add the TS-literal pair in `wire_strings_match_ts_audit_emitter_literals`,
//!    whose `ALL`-driven assert fails until it exists.

use crate::name_schema::NAME_LENGTH_MAX;

/// Declares [`AuditEventType`] together with its wire strings and the
/// complete [`AuditEventType::ALL`] listing — one declaration, three
/// artifacts, so none can drift from the others. The hand-maintained test
/// lists this replaces are exactly how a variant once went missing from two
/// of them: nothing forced a new variant into a list the compiler never saw.
macro_rules! audit_event_types {
    ( $( $(#[$meta:meta])* $variant:ident => $wire:literal, )+ ) => {
        /// Closed set of audit event types the spine emits.
        ///
        /// `#[non_exhaustive]` so adding a variant isn't a downstream-breaking
        /// change. What each variant's success revokes is
        /// [`AuditEventType::revocation_scope`].
        ///
        /// Wire-format strings (used in the `audit_log.event_type` TEXT column
        /// and emitted over the audit-listener fan-out) come from
        /// [`AuditEventType::as_str`]; the `Serialize` impl serializes via that
        /// string so JSON shapes are unchanged.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum AuditEventType {
            $( $(#[$meta])* $variant, )+
        }

        impl AuditEventType {
            /// Every variant, in declaration order. Single-sourced from the
            /// `audit_event_types!` declaration, so it is complete by
            /// construction — tests iterate this to hold the revoking set and
            /// the TS wire-literal pins to the full variant set.
            pub const ALL: &'static [Self] = &[ $(Self::$variant),+ ];

            /// Wire-format string. Must match the literal in `fuz_app`'s
            /// `AUDIT_EVENT_TYPES` or, for a cell event, `cell_audit_events` —
            /// TS is the parity contract.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire,)+ }
            }

            /// Inverse of [`as_str`](Self::as_str) — the wire-format string
            /// back to its variant.
            ///
            /// `None` for a string this enum has no variant for, which is a
            /// legitimate runtime case: `audit_log.event_type` is an open
            /// TEXT column and a consumer emits its own names through
            /// [`AuditEventKind::Custom`]. Callers that dispatch policy off
            /// the result must therefore have a defined answer for `None` —
            /// [`revocation_scope_for_wire`] resolves it to
            /// [`RevocationScope::None`], which is what keeps a consumer's
            /// custom event from silently closing connections.
            #[must_use]
            pub fn from_wire(wire: &str) -> Option<Self> {
                match wire { $($wire => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

audit_event_types! {
    // --- account self-service ---
    /// Account-grain session login (REST handler).
    Login => "login",
    /// Account-grain session logout (REST handler). Ends the session it was
    /// sent on; its row names it in `metadata.session_id`.
    Logout => "logout",
    /// Account signup (REST handler).
    Signup => "signup",
    /// Password change (REST handler).
    PasswordChange => "password_change",
    /// Account-grain self-service single-session revoke.
    SessionRevoke => "session_revoke",
    /// Account-grain self-service revoke-all-sessions. Admin-grain
    /// cross-account revoke reuses this same `event_type` and carries the
    /// admin's `actor_id`, and a `target_account_id` when it found the account;
    /// the self-service row leaves both null.
    SessionRevokeAll => "session_revoke_all",
    /// API token created via session-only self-service.
    TokenCreate => "token_create",
    /// API token revoked via session-only self-service.
    TokenRevoke => "token_revoke",

    // --- admin / cross-account ---
    /// Admin revoke-all-tokens for a target account.
    TokenRevokeAll => "token_revoke_all",
    /// Admin-created invite.
    InviteCreate => "invite_create",
    /// Admin-deleted invite. Failure outcome on `invite_not_found`
    /// also routes here.
    InviteDelete => "invite_delete",

    // --- account / actor lifecycle ---
    /// Account soft-deleted (reversible tombstone — `account.deleted_at`
    /// stamped, sessions + tokens revoked). Admin-gated. Metadata
    /// snapshots `{username, email}` so the row is self-describing.
    AccountDelete => "account_delete",
    /// Account hard-purged (irreversible cascading DB removal).
    /// Keeper-gated + explicit confirm. Metadata snapshots
    /// `{username, email}` so identity survives the row removal.
    AccountPurge => "account_purge",
    /// Account reactivated (soft-delete tombstone cleared — the inverse of
    /// `AccountDelete`). Admin-gated; no self path (a tombstoned account
    /// can't authenticate). Metadata snapshots `{username, email}`.
    AccountUndelete => "account_undelete",
    /// Actor soft-deleted. Emitted per actor alongside the
    /// account-level event. Metadata snapshots `{name}`.
    ActorDelete => "actor_delete",
    /// Actor hard-purged. Emitted per actor alongside
    /// `AccountPurge`. Metadata snapshots `{name}`.
    ActorPurge => "actor_purge",
    /// Actor reactivated. Emitted per actor alongside `AccountUndelete`.
    /// Metadata snapshots `{name}`.
    ActorUndelete => "actor_undelete",

    // --- bootstrap ---
    /// First-boot bootstrap (the keeper-installer flow).
    Bootstrap => "bootstrap",

    // --- consent-flow / role grant offer ---
    /// Role grant offer created (admin-grantable role).
    RoleGrantOfferCreate => "role_grant_offer_create",
    /// Role grant offer accepted by the targeted recipient.
    RoleGrantOfferAccept => "role_grant_offer_accept",
    /// Role grant offer declined by the targeted recipient.
    RoleGrantOfferDecline => "role_grant_offer_decline",
    /// Role grant offer retracted by the grantor pre-decision.
    RoleGrantOfferRetract => "role_grant_offer_retract",
    /// Pending offer past `expires_at`, surfaced by the periodic sweep.
    RoleGrantOfferExpire => "role_grant_offer_expire",
    /// Sibling offer superseded as a side effect of accept or revoke.
    RoleGrantOfferSupersede => "role_grant_offer_supersede",
    /// Role grant row created via offer accept.
    RoleGrantCreate => "role_grant_create",
    /// Active role grant revoked (admin-only).
    RoleGrantRevoke => "role_grant_revoke",

    // --- app settings ---
    /// Global app settings updated (e.g. `open_signup` toggle). Names the
    /// acting admin's actor and account, and no target; metadata carries
    /// `{setting, old_value, new_value}`.
    AppSettingsUpdate => "app_settings_update",

    // --- db-admin browser (`fuz_db_admin`) ---
    /// Row deleted through the generic db-admin table browser. Emitted only
    /// on a successful delete (post-composite-refusal the delete is provably
    /// single-row, so no count). Attributed to the acting actor the role gate
    /// admitted and its account. Metadata carries `{table, pk_column, id}`.
    DbAdminRowDelete => "db_admin_row_delete",

    // --- login lockout ---
    /// An admin cleared an account's login and password-change failure
    /// buckets (`account_lockout_clear`). Names the acting admin's actor and
    /// account; a success carries no metadata, a miss
    /// `{reason, attempted_account_id}`.
    AccountLockoutClear => "account_lockout_clear",

    // --- role snapshot ---
    /// A mutation refused at its pre-commit role snapshot reconfirm (403
    /// `role_revoked`): a grant it was authorized on no longer stood at its
    /// commit, so its writes and their success rows rolled back.
    /// Also a handler whose own re-read of its authority found it gone, with
    /// no grant named when it went with the caller's account or actor.
    /// Always a failure, on the pool; metadata
    /// `{surface, name, revoked_grant_ids}` ([`crate::refuse_role_snapshot`]).
    RoleSnapshotRefused => "role_snapshot_refused",

    // --- cell content primitive (`fuz_cell`) ---
    // Cell is a spine crate (the twin of fuz_app's TS cell layer), so its
    // events are spine-canonical — pinned against the TS literals like the
    // auth events. (On the TS side they register as consumer "extra events";
    // the wire contract is identical, only the registration mechanism
    // differs — parity is on the emitted rows, not the registry shape.)
    /// Cell created.
    CellCreate => "cell_create",
    /// Cell `data` / `visibility` / `path` updated.
    CellUpdate => "cell_update",
    /// Cell soft-deleted.
    CellDelete => "cell_delete",
    /// Cell cloned (shallow or deep depth-1).
    CellClone => "cell_clone",
    /// Cell grant created (or re-leveled via UPSERT).
    CellGrantCreate => "cell_grant_create",
    /// Cell grant revoked (manage-tier or actor self-revoke).
    CellGrantRevoke => "cell_grant_revoke",
    /// Named relation set (`(source, name) → target`).
    CellFieldSet => "cell_field_set",
    /// Named relation removed; the target cell is untouched.
    CellFieldRemove => "cell_field_remove",
    /// List item inserted.
    CellItemInsert => "cell_item_insert",
    /// List item moved to a new position.
    CellItemMove => "cell_item_move",
    /// List item removed; the item cell is untouched.
    CellItemRemove => "cell_item_remove",
}

impl serde::Serialize for AuditEventType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// What a **successful** audit row invalidates — the axis the revocation
/// listener dispatches on.
///
/// ## Why this is declared per event and not a list
///
/// The spine closes live connections in reaction to audit rows in one place:
/// `register_revocation_guard`, whose
/// [`ConnectionCloseTarget::from_audit_event`](crate::ConnectionCloseTarget::from_audit_event)
/// reads the row's scope here and turns it into the one close target every
/// transport closes by — WebSocket sockets and SSE streams alike, through the
/// consumer's [`ConnectionCloser`](crate::ConnectionCloser). Kept as a
/// hand-maintained `&str` list matched against wire literals, the set of
/// revoking events would drift from the events themselves — the failure
/// [`AuditEventType`] itself exists to prevent.
///
/// Declaring the disposition once per event, in the wildcard-free match of
/// [`AuditEventType::revocation_scope`], means a new variant cannot compile
/// without answering the question, and every reader of it — the listener and
/// any consumer's own match — reads the same answer.
///
/// ## Deliberately not `#[non_exhaustive]`
///
/// [`AuditEventType`] is `#[non_exhaustive]` so adding a variant isn't a
/// downstream break. This enum is the opposite on purpose: it is matched
/// **wildcard-free**, and a `#[non_exhaustive]` here would force every match
/// outside this crate to carry a `_` arm, which is precisely the
/// silent-default this type exists to remove. Adding a variant is meant to
/// break every downstream match until each declares what it does with it.
///
/// ## What the listener does with it
///
/// The variant says what the row invalidated, and `from_audit_event` names
/// its arm for every variant, so the handling is a visible decision instead
/// of a missing entry. On [`Role`](Self::Role) the close ends the sockets
/// and the streams gated on the revoked role — a role-gated socket receives
/// every server push its endpoint sends, which no per-message
/// re-authorization re-checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationScope {
    /// The row invalidates no live connection. The default answer, and the
    /// one a consumer's custom event resolves to.
    None,
    /// One session — the connection whose session-token hash equals the row's
    /// `metadata.session_id`. Narrower than the account on purpose: closing
    /// every connection for a single-session revoke is over-aggressive.
    Session,
    /// One API token — the connection whose `api_token.id` equals the row's
    /// `metadata.token_id`.
    Token,
    /// Every connection on `target_account_id ?? account_id`.
    Account,
    /// The target account's connections whose gating role equals the row's
    /// `metadata.role`, when the revoked grant was global
    /// ([`ConnectionCloseTarget::from_audit_event`](crate::ConnectionCloseTarget::from_audit_event)
    /// — a role gate admits on global grants only).
    Role,
}

impl AuditEventType {
    /// What a **`Success`** row of this event invalidates, for the revocation
    /// guard (WS and SSE alike). `Failure` rows never revoke on either
    /// transport: they carry caller-submitted metadata.
    ///
    /// [`None`](RevocationScope::None) unless the event's success *invalidates
    /// a live connection's credential or access*. `PasswordChange` /
    /// `SessionRevokeAll` / `TokenRevokeAll` / `AccountDelete` / `AccountPurge`
    /// are account-wide, `SessionRevoke`, `Logout` and `TokenRevoke` name the
    /// one credential they ended, and `RoleGrantRevoke` names the lost role.
    /// Granting access (`RoleGrantCreate`, `TokenCreate`, `AccountUndelete`)
    /// revokes nothing, and neither does an event about a *different* subject
    /// than a live connection's identity (the `Cell*` and `Actor*` families,
    /// `InviteDelete`, `DbAdminRowDelete`).
    #[must_use]
    pub const fn revocation_scope(self) -> RevocationScope {
        match self {
            Self::SessionRevoke | Self::Logout => RevocationScope::Session,
            Self::TokenRevoke => RevocationScope::Token,
            Self::PasswordChange
            | Self::SessionRevokeAll
            | Self::TokenRevokeAll
            | Self::AccountDelete
            | Self::AccountPurge => RevocationScope::Account,
            Self::RoleGrantRevoke => RevocationScope::Role,
            Self::Login
            | Self::Signup
            | Self::TokenCreate
            | Self::InviteCreate
            | Self::InviteDelete
            | Self::AccountUndelete
            | Self::ActorDelete
            | Self::ActorPurge
            | Self::ActorUndelete
            | Self::Bootstrap
            | Self::RoleGrantOfferCreate
            | Self::RoleGrantOfferAccept
            | Self::RoleGrantOfferDecline
            | Self::RoleGrantOfferRetract
            | Self::RoleGrantOfferExpire
            | Self::RoleGrantOfferSupersede
            | Self::RoleGrantCreate
            | Self::AppSettingsUpdate
            | Self::DbAdminRowDelete
            | Self::AccountLockoutClear
            | Self::RoleSnapshotRefused
            | Self::CellCreate
            | Self::CellUpdate
            | Self::CellDelete
            | Self::CellClone
            | Self::CellGrantCreate
            | Self::CellGrantRevoke
            | Self::CellFieldSet
            | Self::CellFieldRemove
            | Self::CellItemInsert
            | Self::CellItemMove
            | Self::CellItemRemove => RevocationScope::None,
        }
    }
}

/// [`RevocationScope`] for a wire-format `audit_log.event_type` string.
///
/// The entry point the revocation guard uses, since an [`AuditLogEvent`]
/// carries its event type as the open TEXT column, not as an
/// [`AuditEventType`].
///
/// A string with no variant — a consumer's custom event — resolves to
/// [`RevocationScope::None`]. That default is the safe one *here* and only
/// here: a consumer event the spine has never heard of must not close another
/// crate's connections. A consumer that does want its own event to revoke
/// closes the connections from its handler, the way `account_delete` queues
/// a post-commit close through
/// [`AuthenticatedActionContext::close_connections_after_commit`](crate::AuthenticatedActionContext::close_connections_after_commit).
///
/// [`AuditLogEvent`]: crate::AuditLogEvent
#[must_use]
pub fn revocation_scope_for_wire(event_type: &str) -> RevocationScope {
    AuditEventType::from_wire(event_type)
        .map_or(RevocationScope::None, AuditEventType::revocation_scope)
}

/// Audit event identity for an emit — a spine-canonical [`AuditEventType`]
/// or a consumer-defined custom event.
///
/// The `audit_log.event_type` column is an open TEXT string (see
/// `audit_event_schema`), so a consumer extends the audit log by emitting
/// its own event names. `Serialize` emits the wire string, so JSON shapes are
/// identical across variants. Build via [`crate::AuditLogInput::for_event`] (spine) or
/// [`crate::AuditLogInput::for_custom_event`] (consumer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEventKind {
    /// A spine-canonical event.
    Spine(AuditEventType),
    /// A consumer-defined event, which revokes nothing.
    Custom {
        /// Wire-format event name (the `audit_log.event_type` string).
        name: &'static str,
    },
}

impl AuditEventKind {
    /// Wire-format string for the `audit_log.event_type` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spine(event_type) => event_type.as_str(),
            Self::Custom { name } => name,
        }
    }
}

impl From<AuditEventType> for AuditEventKind {
    fn from(event_type: AuditEventType) -> Self {
        Self::Spine(event_type)
    }
}

impl serde::Serialize for AuditEventKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Whether `s` is a valid audit event-type name — a letter, then letters,
/// digits, `_`, `.`, `/` and `-`, at most [`NAME_LENGTH_MAX`] long: its own
/// grammar under the shared name cap.
///
/// Twin of the TS `AuditEventTypeName` (`/^[A-Za-z][A-Za-z0-9_./-]*$/` under
/// `NAME_LENGTH_MAX`, in `fuz_app`'s `auth/audit_log_schema.ts`): `snake_case`,
/// dotted and namespaced consumer names pass; an empty string, a leading
/// separator or digit, whitespace, control characters, non-ASCII letters and a
/// name past the cap (bytes, which on the grammar are its UTF-16 code units)
/// do not. It
/// judges a name a caller supplies (the `audit_log_find` filter), not the
/// spine's own [`AuditEventType`] wire strings, which all pass.
///
/// Hand-rolled instead of regex, for the same reason
/// [`crate::primitive_schemas::is_valid_username_for_creation`] is: `regex`
/// isn't a workspace dependency, and a byte scan is faster than a DFA compile.
/// A `const fn` (an indexed byte loop) so
/// [`crate::AuditLogInput::for_custom_event`] can assert a consumer's name in
/// `const` context.
#[must_use]
pub const fn is_valid_audit_event_type_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > NAME_LENGTH_MAX || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-')) {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `name` is the wire string of a spine-canonical [`AuditEventType`].
///
/// A `const fn` (indexed byte loops) so
/// [`crate::AuditLogInput::for_custom_event`] can refuse a custom name that
/// collides with a spine event — one the revocation guard and the
/// `audit_log_find` filter would read as the spine's own.
#[must_use]
pub(crate) const fn is_spine_audit_event_type_name(name: &str) -> bool {
    let name = name.as_bytes();
    let mut i = 0;
    while i < AuditEventType::ALL.len() {
        let wire = AuditEventType::ALL[i].as_str().as_bytes();
        if wire.len() == name.len() {
            let mut j = 0;
            while j < wire.len() && wire[j] == name[j] {
                j += 1;
            }
            if j == wire.len() {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `AuditEventTypeName` grammar, row for row: the shapes it admits and
    /// one of each it refuses.
    #[test]
    fn audit_event_type_name_grammar() {
        for name in [
            "login",
            "a",
            "Z9",
            "cell_create",
            "app.event",
            "ns/event-name",
            "x_.-/",
            // fuz_app's `extra_events` acceptance cases
            "app.classroom.create",
            "app/classroom/update",
            "app-classroom-delete",
            "app_classroom_archive",
        ] {
            assert!(is_valid_audit_event_type_name(name), "{name:?} should pass");
        }
        for name in [
            "",
            "_login",
            "9login",
            ".login",
            "/login",
            "-login",
            "log in",
            "login\n",
            "login\0",
            "'; DROP TABLE --",
            "l\u{f6}gin",
            "\u{c4}rger",
            "login!",
            // fuz_app's `extra_events` refusal cases
            " login_alt",
            ".classroom_create",
            "classroom create",
            "1classroom_create",
        ] {
            assert!(
                !is_valid_audit_event_type_name(name),
                "{name:?} should fail"
            );
        }
        // every spine event type is on the grammar, its cap included
        for event_type in AuditEventType::ALL {
            assert!(is_valid_audit_event_type_name(event_type.as_str()));
        }
    }

    /// The grammar takes the shared name cap, as the twin's
    /// `AuditEventTypeName` does.
    #[test]
    fn an_audit_event_type_name_is_capped_at_the_name_length_max() {
        assert_eq!(NAME_LENGTH_MAX, 64);
        let at_max = format!("app.{}", "a".repeat(NAME_LENGTH_MAX - 4));
        assert_eq!(at_max.len(), NAME_LENGTH_MAX);
        assert!(is_valid_audit_event_type_name(&at_max));
        assert!(!is_valid_audit_event_type_name(&format!("{at_max}a")));
    }

    /// Every spine wire string is reserved; typical consumer custom names
    /// (an app's own domain events) don't collide with one.
    #[test]
    fn spine_audit_event_type_names_are_reserved() {
        for et in AuditEventType::ALL {
            assert!(
                is_spine_audit_event_type_name(et.as_str()),
                "{:?} should be reserved",
                et.as_str()
            );
        }
        for name in [
            // a group-chat app
            "group_create",
            "group_update",
            "group_invite_create",
            "group_invite_accept",
            "group_invite_redeem",
            "group_invite_revoke",
            "group_invite_expire",
            // a classroom app
            "classroom_create",
            "classroom_update",
            "classroom_delete",
            "classroom_join_request_create",
            "classroom_join_request_decide",
            "classroom_invite_create",
            "classroom_invite_resolve",
            "admin_orphan_facts_delete",
            "upload_image",
            // near misses of a spine name
            "session_revoke_al",
            "session_revoke_all_",
            "",
        ] {
            assert!(
                !is_spine_audit_event_type_name(name),
                "{name:?} should not be reserved"
            );
        }
        const { assert!(is_spine_audit_event_type_name("session_revoke_all")) };
    }

    /// The grammar evaluates in `const` context — what lets
    /// `AuditLogInput::for_custom_event` refuse an off-grammar name at compile
    /// time.
    #[test]
    fn audit_event_type_name_grammar_is_const() {
        const { assert!(is_valid_audit_event_type_name("app.classroom.create")) };
        const { assert!(!is_valid_audit_event_type_name("1classroom_create")) };
    }

    #[test]
    fn wire_strings_match_ts_audit_emitter_literals() {
        // Pins every variant's wire string against the TS literal in
        // `fuz_app`'s `AUDIT_EVENT_TYPES` and `cell_audit_events`. The
        // `audit_log.event_type` TEXT column is the cross-impl wire
        // contract — any rename here without a TS-side rename
        // (the twins rename together) breaks
        // every consumer reading the audit log.
        //
        // When porting a new TS event_type, add the variant to
        // `AuditEventType` and the pair below.
        let pairs: &[(AuditEventType, &str)] = &[
            // REST handlers
            (AuditEventType::Login, "login"),
            (AuditEventType::Logout, "logout"),
            (AuditEventType::Signup, "signup"),
            (AuditEventType::PasswordChange, "password_change"),
            (AuditEventType::Bootstrap, "bootstrap"),
            // Account self-service
            (AuditEventType::SessionRevoke, "session_revoke"),
            (AuditEventType::SessionRevokeAll, "session_revoke_all"),
            (AuditEventType::TokenCreate, "token_create"),
            (AuditEventType::TokenRevoke, "token_revoke"),
            // Admin / cross-account
            (AuditEventType::TokenRevokeAll, "token_revoke_all"),
            (AuditEventType::InviteCreate, "invite_create"),
            (AuditEventType::InviteDelete, "invite_delete"),
            // Account / actor lifecycle
            (AuditEventType::AccountDelete, "account_delete"),
            (AuditEventType::AccountPurge, "account_purge"),
            (AuditEventType::AccountUndelete, "account_undelete"),
            (AuditEventType::ActorDelete, "actor_delete"),
            (AuditEventType::ActorPurge, "actor_purge"),
            (AuditEventType::ActorUndelete, "actor_undelete"),
            // Consent-flow / role grant offer
            (
                AuditEventType::RoleGrantOfferCreate,
                "role_grant_offer_create",
            ),
            (
                AuditEventType::RoleGrantOfferAccept,
                "role_grant_offer_accept",
            ),
            (
                AuditEventType::RoleGrantOfferDecline,
                "role_grant_offer_decline",
            ),
            (
                AuditEventType::RoleGrantOfferRetract,
                "role_grant_offer_retract",
            ),
            (
                AuditEventType::RoleGrantOfferExpire,
                "role_grant_offer_expire",
            ),
            (
                AuditEventType::RoleGrantOfferSupersede,
                "role_grant_offer_supersede",
            ),
            (AuditEventType::RoleGrantCreate, "role_grant_create"),
            (AuditEventType::RoleGrantRevoke, "role_grant_revoke"),
            // App settings
            (AuditEventType::AppSettingsUpdate, "app_settings_update"),
            // db-admin browser
            (AuditEventType::DbAdminRowDelete, "db_admin_row_delete"),
            // Login lockout
            (AuditEventType::AccountLockoutClear, "account_lockout_clear"),
            // Role snapshot
            (AuditEventType::RoleSnapshotRefused, "role_snapshot_refused"),
            // Cell content primitive
            (AuditEventType::CellCreate, "cell_create"),
            (AuditEventType::CellUpdate, "cell_update"),
            (AuditEventType::CellDelete, "cell_delete"),
            (AuditEventType::CellClone, "cell_clone"),
            (AuditEventType::CellGrantCreate, "cell_grant_create"),
            (AuditEventType::CellGrantRevoke, "cell_grant_revoke"),
            (AuditEventType::CellFieldSet, "cell_field_set"),
            (AuditEventType::CellFieldRemove, "cell_field_remove"),
            (AuditEventType::CellItemInsert, "cell_item_insert"),
            (AuditEventType::CellItemMove, "cell_item_move"),
            (AuditEventType::CellItemRemove, "cell_item_remove"),
        ];
        // Exactly one pin per variant — a bare length assert would still
        // pass with a duplicated pair shadowing a missing variant.
        for et in AuditEventType::ALL {
            assert_eq!(
                pairs.iter().filter(|(v, _)| v == et).count(),
                1,
                "exactly one TS wire-literal pin for {et:?}",
            );
        }
        for &(variant, expected) in pairs {
            assert_eq!(
                variant.as_str(),
                expected,
                "{variant:?} wire string drifted from TS literal"
            );
        }
    }

    /// `from_wire` is the inverse of `as_str` on every variant. Generated
    /// from the same macro arm, so this is a shape assert rather than a
    /// drift one — but a hand edit to either match is exactly the kind of
    /// change that would otherwise go unnoticed.
    #[test]
    fn from_wire_round_trips_every_variant() {
        for et in AuditEventType::ALL {
            assert_eq!(
                AuditEventType::from_wire(et.as_str()),
                Some(*et),
                "{et:?} does not round-trip through its wire string"
            );
        }
        assert_eq!(
            AuditEventType::from_wire("fuz_forge_repo_updated"),
            None,
            "a consumer's custom event is not a spine variant"
        );
    }

    /// **The revoking events, which the revocation guard closes on.**
    ///
    /// Pins the whole non-`None` set by name. A variant silently dropping to
    /// `None` fails here, and so does one silently gaining a scope.
    #[test]
    fn the_revoking_events_are_the_expected_ones() {
        let expected: &[(AuditEventType, RevocationScope)] = &[
            (AuditEventType::Logout, RevocationScope::Session),
            (AuditEventType::PasswordChange, RevocationScope::Account),
            (AuditEventType::SessionRevoke, RevocationScope::Session),
            (AuditEventType::SessionRevokeAll, RevocationScope::Account),
            (AuditEventType::TokenRevoke, RevocationScope::Token),
            (AuditEventType::TokenRevokeAll, RevocationScope::Account),
            (AuditEventType::AccountDelete, RevocationScope::Account),
            (AuditEventType::AccountPurge, RevocationScope::Account),
            (AuditEventType::RoleGrantRevoke, RevocationScope::Role),
        ];
        for &(et, scope) in expected {
            assert_eq!(
                et.revocation_scope(),
                scope,
                "{et:?} declares the wrong revocation scope"
            );
        }
        // ...and nothing else revokes. Driven off `ALL`, so a new variant
        // that declares a scope without being listed above fails here.
        for et in AuditEventType::ALL {
            if expected.iter().any(|(v, _)| v == et) {
                continue;
            }
            assert_eq!(
                et.revocation_scope(),
                RevocationScope::None,
                "{et:?} revokes but is not in the expected set — add it here \
                 and to the revocation guard's coverage"
            );
        }
    }

    /// The listeners' entry point answers the event's own scope, and gives a
    /// consumer's custom event the inert answer.
    #[test]
    fn revocation_scope_for_wire_answers_the_events_scope() {
        assert_eq!(
            revocation_scope_for_wire("token_revoke"),
            RevocationScope::Token
        );
        assert_eq!(
            revocation_scope_for_wire("role_grant_revoke"),
            RevocationScope::Role
        );
        assert_eq!(
            revocation_scope_for_wire("login"),
            RevocationScope::None,
            "a successful login revokes nothing through the listeners — the \
             sessions its cap evicts are closed by the login handler itself"
        );
        assert_eq!(
            revocation_scope_for_wire("fuz_forge_repo_updated"),
            RevocationScope::None,
            "a consumer's custom event must not close spine connections"
        );
    }

    #[test]
    fn spine_event_kind_delegates_to_event_type() {
        let kind = AuditEventKind::Spine(AuditEventType::CellCreate);
        assert_eq!(kind.as_str(), "cell_create");
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String("cell_create".to_owned())
        );
    }

    #[test]
    fn custom_event_kind_carries_its_name() {
        let kind = AuditEventKind::Custom {
            name: "classroom_create",
        };
        assert_eq!(kind.as_str(), "classroom_create");
        // Wire shape is the bare string — identical to a spine event.
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String("classroom_create".to_owned())
        );
    }
}
