//! Built-in role constants and the role registry.
//!
//! Roles are open-vocabulary string values; two ship with the spine and
//! carry special semantics (keeper = filesystem-readable trust, admin =
//! cross-account management). A consumer declares its own roles in a
//! [`RoleRegistry`], which the spine reads to decide grantability — the
//! right-sized Rust twin of TS `create_role_registry`: the registry is the one
//! seam that decides which roles a grant may name.

use std::collections::HashMap;

use crate::name_schema::{NAME_LENGTH_MAX, is_valid_name};
use crate::scope_kind::ScopeKindRegistry;

/// Highest-trust role — implies filesystem read of the daemon token
/// file. Matches `fuz_app`'s `ROLE_KEEPER`.
pub const ROLE_KEEPER: &str = "keeper";

/// Cross-account management role. Matches `fuz_app`'s `ROLE_ADMIN`.
pub const ROLE_ADMIN: &str = "admin";

/// A surface through which a role may be conferred.
///
/// Closed enum — the TS `grant_path` open registry has no real consumers, so
/// the Rust port fixes the set. v1 only
/// queries [`GrantPath::Admin`]; `SelfService` and `Bootstrap` are carried so
/// the shape is right when those paths wire in, without an enum churn later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantPath {
    /// Admin-conferrable — via the consent flow (`role_grant_offer_create`)
    /// and the immediate `role_grant_assign`. The only path v1 enforces.
    Admin,
    /// Holder-togglable via `self_service_role_set`. Carried, not yet read by
    /// the Rust spine (self-service eligibility is still its own explicit
    /// `eligible_roles` arg — convergence deferred).
    SelfService,
    /// CLI / daemon-token only (keeper). Never web-conferrable.
    Bootstrap,
}

/// The authority a grant of a role confers over the scope it is granted at
/// ([`RoleSpec::scope_authority`]).
///
/// Mirrors the TS `RoleSpec.scope_authority` string union.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeAuthority {
    /// Review authority over the cells under the root the grant names. TS
    /// `'moderator'`.
    Moderator,
}

/// The `revoked_reason`, audit `reason` and notification `reason` of a grant
/// revoked because its role's [`RoleSpec::revoked_with`] anchor was revoked.
/// Mirrors TS `ROLE_GRANT_REVOKED_WITH_REASON`.
pub const ROLE_GRANT_REVOKED_WITH_REASON: &str = "role_grant_revoked_with";

/// The `revoked_reason` and audit `reason` of a grant a scope teardown revoked.
///
/// The teardown of a destroyed scope — `cell_delete` of a cell-backed scope
/// ([`RoleRegistry::cell_kind_is_scope`]) — and also the `reason` of its offer
/// supersede rows. Mirrors TS `ROLE_GRANT_SCOPE_DESTROYED_REASON`.
pub const ROLE_GRANT_SCOPE_DESTROYED_REASON: &str = "scope_destroyed";

/// One role's metadata: its name, the surfaces it may be conferred through,
/// the scope kinds it applies at, the role it is revoked with, and the
/// authority it confers over its scope.
///
/// The right-sized Rust port of TS `RoleSpec` — `name`, `grant_paths`,
/// `applicable_scope_kinds`, `revoked_with` and `scope_authority`; the inert
/// `required_credential_types` is omitted.
#[derive(Debug, Clone)]
pub struct RoleSpec {
    /// Unique role name. Must satisfy [`is_valid_name`], the shared name
    /// grammar.
    pub name: String,
    /// Surfaces through which this role may be conferred.
    pub grant_paths: Vec<GrantPath>,
    /// Scope kinds at which this role's grants may be granted, besides the
    /// global scope. Each must be registered in the registry's
    /// [`ScopeKindRegistry`] ([`RoleRegistry::with_scope_kinds`] refuses
    /// otherwise). Enforced by the grant verbs (`role_grant_offer_create`,
    /// `role_grant_assign`, and an offer's re-check at accept): a scoped grant
    /// or offer of a kind the role doesn't list is refused
    /// `role_grant_scope_kind_not_applicable`
    /// ([`RoleRegistry::scope_kind_applies`]). Empty = global only. Set with
    /// [`RoleSpec::applicable_scope_kinds`]. Mirrors TS
    /// `RoleSpec.applicable_scope_kinds`.
    pub applicable_scope_kinds: Vec<String>,
    /// The role this one is revoked with: when an admin's `role_grant_revoke`
    /// ends an actor's **global** grant of that role, the same transaction
    /// revokes every grant of this role the actor holds, at any scope — each
    /// audited as its own `role_grant_revoke` with the anchor grant as
    /// `cause_id` and reason [`ROLE_GRANT_REVOKED_WITH_REASON`], and the
    /// revokee told of each.
    ///
    /// Fires on the admin verb only: a self-service disable of the anchor, a
    /// scoped anchor grant's revoke, and a consumer's direct
    /// `query_revoke_role_grant` cascade nothing, and a grant of this role
    /// made without the anchor is never touched by it. The anchor must be a
    /// registered role other than this one and must not itself declare one
    /// (no chains) — [`RoleRegistry::new`] refuses otherwise. Set with
    /// [`RoleSpec::revoked_with`]. Mirrors TS `RoleSpec.revoked_with`.
    pub revoked_with: Option<String>,
    /// The authority a grant of this role confers over the scope it is
    /// granted at ([`ScopeAuthority`]).
    ///
    /// A scope authority is meaningful only at a scope, so the role is
    /// scoped-only: the grant verbs refuse a global grant or offer of it
    /// `role_grant_scope_kind_not_applicable`
    /// ([`RoleRegistry::scope_kind_applies`]), and
    /// [`RoleRegistry::with_scope_kinds`] refuses it unless the role lists at
    /// least one scope kind, every one cell-backed
    /// ([`ScopeExists::cell_kind`](crate::ScopeExists::cell_kind)), and
    /// declares no [`GrantPath::SelfService`] (a self-service grant is
    /// global). Set with [`RoleSpec::scope_authority`]. Mirrors TS
    /// `RoleSpec.scope_authority`.
    pub scope_authority: Option<ScopeAuthority>,
}

impl RoleSpec {
    /// Construct a role spec — convenience for consumer registration.
    #[must_use]
    pub fn new(name: impl Into<String>, grant_paths: Vec<GrantPath>) -> Self {
        Self {
            name: name.into(),
            grant_paths,
            applicable_scope_kinds: Vec::new(),
            revoked_with: None,
            scope_authority: None,
        }
    }

    /// Declare the scope kinds this role applies at
    /// ([`RoleSpec::applicable_scope_kinds`] the field).
    #[must_use]
    pub fn applicable_scope_kinds<S: Into<String>>(
        mut self,
        kinds: impl IntoIterator<Item = S>,
    ) -> Self {
        self.applicable_scope_kinds = kinds.into_iter().map(Into::into).collect();
        self
    }

    /// Declare the role this one is revoked with ([`RoleSpec::revoked_with`]
    /// the field).
    #[must_use]
    pub fn revoked_with(mut self, anchor: impl Into<String>) -> Self {
        self.revoked_with = Some(anchor.into());
        self
    }

    /// Declare the authority this role confers over its scope
    /// ([`RoleSpec::scope_authority`] the field).
    #[must_use]
    pub const fn scope_authority(mut self, authority: ScopeAuthority) -> Self {
        self.scope_authority = Some(authority);
        self
    }
}

/// Construction error for a [`RoleRegistry`] — a startup misconfiguration.
///
/// The consumer `.expect()`s at boot, so a bad role config fails loud
/// immediately rather than at first grant. Mirrors TS `create_role_registry`'s
/// throws.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum RoleRegistryError {
    /// An app role reused a builtin name (`keeper` / `admin`).
    #[error("app role \"{0}\" collides with a builtin role")]
    BuiltinCollision(String),
    /// Two app roles share a name.
    #[error("duplicate role name \"{0}\"")]
    Duplicate(String),
    /// A role name violated [`is_valid_name`].
    #[error(
        "invalid role name \"{0}\": must be lowercase letters and underscores \
         (a-z_), no leading, trailing or consecutive underscores, at most {max} characters",
        max = NAME_LENGTH_MAX
    )]
    InvalidName(String),
    /// A role declared itself as its [`RoleSpec::revoked_with`].
    #[error("role \"{0}\" is revoked with itself")]
    RevokedWithSelf(String),
    /// A role's [`RoleSpec::revoked_with`] names no registered role.
    #[error("role \"{role}\" is revoked with unregistered role \"{anchor}\"")]
    UnknownRevokedWith {
        /// The declaring role.
        role: String,
        /// The unregistered anchor it named.
        anchor: String,
    },
    /// A role's [`RoleSpec::revoked_with`] anchor declares one of its own.
    #[error(
        "role \"{role}\" is revoked with \"{anchor}\", which is itself revoked with another role"
    )]
    RevokedWithChain {
        /// The declaring role.
        role: String,
        /// The anchor that declares its own.
        anchor: String,
    },
    /// A role's [`RoleSpec::applicable_scope_kinds`] names a kind the
    /// registry's [`ScopeKindRegistry`] doesn't hold — always, for a role
    /// listing a kind in a registry built by [`RoleRegistry::new`].
    #[error(
        "role \"{role}\" declares applicable_scope_kinds=\"{kind}\" which is not a registered scope kind"
    )]
    UnregisteredScopeKind {
        /// The declaring role.
        role: String,
        /// The unregistered kind.
        kind: String,
    },
    /// A role's [`RoleSpec::scope_authority`] is set but it lists no
    /// [`RoleSpec::applicable_scope_kinds`] — it could be granted nowhere.
    #[error("role \"{0}\" declares scope_authority but lists no applicable_scope_kinds")]
    ScopeAuthorityWithoutScopeKind(String),
    /// A role with a [`RoleSpec::scope_authority`] lists a kind whose scopes
    /// aren't cells ([`ScopeExists::cell_kind`](crate::ScopeExists::cell_kind)
    /// `None`).
    #[error(
        "role \"{role}\" declares scope_authority at applicable_scope_kinds=\"{kind}\", which is not a cell-backed scope kind"
    )]
    ScopeAuthorityAtNonCellKind {
        /// The declaring role.
        role: String,
        /// The kind that is not cell-backed.
        kind: String,
    },
    /// A role with a [`RoleSpec::scope_authority`] declares
    /// [`GrantPath::SelfService`], whose grants are global, which a scope
    /// authority never is.
    #[error(
        "role \"{0}\" declares scope_authority and the self_service grant path, whose grants are global"
    )]
    ScopeAuthoritySelfService(String),
}

/// The app's role vocabulary: the builtins (`keeper`, `admin`) plus any
/// consumer-defined roles.
///
/// Reads drive **conferral** (admin-only):
/// [`is_admin_grantable`](RoleRegistry::is_admin_grantable) gates the
/// offer/revoke paths and `role_grant_assign`;
/// [`list_admin_grantable`](RoleRegistry::list_admin_grantable) feeds the
/// `/admin` "+role" UI via `admin_account_list.grantable_roles`, less the
/// roles that may not be granted globally (a [`RoleSpec::scope_authority`]),
/// since that control offers globally. The default registry (builtins only)
/// admits exactly today's `["admin"]`, so behaviour is byte-identical when a
/// consumer supplies nothing.
///
/// Right-sized Rust twin of TS `create_role_registry`.
#[derive(Debug, Clone)]
pub struct RoleRegistry {
    specs: HashMap<String, RoleSpec>,
    scope_kinds: ScopeKindRegistry,
    /// The roles declaring [`ScopeAuthority::Moderator`], sorted — computed
    /// once at build, read per review check ([`Self::moderator_roles`]).
    moderator_roles: Vec<String>,
}

impl Default for RoleRegistry {
    /// The builtins-only registry: `keeper` (bootstrap) + `admin` (admin path).
    fn default() -> Self {
        let mut specs = HashMap::with_capacity(2);
        specs.insert(
            ROLE_KEEPER.to_owned(),
            RoleSpec::new(ROLE_KEEPER, vec![GrantPath::Bootstrap]),
        );
        specs.insert(
            ROLE_ADMIN.to_owned(),
            RoleSpec::new(ROLE_ADMIN, vec![GrantPath::Admin]),
        );
        Self {
            specs,
            scope_kinds: ScopeKindRegistry::default(),
            moderator_roles: Vec::new(),
        }
    }
}

impl RoleRegistry {
    /// Build a registry from consumer-defined roles, merged atop the builtins.
    ///
    /// Construction-time guards (fail-loud at boot, mirroring TS
    /// `create_role_registry`): each name is valid ([`is_valid_name`]), none
    /// collides with a builtin, no two app roles share a name, and each
    /// [`RoleSpec::revoked_with`] names a registered role (a builtin included)
    /// other than the role itself that declares none of its own.
    ///
    /// A role with a [`RoleSpec::scope_authority`] always fails here —
    /// [`RoleRegistryError::UnregisteredScopeKind`] on the kinds it lists,
    /// [`RoleRegistryError::ScopeAuthorityWithoutScopeKind`] when it lists
    /// none — so it is built by [`Self::with_scope_kinds`]. Builtins declare no
    /// scope authority, and a consumer role can't be a builtin.
    ///
    /// No scope kinds: every role is global-only, and a role listing one is
    /// refused ([`RoleRegistryError::UnregisteredScopeKind`]) — a registry with
    /// scoped roles is built by [`Self::with_scope_kinds`].
    ///
    /// # Errors
    /// [`RoleRegistryError`] on an invalid, builtin-colliding, or duplicate
    /// name, a bad `revoked_with`, or any scope kind.
    pub fn new(consumer_roles: Vec<RoleSpec>) -> Result<Self, RoleRegistryError> {
        Self::with_scope_kinds(consumer_roles, ScopeKindRegistry::default())
    }

    /// [`Self::new`] with the scope kinds the roles apply at: every
    /// [`RoleSpec::applicable_scope_kinds`] entry must be registered in
    /// `scope_kinds`, and the registry carries it to the grant verbs
    /// ([`Self::scope_kind_applies`], [`Self::scope_exists`]). Mirrors TS
    /// `create_role_registry(roles, {scope_kinds})`.
    ///
    /// # Errors
    /// As [`Self::new`],
    /// [`RoleRegistryError::UnregisteredScopeKind`] on a role listing a kind
    /// `scope_kinds` doesn't hold, and, for a role with a
    /// [`RoleSpec::scope_authority`],
    /// [`RoleRegistryError::ScopeAuthorityWithoutScopeKind`],
    /// [`RoleRegistryError::ScopeAuthorityAtNonCellKind`] on any listed kind
    /// that isn't cell-backed, or
    /// [`RoleRegistryError::ScopeAuthoritySelfService`].
    pub fn with_scope_kinds(
        consumer_roles: Vec<RoleSpec>,
        scope_kinds: ScopeKindRegistry,
    ) -> Result<Self, RoleRegistryError> {
        let mut registry = Self {
            scope_kinds,
            ..Self::default()
        };
        // the consumer roles in declaration order, so a bad `revoked_with` is
        // reported deterministically (the twin's order)
        let declared: Vec<String> = consumer_roles
            .iter()
            .map(|spec| spec.name.clone())
            .collect();
        for spec in consumer_roles {
            if !is_valid_name(&spec.name) {
                return Err(RoleRegistryError::InvalidName(spec.name));
            }
            if is_builtin_role(&spec.name) {
                return Err(RoleRegistryError::BuiltinCollision(spec.name));
            }
            // Builtins are already excluded above, so a hit here is an
            // earlier-inserted app role — a duplicate.
            if registry.specs.contains_key(&spec.name) {
                return Err(RoleRegistryError::Duplicate(spec.name));
            }
            if let Some(kind) = spec
                .applicable_scope_kinds
                .iter()
                .find(|kind| !registry.scope_kinds.contains(kind))
            {
                return Err(RoleRegistryError::UnregisteredScopeKind {
                    role: spec.name.clone(),
                    kind: kind.clone(),
                });
            }
            if spec.scope_authority.is_some() {
                registry.check_scope_authority(&spec)?;
            }
            registry.specs.insert(spec.name.clone(), spec);
        }
        for spec in declared.iter().filter_map(|name| registry.specs.get(name)) {
            let Some(anchor) = spec.revoked_with.as_deref() else {
                continue;
            };
            if anchor == spec.name {
                return Err(RoleRegistryError::RevokedWithSelf(spec.name.clone()));
            }
            let Some(anchor_spec) = registry.specs.get(anchor) else {
                return Err(RoleRegistryError::UnknownRevokedWith {
                    role: spec.name.clone(),
                    anchor: anchor.to_owned(),
                });
            };
            if anchor_spec.revoked_with.is_some() {
                return Err(RoleRegistryError::RevokedWithChain {
                    role: spec.name.clone(),
                    anchor: anchor.to_owned(),
                });
            }
        }
        let mut moderator_roles: Vec<String> = registry
            .specs
            .values()
            .filter(|spec| spec.scope_authority == Some(ScopeAuthority::Moderator))
            .map(|spec| spec.name.clone())
            .collect();
        moderator_roles.sort();
        registry.moderator_roles = moderator_roles;
        Ok(registry)
    }

    /// A scope authority is held at a cell, so its role must be grantable only
    /// at cell-backed kinds, and never globally. Runs after the
    /// `applicable_scope_kinds` membership check, so every kind is registered.
    fn check_scope_authority(&self, spec: &RoleSpec) -> Result<(), RoleRegistryError> {
        if spec.applicable_scope_kinds.is_empty() {
            return Err(RoleRegistryError::ScopeAuthorityWithoutScopeKind(
                spec.name.clone(),
            ));
        }
        if let Some(kind) = spec
            .applicable_scope_kinds
            .iter()
            .find(|kind| self.scope_kinds.cell_kind_of(kind).is_none())
        {
            return Err(RoleRegistryError::ScopeAuthorityAtNonCellKind {
                role: spec.name.clone(),
                kind: kind.clone(),
            });
        }
        if spec.grant_paths.contains(&GrantPath::SelfService) {
            return Err(RoleRegistryError::ScopeAuthoritySelfService(
                spec.name.clone(),
            ));
        }
        Ok(())
    }

    /// The roles that declare `anchor` as their [`RoleSpec::revoked_with`],
    /// sorted — what an admin's revoke of a global `anchor` grant revokes with
    /// it. Mirrors TS `list_roles_revoked_with`.
    #[must_use]
    pub fn list_roles_revoked_with(&self, anchor: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .specs
            .values()
            .filter(|spec| spec.revoked_with.as_deref() == Some(anchor))
            .map(|spec| spec.name.clone())
            .collect();
        out.sort();
        out
    }

    /// Whether `role` may be conferred admin-side — i.e. its `grant_paths`
    /// includes [`GrantPath::Admin`]. Registry-driven replacement for the old
    /// admin-grantable hardcode; the default registry admits exactly `admin`.
    /// Returns `false` for unknown roles.
    #[must_use]
    pub fn is_admin_grantable(&self, role: &str) -> bool {
        self.specs
            .get(role)
            .is_some_and(|spec| spec.grant_paths.contains(&GrantPath::Admin))
    }

    /// Every admin-grantable role name, sorted (deterministic — `HashMap`
    /// iteration order is not). Feeds `admin_account_list.grantable_roles`,
    /// which keeps those [`Self::scope_kind_applies`] admits globally.
    #[must_use]
    pub fn list_admin_grantable(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .specs
            .values()
            .filter(|spec| spec.grant_paths.contains(&GrantPath::Admin))
            .map(|spec| spec.name.clone())
            .collect();
        out.sort();
        out
    }

    /// Whether `role` is in the vocabulary — a builtin or a consumer role,
    /// with or without a grant path. The check `cell_grant_create` runs on a
    /// role-shaped principal, so the auth and cell-grant vocabularies are one
    /// registry. Mirrors TS `role_specs.has(role)`.
    #[must_use]
    pub fn contains(&self, role: &str) -> bool {
        self.specs.contains_key(role)
    }

    /// The spec of `role`, when registered.
    #[must_use]
    pub fn spec(&self, role: &str) -> Option<&RoleSpec> {
        self.specs.get(role)
    }

    /// The roles declaring [`ScopeAuthority::Moderator`], sorted — the roles
    /// whose active grant at a root makes its holder a moderator of the cells
    /// under it (`fuz_cell`'s `root_reviewer_sql`, which the one cell read
    /// and the review queues embed). Empty for the default registry. Mirrors TS
    /// `RoleRegistry.moderator_roles`.
    #[must_use]
    pub fn moderator_roles(&self) -> &[String] {
        &self.moderator_roles
    }

    /// The scope kinds the roles apply at — empty for a registry built by
    /// [`Self::new`].
    #[must_use]
    pub const fn scope_kinds(&self) -> &ScopeKindRegistry {
        &self.scope_kinds
    }

    /// Every role name in the vocabulary — the builtins plus any consumer
    /// roles — sorted (deterministic; `HashMap` iteration order is not).
    #[must_use]
    pub fn role_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self.specs.keys().cloned().collect();
        out.sort();
        out
    }
}

/// Whether `name` is a builtin role (`keeper` / `admin`).
///
/// Builtin roles are **global-only**: no grant path binds one to a scope
/// (`role_grant_assign`, `role_grant_offer_create`, and
/// `role_grant_offer_accept` refuse it), and every gate that reads one checks
/// the global grant, so a scoped builtin row confers nothing.
#[must_use]
pub fn is_builtin_role(name: &str) -> bool {
    name == ROLE_KEEPER || name == ROLE_ADMIN
}

#[cfg(test)]
mod tests {
    use super::{GrantPath, RoleRegistry, RoleRegistryError, RoleSpec};
    use crate::name_schema::{NAME_LENGTH_MAX, is_valid_name};

    fn role(name: &str, paths: Vec<GrantPath>) -> RoleSpec {
        RoleSpec::new(name, paths)
    }

    #[test]
    fn default_registry_grants_only_admin() {
        let registry = RoleRegistry::default();
        // The default registry: only `admin` is admin-grantable.
        assert!(registry.is_admin_grantable("admin"));
        assert!(!registry.is_admin_grantable("keeper")); // bootstrap path only
        assert!(!registry.is_admin_grantable("post")); // unknown role
        assert_eq!(registry.list_admin_grantable(), vec!["admin".to_owned()]);
    }

    #[test]
    fn app_role_with_admin_path_is_grantable() {
        let registry = RoleRegistry::new(vec![
            role("react", vec![GrantPath::Admin]),
            role("reply", vec![GrantPath::Admin]),
            role("post", vec![GrantPath::Admin]),
        ])
        .expect("valid registry");
        assert!(registry.is_admin_grantable("post"));
        assert!(registry.is_admin_grantable("admin")); // builtin still present
        // Sorted: admin, post, react, reply.
        assert_eq!(
            registry.list_admin_grantable(),
            vec![
                "admin".to_owned(),
                "post".to_owned(),
                "react".to_owned(),
                "reply".to_owned(),
            ]
        );
    }

    #[test]
    fn role_names_lists_builtins_plus_app_roles_sorted() {
        // The default registry vocabulary is exactly the two builtins.
        assert_eq!(
            RoleRegistry::default().role_names(),
            vec!["admin".to_owned(), "keeper".to_owned()]
        );
        // Consumer roles join the builtins.
        let registry = RoleRegistry::new(vec![
            role("react", vec![GrantPath::Admin]),
            role("reply", vec![GrantPath::Admin]),
            role("post", vec![GrantPath::Admin]),
        ])
        .expect("valid registry");
        assert_eq!(
            registry.role_names(),
            vec![
                "admin".to_owned(),
                "keeper".to_owned(),
                "post".to_owned(),
                "react".to_owned(),
                "reply".to_owned(),
            ]
        );
    }

    #[test]
    fn app_role_without_admin_path_is_not_grantable() {
        // A self-service-only role is not admin-grantable.
        let registry =
            RoleRegistry::new(vec![role("subscriber", vec![GrantPath::SelfService])]).unwrap();
        assert!(!registry.is_admin_grantable("subscriber"));
        assert_eq!(registry.list_admin_grantable(), vec!["admin".to_owned()]);
    }

    #[test]
    fn builtin_collision_is_rejected() {
        assert_eq!(
            RoleRegistry::new(vec![role("admin", vec![GrantPath::Admin])]).unwrap_err(),
            RoleRegistryError::BuiltinCollision("admin".to_owned())
        );
        assert_eq!(
            RoleRegistry::new(vec![role("keeper", vec![GrantPath::Bootstrap])]).unwrap_err(),
            RoleRegistryError::BuiltinCollision("keeper".to_owned())
        );
    }

    #[test]
    fn duplicate_app_role_is_rejected() {
        assert_eq!(
            RoleRegistry::new(vec![
                role("post", vec![GrantPath::Admin]),
                role("post", vec![GrantPath::Admin]),
            ])
            .unwrap_err(),
            RoleRegistryError::Duplicate("post".to_owned())
        );
    }

    #[test]
    fn invalid_names_are_rejected() {
        for bad in [
            "_post", "post_", "Post", "po st", "po-st", "", "po__st", "po___st", "a_b__c",
            "__post", "post__", "__",
        ] {
            assert!(!is_valid_name(bad), "{bad:?} should be invalid");
            assert_eq!(
                RoleRegistry::new(vec![role(bad, vec![GrantPath::Admin])]).unwrap_err(),
                RoleRegistryError::InvalidName(bad.to_owned())
            );
        }
        for good in ["post", "a", "classroom_teacher", "react", "a_b_c"] {
            assert!(is_valid_name(good), "{good:?} should be valid");
        }
    }

    #[test]
    fn a_role_name_is_capped_at_its_length_max() {
        assert_eq!(NAME_LENGTH_MAX, 64);
        let at_max = "a".repeat(NAME_LENGTH_MAX);
        let over_max = "a".repeat(NAME_LENGTH_MAX + 1);
        assert!(is_valid_name(&at_max));
        assert!(!is_valid_name(&over_max));
        // underscores count toward the length like any other character
        let with_underscores = format!("{}aa", "a_".repeat(NAME_LENGTH_MAX / 2 - 1));
        assert_eq!(with_underscores.len(), NAME_LENGTH_MAX);
        assert!(is_valid_name(&with_underscores));
        assert!(!is_valid_name(&format!("{with_underscores}a")));

        // the registry rides the grammar: a consumer role past the cap fails at boot
        assert!(RoleRegistry::new(vec![role(&at_max, vec![GrantPath::Admin])]).is_ok());
        assert_eq!(
            RoleRegistry::new(vec![role(&over_max, vec![GrantPath::Admin])]).unwrap_err(),
            RoleRegistryError::InvalidName(over_max)
        );
    }

    #[test]
    fn revoked_with_lists_its_dependents() {
        let registry = RoleRegistry::new(vec![
            role("participant", vec![GrantPath::Admin]),
            role("participant_lead", vec![GrantPath::Admin]).revoked_with("participant"),
            role("helper", vec![GrantPath::Admin]).revoked_with("participant"),
            role("admin_aide", vec![GrantPath::Admin]).revoked_with("admin"),
        ])
        .expect("valid registry");
        assert_eq!(
            registry.list_roles_revoked_with("participant"),
            vec!["helper".to_owned(), "participant_lead".to_owned()]
        );
        // a builtin may anchor
        assert_eq!(
            registry.list_roles_revoked_with("admin"),
            vec!["admin_aide".to_owned()]
        );
        assert!(registry.list_roles_revoked_with("helper").is_empty());
    }

    #[test]
    fn a_bad_revoked_with_is_refused_at_boot() {
        let error = RoleRegistry::new(vec![
            role("lead", vec![GrantPath::Admin]).revoked_with("lead"),
        ])
        .unwrap_err();
        assert_eq!(error, RoleRegistryError::RevokedWithSelf("lead".to_owned()));
        assert_eq!(error.to_string(), "role \"lead\" is revoked with itself");

        let error = RoleRegistry::new(vec![
            role("lead", vec![GrantPath::Admin]).revoked_with("ghost"),
        ])
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "role \"lead\" is revoked with unregistered role \"ghost\""
        );

        let error = RoleRegistry::new(vec![
            role("base", vec![GrantPath::Admin]),
            role("middle", vec![GrantPath::Admin]).revoked_with("base"),
            role("lead", vec![GrantPath::Admin]).revoked_with("middle"),
        ])
        .unwrap_err();
        assert_eq!(
            error,
            RoleRegistryError::RevokedWithChain {
                role: "lead".to_owned(),
                anchor: "middle".to_owned(),
            }
        );
        assert_eq!(
            error.to_string(),
            "role \"lead\" is revoked with \"middle\", which is itself revoked with another role"
        );
    }

    /// The message states the cap from the constant, so the two cannot drift.
    #[test]
    fn an_invalid_role_name_error_states_the_length_cap() {
        let rendered = RoleRegistryError::InvalidName("Bad".to_owned()).to_string();
        assert_eq!(
            rendered,
            format!(
                "invalid role name \"Bad\": must be lowercase letters and underscores (a-z_), \
                 no leading, trailing or consecutive underscores, at most \
                 {NAME_LENGTH_MAX} characters"
            )
        );
        assert!(rendered.ends_with("at most 64 characters"), "{rendered}");
    }
}
