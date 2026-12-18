//! The `node_modules` key gate: which keys a package or link may be placed at.
//!
//! One copy, run by a lockfile reader on every entry it would place and again
//! by the staging entry points on every key a plan hands them, so a key in a
//! hand-built plan is held to exactly what a lockfile's is. A refusal is a
//! [`KeyRefusal`]; a reader maps it into its own refusal type.

use crate::entry::InstallPath;
use crate::text::is_package_name_char;

/// Why a key fails the `node_modules` key gate ([`validate_nm_key`]). Each
/// carries the offending key, raw — every human rendering escapes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRefusal {
    /// A contained key that is not a `node_modules/…` materialization target
    /// (e.g. a tampered `packages/x` key carrying `resolved`/`integrity`).
    NonNodeModulesInstall(String),
    /// A key with a `node_modules/` component that does not start with one
    /// (`packages/a/node_modules/x`): a workspace dependency npm did not hoist.
    WorkspaceInstall(String),
    /// A `node_modules`-relative component holding a character npm package
    /// names cannot contain ([`is_package_name_char`]).
    InvalidNameCharacter(String),
    /// A dot-leading `node_modules`-relative component (`.bin`, a hidden
    /// slot) — never a valid npm package name.
    DotLeadingComponent(String),
    /// A `node_modules`-relative path that is not a proper package nesting
    /// (`node_modules/foo/bar`, a bare `@scope`, an excluded name).
    MalformedInstallNesting(String),
}

/// The `node_modules` key gates every placed entry passes — a registry
/// placement and a link alike, since both write at the key.
///
/// The one key gate: the lockfile classifier runs it on every `Install` and
/// `Link`, and the staging entry points —
/// [`StagingTree::package_dir`](crate::StagingTree::package_dir) and
/// `StagingTree::place_link` — run it again at the staging boundary, so a key
/// in a hand-built plan is held to exactly what a lockfile's is.
///
/// # Errors
///
/// The [`KeyRefusal`] naming the first gate the key fails.
pub fn validate_nm_key(path: &InstallPath) -> Result<(), KeyRefusal> {
    // A placed entry must materialize under `node_modules/` — enforce the
    // invariant materialization relies on (a contained-but-non-`node_modules`
    // key with registry metadata is a tamper signal, not a fetch-then-skip).
    let Some(rel) = path.nm_relative() else {
        // A key with a `node_modules/` component that does not start with one
        // sits under a workspace directory (`packages/a/node_modules/x`) —
        // npm's own output for a workspace dependency it did not hoist.
        let key = path.as_str().to_string();
        return Err(if path.depth() > 0 {
            KeyRefusal::WorkspaceInstall(key)
        } else {
            KeyRefusal::NonNodeModulesInstall(key)
        });
    };
    // Only npm's own package-name characters: the key becomes a directory (or
    // symlink) name. A name must survive `encodeURIComponent` unchanged, so
    // every component — a name, an `@scope`, the literal `node_modules` — holds
    // ASCII letters, digits, and `-._~!'()*`, with `@` only as a scope's first
    // character (`has_only_name_characters`). An allowlist, so it refuses a
    // lookalike letter or an odd space as readily as a control or invisible
    // character, and nothing npm writes for a real package. First of the name
    // gates, so the reason names the character rather than a nesting it
    // happens to break too.
    if !has_only_name_characters(rel) {
        return Err(KeyRefusal::InvalidNameCharacter(path.as_str().to_string()));
    }
    // No `node_modules`-relative component may begin with `.`. npm package
    // names never start with `.` (or `_`), so the only legitimate
    // `nm_relative` components are the literal `node_modules`, a package
    // name, or an `@scope` segment — none dot-leading. A dot-leading
    // component is a reserved npm slot (`.bin` / `.package-lock.json` /
    // `.cache`) or otherwise not a valid package name; materializing it
    // would write into the `.bin` directory fuzi manages. This is the
    // name-level analog of the containment gate — it subsumes the old
    // exact-match reserved-name list, catches a hidden name at ANY nesting
    // depth, and is inherently case-independent (no fixed-name compare).
    if rel.split('/').any(|c| c.starts_with('.')) {
        return Err(KeyRefusal::DotLeadingComponent(path.as_str().to_string()));
    }
    // The `node_modules`-relative path must be a proper package-nesting:
    // `<pkg>(/node_modules/<pkg>)*`, each `<pkg>` a plain name or an
    // `@scope/name`. Containment + the `node_modules/` prefix admit a key like
    // `node_modules/foo/bar` whose `nm_relative` (`foo/bar`) has an extra path
    // segment (`bar`) that follows no `node_modules/` boundary. It would stage
    // to `<root>/foo/bar` — the same path a `node_modules/foo` placement whose
    // tarball ships `bar/…` writes — so two concurrent workers could race it,
    // the exact non-determinism the vendored-`node_modules` extraction skip
    // removes, reached by a path that skip doesn't cover (`bar` is an ordinary
    // component, not `node_modules`). npm never emits this; refusing it keeps
    // every Install's staging path a race-free sole-writer target. Runs after
    // the dot-leading gate so a `.bin/foo`-style key keeps its more specific
    // `DotLeadingComponent` reason.
    if rel
        .split("/node_modules/")
        .any(|seg| !valid_package_portion(seg))
    {
        return Err(KeyRefusal::MalformedInstallNesting(
            path.as_str().to_string(),
        ));
    }
    Ok(())
}

/// True iff every `/`-separated component of a key's `node_modules`-relative
/// path holds only npm package-name characters ([`is_package_name_char`]),
/// where a component may open with one `@` — a scope — unless it directly
/// follows a scope (`@s/@x` is not a name).
///
/// Characters only: whether the components *nest* as packages is the next
/// gate's question.
fn has_only_name_characters(rel: &str) -> bool {
    let mut after_scope = false;
    rel.split('/').all(|component| {
        let scope = (!after_scope)
            .then(|| component.strip_prefix('@'))
            .flatten();
        after_scope = scope.is_some();
        scope.unwrap_or(component).chars().all(is_package_name_char)
    })
}

/// True iff `seg` is one valid package portion of a `node_modules` install
/// nesting.
///
/// A plain `name` (no `/`) or a scoped `@scope/name` (leading `@`, exactly
/// one `/`, both parts non-empty) whose name part is not on npm's exclusion
/// list (`EXCLUDED_PACKAGE_NAMES`). Used to validate the segments of a
/// key's `nm_relative` split on `"/node_modules/"`, so a malformed nesting like
/// `node_modules/foo/bar` (segment `foo/bar`, a plain name that contains `/`) is
/// refused as [`KeyRefusal::MalformedInstallNesting`] rather than staged to a
/// path a sibling placement could race.
pub fn valid_package_portion(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let name = match seg.strip_prefix('@') {
        None if seg.contains('/') => return false,
        None => seg,
        // `@scope/name` — exactly one `/`, both sides non-empty.
        Some(rest) => match rest.split_once('/') {
            Some((scope, name)) if !scope.is_empty() && !name.is_empty() && !name.contains('/') => {
                name
            }
            _ => return false,
        },
    };
    !EXCLUDED_PACKAGE_NAMES
        .iter()
        .any(|excluded| name.eq_ignore_ascii_case(excluded))
}

/// Names npm refuses — `validate-npm-package-name`'s exclusion list. npm
/// lowercases and compares the **whole** name, so it rejects only the bare
/// `node_modules` / `favicon.ico`. fuzi compares each key's name part (an
/// unscoped name, or the part after `@scope/`) case-insensitively, which is
/// deliberately stricter: a scoped `@a/node_modules` would make the key's
/// nesting ambiguous and makes Node resolve bare imports of every `@a/*` package
/// through it. `favicon.ico` carries no such hazard and is excluded for
/// symmetry; a key naming either is not one npm writes for a real package.
const EXCLUDED_PACKAGE_NAMES: &[&str] = &["node_modules", "favicon.ico"];
