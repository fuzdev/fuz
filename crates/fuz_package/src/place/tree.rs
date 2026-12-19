//! The placed tree as data, and Node's resolution over it by path.

use std::collections::BTreeMap;

use crate::entry::{InstallPath, package_portion_of};
use crate::resolve::{InstanceId, VersionScheme};

/// One copy of an instance at one `node_modules` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedCopy<S: VersionScheme, N> {
    /// Where the copy sits (`node_modules/a`, `node_modules/a/node_modules/b`).
    pub path: InstallPath,
    /// The instance it is a copy of.
    pub instance: InstanceId<S, N>,
}

/// A settled graph's `node_modules` tree, platform-agnostic: every copy of
/// every instance, by path, before any host or `--omit` filter.
///
/// A list rather than a map, so a tree that puts two instances on one path
/// is representable and [`check_placement`](super::check_placement) can
/// refuse it. [`place`](super::place) writes it sorted by path, one copy
/// per path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedTree<S: VersionScheme, N> {
    /// The copies, the root excluded (it is the project, never placed).
    pub copies: Vec<PlacedCopy<S, N>>,
}

impl<S: VersionScheme, N> Default for PlacedTree<S, N> {
    fn default() -> Self {
        Self { copies: Vec::new() }
    }
}

impl<S: VersionScheme, N> PlacedTree<S, N> {
    /// The copies by path; a path written twice keeps its first copy.
    #[must_use]
    pub fn by_path(&self) -> BTreeMap<&str, &InstanceId<S, N>> {
        let mut out = BTreeMap::new();
        for copy in &self.copies {
            out.entry(copy.path.as_str()).or_insert(&copy.instance);
        }
        out
    }
}

/// The path of the package `name` placed directly under `parent` (`""` is
/// the root).
pub(super) fn child_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        format!("node_modules/{name}")
    } else {
        format!("{parent}/node_modules/{name}")
    }
}

/// The package directory holding `path`'s `node_modules`: `""` for a
/// top-level copy, `None` for the root (or a path not under
/// `node_modules/`).
pub(super) fn parent_path(path: &str) -> Option<&str> {
    let portion = package_portion_of(path);
    if portion.len() == path.len() {
        return None;
    }
    // `path` ends with `node_modules/<portion>`; the parent is what comes
    // before, less its separating `/`.
    let start = path.len() - portion.len() - "node_modules/".len();
    Some(path[..start].strip_suffix('/').unwrap_or(""))
}

/// Node's resolution of `name` from the package at `from` (`""` is the
/// root): its own `node_modules`, then each enclosing package's, up to the
/// root's. Returns the path found, or `None`.
pub(super) fn node_resolve<'k, 'm, V>(
    copies: &'m BTreeMap<&'k str, V>,
    from: &str,
    name: &str,
) -> Option<(&'k str, &'m V)> {
    let mut dir = Some(from);
    while let Some(here) = dir {
        let candidate = child_path(here, name);
        if let Some((path, value)) = copies.get_key_value(candidate.as_str()) {
            return Some((*path, value));
        }
        dir = parent_path(here);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_of_a_path() {
        assert_eq!(parent_path(""), None);
        assert_eq!(parent_path("node_modules/a"), Some(""));
        assert_eq!(parent_path("node_modules/@s/a"), Some(""));
        assert_eq!(
            parent_path("node_modules/a/node_modules/@s/b"),
            Some("node_modules/a")
        );
        assert_eq!(
            parent_path("node_modules/@s/a/node_modules/b/node_modules/c"),
            Some("node_modules/@s/a/node_modules/b")
        );
    }

    #[test]
    fn node_walks_up_from_the_package() {
        let copies: BTreeMap<&str, u8> = [
            ("node_modules/x", 1),
            ("node_modules/a/node_modules/x", 2),
            ("node_modules/a/node_modules/b", 3),
        ]
        .into_iter()
        .collect();
        let found = |from, name| node_resolve(&copies, from, name).map(|(_, v)| *v);
        assert_eq!(found("", "x"), Some(1));
        assert_eq!(found("node_modules/a", "x"), Some(2));
        assert_eq!(found("node_modules/a/node_modules/b", "x"), Some(2));
        assert_eq!(found("node_modules/c", "x"), Some(1));
        assert_eq!(found("node_modules/a", "y"), None);
        // A package resolves its own name to itself when it sits flat.
        assert_eq!(found("node_modules/x", "x"), Some(1));
    }
}
