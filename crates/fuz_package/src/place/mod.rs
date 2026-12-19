//! Placement: a settled graph into a `node_modules` tree, the check that
//! holds the tree to the graph, and the tree for one host as an
//! [`InstallPlan`](crate::InstallPlan).
//!
//! - [`place`] — the graph (a [`Resolution`](crate::Resolution), or one a
//!   lock derives) into a [`PlacedTree`]: every copy of every instance by
//!   path, platform-agnostic. Its doc carries the rules, in order.
//! - [`check_placement`] — the tree against the graph by Node's
//!   resolution alone, violations as data ([`PlacementViolation`]); a
//!   sibling of [`check_invariants`](crate::check_invariants), run on
//!   every placement the tests and the resolution gate's example make.
//! - [`placement_refusals`] — the graphs no tree placement builds holds,
//!   as the resolver's refusals: the shapes no tree holds at all, read
//!   from the graph, then the placed tree's check.
//! - [`copy_flags`] and [`host_plan`] — each copy's dependency-reason
//!   flags (arborist's, computed per copy), then the `--omit` and platform
//!   filters and the plan, with the ecosystem's artifact for each copy
//!   behind a closure ([`Artifact`]).
//!
//! Ecosystem-neutral: names reach a path through `Display` already
//! validated by the bridge's grammar, and nothing here reads a registry
//! field.

mod check;
mod feasible;
mod host;
mod placer;
#[cfg(test)]
mod tests;
mod tree;

pub use check::{PlacementViolation, check_placement};
pub use feasible::placement_refusals;
pub use host::{Artifact, CopyFlags, HostRefusal, copy_flags, host_plan};
pub use placer::{MAX_PLACE_DEPTH, place};
pub use tree::{PlacedCopy, PlacedTree};
