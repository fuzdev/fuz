//! The resolver: a package ecosystem's versions and ranges
//! ([`VersionScheme`]), its registry metadata ([`MetadataSource`]), the
//! policy, the input, output, refusal, and note data, the core
//! ([`resolve`], whose doc carries the rules), and the invariant check a
//! settled graph passes ([`check_invariants`]).
//!
//! Ecosystem-neutral: `fuz_npm` implements the scheme (`NpmSemver`) and the
//! source (`NpmMetadata`) for npm, and reads a project's policy from its
//! `package.json` into a [`Policy`].
//!
//! # One version per package
//!
//! A name resolves to one instance, unless the root policy allows it
//! several slots: whole lines ([`VersionScheme::Line`]) or exact versions,
//! two or more per name, disjoint. A requirement that no allowed slot
//! answers is refused with the allowance that would accept it, as data the
//! bridge prints ready to paste.
//!
//! # Pure but for the source
//!
//! The core reads nothing but the source and its input (the clock too:
//! `now` is an input), prints nothing, and builds no URL or path: a name
//! reaches it already validated by the bridge's grammar.

mod core;
mod invariant;
mod model;
mod outcome;
mod policy;
mod scheme;
mod source;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub use core::resolve_unplaced;
pub use core::{DEFAULT_RESOLVE_CONCURRENCY, MAX_RESOLVE_ROUNDS, resolve};
pub use invariant::{InvariantViolation, check_invariants};
pub use model::{
    Absence, DepClass, Dependency, DropReason, EdgeMap, EdgeTarget, Instance, InstanceId,
    LockedManifest, LockedVersion, Manifest, Origin, PlatformAxes, Preference, Requirement,
    Requirer, Resolution, ResolveInput, ResolvedEdge, Routes, Spec, Strictness,
};
pub use outcome::{
    AllowanceBlock, BoundPeer, Changing, Dropped, Exposure, HeldBack, RangeNeed, Refused,
    ResolveError, ResolveNote, ResolveRefusal, TopHolder, UnusableVersion,
};
pub use policy::{Cooldown, DEFAULT_COOLDOWN_DAYS, Evidence, Policy, PolicyInvalid, PolicyProblem};
pub use scheme::{Slot, VersionScheme};
pub use source::{
    LineOf, ManifestOf, MetadataSource, NamePattern, PublishedVersion, RangeOf, ReleaseAge,
    Unusable, VersionList, VersionOf,
};

/// A dependency as the source's types spell it.
pub type DependencyOf<M> = Dependency<<M as MetadataSource>::Scheme, <M as MetadataSource>::Name>;
/// A policy as the source's types spell it.
pub type PolicyOf<M> = Policy<
    <M as MetadataSource>::Scheme,
    <M as MetadataSource>::Name,
    <M as MetadataSource>::Pattern,
>;
/// A preference as the source's types spell it.
pub type PreferenceOf<M> = Preference<
    <M as MetadataSource>::Scheme,
    <M as MetadataSource>::Name,
    <M as MetadataSource>::Extra,
>;
/// A resolve's input as the source's types spell it.
pub type ResolveInputOf<M> = ResolveInput<
    <M as MetadataSource>::Scheme,
    <M as MetadataSource>::Name,
    <M as MetadataSource>::Extra,
    <M as MetadataSource>::Pattern,
>;
/// A resolution as the source's types spell it.
pub type ResolutionOf<M> = Resolution<
    <M as MetadataSource>::Scheme,
    <M as MetadataSource>::Name,
    <M as MetadataSource>::Extra,
>;
/// A resolve's error as the source's types spell it.
pub type ResolveErrorOf<M> = ResolveError<
    <M as MetadataSource>::Error,
    <M as MetadataSource>::Scheme,
    <M as MetadataSource>::Name,
>;
