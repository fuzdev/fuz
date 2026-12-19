//! A tool's lock (`fuzi.lock`; `fuzp.lock` planned): the generic schema
//! an ecosystem's arm fills in ([`LockArm`]), its reader and deterministic
//! writer, the settled graph it describes, and the staleness guard.
//!
//! # The format
//!
//! One JSON object: `<tool>_lock_version` (an integer, [`LOCK_VERSION`]),
//! `packages`, `root`, and `projections` when a projection was written.
//!
//! - **`packages`** is keyed `name@version`, the name and version in the
//!   arm's grammar (the name is everything before the last `@` past the
//!   first character). Each entry holds `source` (one of the arm's
//!   [`LockArm::SOURCES`]), its declared dependency maps
//!   (`dependencies`, `optional_dependencies`, `peer_dependencies`: name →
//!   spec, as declared), `slots` (name → slot text) on the edges to a name
//!   with two or more instances in the lock, `os` / `cpu` / `libc` as
//!   declared, `bin` (command → target), and the arm's fields. The edges'
//!   targets are not written: they derive from the ranges, the lock's
//!   instances, and the slots ([`derive_graph`]).
//! - **`root`** is the root file's maps (`dev_dependencies` too) and the
//!   arm's root fields, the staleness guard's comparand
//!   ([`check_stale`]), and the root's own `slots`.
//! - **`projections`** names each projection written beside the lock with
//!   the blake3 of its bytes (64 lowercase hex), by the arm's
//!   [`LockArm::PROJECTIONS`].
//!
//! An optional field is absent when empty (`{}`, `[]`, `false`); the reader
//! takes it written empty too. The bytes are the `json` module's: sorted
//! keys at every depth, `JSON.stringify(v, null, 2)`'s layout, one
//! trailing LF, and bidi and invisible characters as `\u` escapes
//! ([`lock_escapes`]).
//!
//! # Reading
//!
//! A line starting with a merge-conflict marker refuses first, then
//! anything that is no JSON object (a BOM included). The version is read
//! before any other check, so a newer lock says so rather than naming the
//! field it doesn't know. Then the schema: `packages` (entries in document
//! order), `root`, `projections`; within an object, a duplicate key first,
//! its known fields next, then the first unknown key. A key that appears
//! twice in any object and a key the format doesn't have both refuse
//! (`serde_json`'s own map would keep the last of two equal keys, which is
//! what a "keep both" merge writes), and so do two keys that are one
//! version. Every refusal is a [`LockReadError`]: a schema error is never
//! repaired.
//!
//! A lock that parses can still contradict itself: [`derive_graph`]
//! returns that as data ([`GraphDrift`]), which a caller treats as drift
//! (a resolve with the lock as its preference repairs it), as it does
//! [`check_stale`]'s [`Stale`].
//!
//! [`prefer_lock`] hands a lock to the resolver: its instances as the
//! preference, kept with the manifests the lock carries, and its slots as
//! the routes, so a resolve the lock still answers rebuilds its graph with
//! no metadata read.
//!
//! # Versions
//!
//! Every key the format doesn't have refuses, so any field added later
//! bumps [`LOCK_VERSION`]: an older reader refuses the newer lock rather
//! than dropping the field on its next write.

mod graph;
mod json;
mod schema;
mod stale;

pub use graph::{
    GraphDrift, LockResolution, LockViolation, NoPattern, OutsideSlots, derive_graph,
    entry_manifest, graph_differences, lock_from_resolution, prefer_lock,
};
pub use json::{Json, JsonOut, LockPath, lock_escapes};
pub use schema::{
    DepField, DependencyMaps, Fields, LOCK_VERSION, Lock, LockArm, LockEntry, LockKey,
    LockReadError, LockRoot, invalid,
};
pub use stale::{Stale, StaleLine, check_stale};
