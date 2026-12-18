//! The `package-lock.json` reader: lenient raw deserialization plus the
//! version gate. Kept inline in `fuz_npm` until a pnpm reader exists — the
//! format seam is the `fuz_package::InstallPlan` output type, not a trait.

pub mod raw;
pub mod reader;

pub use raw::{KNOWN_INERT_ENTRY_FIELDS, RawLockfile, RawPackageEntry, unknown_entry_fields};
pub use reader::read_lockfile_with_digest;
pub use reader::{parse_lockfile, read_lockfile};
