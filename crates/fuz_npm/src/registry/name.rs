//! npm package names, and the two places fuzi spells one: the registry's
//! metadata URL and the metadata cache's file name.
//!
//! A name is validated before anything is built from it ([`PackageName::parse`]),
//! so neither a URL nor a path ever holds a character the grammar refuses.
//!
//! **The grammar** is npm's `validate-npm-package-name` for *existing*
//! packages (`validForOldPackages`), which admits the capitals and the
//! `~'!()*` characters older packages carry, tightened where that admits
//! nothing real:
//!
//! - unscoped `name` or scoped `@scope/name`, with exactly one `/` in the
//!   scoped form and none in the unscoped one;
//! - every character of `scope` and `name` one `encodeURIComponent` leaves
//!   alone ([`is_package_name_char`]: ASCII letters and digits, `-._~!'()*`) —
//!   so no control character, space, `%`, `\`, or non-ASCII;
//! - no empty `scope` or `name`; neither starts with `.` (so `.` and `..` are
//!   out); an unscoped name starts with neither `-` nor `_`;
//! - not `node_modules` or `favicon.ico` (any case);
//! - at most 214 characters — npm's limit for a new name, which no existing
//!   package exceeds by much, and which keeps the cache's file name within a
//!   filesystem's component limit.
//!
//! **The URL** is the registry base plus the name with its first `/` written
//! `%2f` (npm-package-arg's `escapedName`): `@scope%2fname`.
//!
//! **The cache file name** ([`PackageName::cache_stem`]) must stay distinct
//! on a case-insensitive filesystem and be a single path component:
//!
//! - the scope's `/` is `%2f`, as in the URL (`%` is never a name character);
//! - an uppercase letter is `!` and its lowercase (`JSONStream` →
//!   `!j!s!o!n!stream`), the Go module cache's escape;
//! - a literal `!` is `!!`, so the escape stays reversible.
//!
//! The result is lowercase, so two names that differ only in case get
//! different files everywhere. A name whose escaped form exceeds
//! [`MAX_CACHE_STEM`] bytes is stored as `#` and the blake3 hex of the name
//! instead (`#` is never a name character, so neither form collides with the
//! other).

use fuz_package::is_package_name_char;
use fuz_sys::text::quoted;

/// npm's length limit for a package name (`validate-npm-package-name`).
pub const MAX_PACKAGE_NAME_LEN: usize = 214;

/// The longest escaped name kept readable in a cache file name; a longer one
/// is hashed. With `.abbrev.json` appended it stays under the 255-byte
/// component limit of Linux filesystems.
pub const MAX_CACHE_STEM: usize = 200;

/// Names npm refuses outright (compared case-insensitively).
const EXCLUDED_NAMES: &[&str] = &["node_modules", "favicon.ico"];

/// A validated npm package name — scoped (`@scope/name`) or not.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageName(String);

/// A string that is not an npm package name (the module doc's grammar).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} is not a valid npm package name: {reason}", quoted(.name))]
pub struct InvalidPackageName {
    /// The string as given.
    pub name: String,
    /// Which rule it broke.
    pub reason: &'static str,
}

impl PackageName {
    /// Validate `raw` against the grammar in the module doc.
    ///
    /// # Errors
    ///
    /// [`InvalidPackageName`] naming the first rule `raw` breaks.
    pub fn parse(raw: &str) -> Result<Self, InvalidPackageName> {
        let refuse = |reason| {
            Err(InvalidPackageName {
                name: raw.to_string(),
                reason,
            })
        };
        if raw.is_empty() {
            return refuse("the name is empty");
        }
        if raw.len() > MAX_PACKAGE_NAME_LEN {
            return refuse("the name is longer than 214 characters");
        }
        if EXCLUDED_NAMES.iter().any(|n| raw.eq_ignore_ascii_case(n)) {
            return refuse("the name is reserved");
        }
        let (scope, name) = match raw.strip_prefix('@') {
            Some(scoped) => {
                let Some((scope, name)) = scoped.split_once('/') else {
                    return refuse("a scoped name needs a `/` after its scope");
                };
                if scope.is_empty() {
                    return refuse("the scope is empty");
                }
                (Some(scope), name)
            }
            None => (None, raw),
        };
        if name.is_empty() {
            return refuse("the name after the scope is empty");
        }
        for part in scope.into_iter().chain([name]) {
            if !part.chars().all(is_package_name_char) {
                return refuse(
                    "the name has a character other than ASCII letters, digits, and -._~!'()*",
                );
            }
            if part.starts_with('.') {
                return refuse("the name or its scope starts with a period");
            }
        }
        if scope.is_none() && (name.starts_with('-') || name.starts_with('_')) {
            return refuse("the name starts with a hyphen or an underscore");
        }
        Ok(Self(raw.to_string()))
    }

    /// The name as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name's path on the registry: the first `/` (a scope's) written
    /// `%2f`, every other character as is (the grammar admits only characters
    /// a URL path carries literally).
    #[must_use]
    pub fn registry_path(&self) -> String {
        self.0.replacen('/', "%2f", 1)
    }

    /// The name's cache file stem (the module doc's encoding).
    #[must_use]
    pub fn cache_stem(&self) -> String {
        let mut out = String::with_capacity(self.0.len() + 4);
        for c in self.0.chars() {
            match c {
                '/' => out.push_str("%2f"),
                '!' => out.push_str("!!"),
                c if c.is_ascii_uppercase() => {
                    out.push('!');
                    out.push(c.to_ascii_lowercase());
                }
                c => out.push(c),
            }
        }
        if out.len() > MAX_CACHE_STEM {
            return format!("#{}", blake3::hash(self.0.as_bytes()).to_hex());
        }
        out
    }
}

impl std::fmt::Display for PackageName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(raw: &str) -> PackageName {
        PackageName::parse(raw).unwrap()
    }

    #[test]
    fn real_names_parse() {
        for raw in [
            "svelte",
            "@sveltejs/kit",
            "@types/node",
            "JSONStream",
            "lodash.merge",
            "@jridgewell/sourcemap-codec",
            "@types/_underscore-led",
            "@scope/-hyphen-led",
            "a",
            "really~old!name(with)*'chars'",
        ] {
            assert_eq!(name(raw).as_str(), raw);
        }
    }

    #[test]
    fn refused_names() {
        for (raw, why) in [
            ("", "empty"),
            ("..", "period"),
            (".", "period"),
            (".hidden", "period"),
            ("@scope/.x", "period"),
            ("@./x", "period"),
            ("@../x", "period"),
            ("_under", "underscore"),
            ("-hyphen", "hyphen"),
            ("node_modules", "reserved"),
            ("Favicon.ico", "reserved"),
            ("@scope", "needs a `/`"),
            ("@/name", "scope is empty"),
            ("@scope/", "after the scope is empty"),
            ("a/b", "character"),
            ("@a/b/c", "character"),
            ("@a//b", "character"),
            ("../x", "character"),
            ("a b", "character"),
            ("a%2fb", "character"),
            ("a\\b", "character"),
            ("a\nb", "character"),
            ("a\u{1b}[2Jb", "character"),
            ("caf\u{e9}", "character"),
            ("a\u{202e}b", "character"),
        ] {
            let err = PackageName::parse(raw).unwrap_err();
            assert!(err.reason.contains(why), "{raw:?}: {}", err.reason);
            assert_eq!(err.name, raw);
        }
        let long = "a".repeat(MAX_PACKAGE_NAME_LEN + 1);
        assert!(PackageName::parse(&long).is_err());
        assert!(PackageName::parse(&long[1..]).is_ok());
    }

    #[test]
    fn an_invalid_name_renders_escaped() {
        let err = PackageName::parse("a\u{1b}[2J\nb").unwrap_err();
        let shown = err.to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\n'),
            "{shown:?}"
        );
    }

    #[test]
    fn registry_path_escapes_only_the_scope_slash() {
        assert_eq!(name("svelte").registry_path(), "svelte");
        assert_eq!(name("@sveltejs/kit").registry_path(), "@sveltejs%2fkit");
        assert_eq!(name("JSONStream").registry_path(), "JSONStream");
    }

    #[test]
    fn cache_stems_are_lowercase_and_distinct_across_case() {
        assert_eq!(name("svelte").cache_stem(), "svelte");
        assert_eq!(name("@sveltejs/kit").cache_stem(), "@sveltejs%2fkit");
        assert_eq!(name("JSONStream").cache_stem(), "!j!s!o!n!stream");
        assert_eq!(name("jsonstream").cache_stem(), "jsonstream");
        assert_eq!(name("@Scope/Name").cache_stem(), "@!scope%2f!name");
        // A literal `!` can't pass for an escape.
        assert_eq!(name("!a").cache_stem(), "!!a");
        assert_ne!(name("!a").cache_stem(), name("A").cache_stem());
        for raw in ["JSONStream", "@Scope/Name", "!a", "Ab!C"] {
            let stem = name(raw).cache_stem();
            assert_eq!(stem, stem.to_lowercase(), "{raw}");
            assert!(!stem.contains('/'), "{raw}");
        }
    }

    #[test]
    fn a_long_escaped_name_is_hashed() {
        let raw = "A".repeat(MAX_PACKAGE_NAME_LEN);
        let stem = name(&raw).cache_stem();
        assert!(stem.starts_with('#'), "{stem}");
        assert_eq!(stem.len(), 65);
        assert_ne!(stem, name(&"a".repeat(MAX_PACKAGE_NAME_LEN)).cache_stem());
        // Short of the bound, the readable form stays.
        let raw = "A".repeat(MAX_CACHE_STEM / 2);
        assert!(!name(&raw).cache_stem().starts_with('#'));
    }
}
