//! Registry-spec classification: what a dependency's spec string asks the
//! registry for, as npm-package-arg reads it.

use super::error::RangeError;
use super::range::{MAX_RANGE_LENGTH, NpmRange};
use super::version::NpmVersion;
use super::{js_trim, require_ascii};

/// What a dependency spec asks for.
#[derive(Debug, Clone)]
pub enum NpmSpec {
    /// One exact version (`1.2.3`, `v1.2.3`, `=1.2.3`).
    Version(NpmVersion),
    /// A range (`^1.2.3`, `>=1 <3`, `*`, the empty spec).
    Range(NpmRange),
    /// A dist-tag (`latest`, `next`).
    Tag(String),
    /// Not a registry spec: a file or directory, an `npm:` alias, git, or a
    /// URL. npm-package-arg routes it away from the registry before
    /// classifying; what fuzi does with it is the caller's.
    NotRegistry,
}

impl NpmSpec {
    /// Classify `spec` as npm-package-arg does (`resolve`'s routing, then
    /// `fromRegistry`): a version when it parses as one, or is `=` and a
    /// version (npm-package-arg's loose `semver.valid` reads it so, as that
    /// version), else a range, else a tag when it is URL-safe as it stands.
    ///
    /// The routing to [`NpmSpec::NotRegistry`] mirrors npm-package-arg's
    /// order (`file:` and path prefixes, `npm:`, a URL scheme, a `/`, a
    /// tarball suffix), with hosted-git shortcuts caught by the `/` or the
    /// scheme they carry.
    ///
    /// # Errors
    ///
    /// The named differences from npm ([`RangeError::is_npm_difference`]):
    /// a spec npm reads only loosely (`1.2.3beta`, `>=01.0.0`), an empty
    /// `||` alternative, a non-ASCII character npm reads (one it trims
    /// from a tag too), a
    /// prerelease number above 2^53−1, a spec over [`MAX_RANGE_LENGTH`];
    /// and [`RangeError::InvalidSpec`] for one that is no version, range, or
    /// valid tag (npm refuses it too). A spec npm refuses as a version and
    /// as a range is a tag when it is URL-safe, in npm and here
    /// (`99999999999999999999`).
    pub fn classify(spec: &str) -> Result<Self, RangeError> {
        if is_not_registry(spec) {
            return Ok(Self::NotRegistry);
        }
        Self::classify_registry(spec)
    }

    /// npm-package-arg's `fromRegistry` reading, once routing has kept the
    /// spec: the non-ASCII stand-in is read here, never routed again (npm
    /// routes the spec as written, before trimming it).
    fn classify_registry(spec: &str) -> Result<Self, RangeError> {
        let spec = js_trim(spec);
        require_ascii(spec, Self::classify_registry)?;
        if spec.len() > MAX_RANGE_LENGTH {
            return Err(RangeError::TooLong {
                limit: MAX_RANGE_LENGTH,
            });
        }
        // `=` and a strict version is that version: the one loose-only
        // version form read here, since its meaning is the strict one's.
        if let Some(version) = spec.strip_prefix('=')
            && let Ok(v) = NpmVersion::parse(version)
        {
            return Ok(Self::Version(v));
        }
        // A refusal npm makes too sends it on to the next reading, as in
        // npm-package-arg; a named difference stops here.
        match NpmVersion::parse(spec) {
            Ok(v) => return Ok(Self::Version(v)),
            Err(e) if e.is_npm_difference() => return Err(e),
            Err(_) => {}
        }
        match NpmRange::parse(spec) {
            Ok(r) => Ok(Self::Range(r)),
            Err(e) if e.is_npm_difference() => Err(e),
            Err(_) if spec.bytes().all(is_uri_component_safe) => Ok(Self::Tag(spec.to_string())),
            Err(_) => Err(RangeError::InvalidSpec),
        }
    }
}

/// npm-package-arg's routing ahead of `fromRegistry`.
fn is_not_registry(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    let b = spec.as_bytes();
    // `isFileSpec`: `file:`, or a path start (`.`, `~/`, `/`, `C:`).
    let file = lower.starts_with("file:")
        || b.first() == Some(&b'.')
        || b.first() == Some(&b'/')
        || spec.starts_with("~/")
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':');
    // `isURL`: `^(?:git[+])?[a-z]+:`, case-insensitive.
    let scheme = {
        let rest = lower.strip_prefix("git+").unwrap_or(&lower);
        let letters = rest.bytes().take_while(u8::is_ascii_lowercase).count();
        letters > 0 && rest.as_bytes().get(letters) == Some(&b':')
    };
    let tarball = [".tgz", ".tar.gz", ".tar"]
        .iter()
        .any(|s| lower.ends_with(s));
    file || lower.starts_with("npm:") || scheme || spec.contains('/') || tarball
}

/// The bytes `encodeURIComponent` leaves alone.
const fn is_uri_component_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(spec: &str) -> &'static str {
        match NpmSpec::classify(spec) {
            Ok(NpmSpec::Version(_)) => "version",
            Ok(NpmSpec::Range(_)) => "range",
            Ok(NpmSpec::Tag(_)) => "tag",
            Ok(NpmSpec::NotRegistry) => "other",
            Err(_) => "refused",
        }
    }

    #[test]
    fn classifies_like_npa() {
        for (spec, expected) in [
            ("1.2.3", "version"),
            (" v1.2.3 ", "version"),
            ("^1.2.3", "range"),
            ("", "range"),
            ("*", "range"),
            ("latest", "tag"),
            ("next-11", "tag"),
            ("npm:typescript@5", "other"),
            ("file:../x", "other"),
            ("github:a/b", "other"),
            ("a/b", "other"),
            ("git+https://x/y.git", "other"),
            ("./x.tgz", "other"),
            ("=1.2.3", "version"),
            ("= 1.2.3", "version"),
            ("=v1.2.3", "version"),
            ("==1.2.3", "refused"),
            ("=1.2.3beta", "refused"),
            ("1.2.3beta", "refused"),
            ("01.2.3-9007199254740992", "refused"),
            ("99999999999999999999", "tag"),
            ("^1 ||", "refused"),
            ("a b", "refused"),
            ("tag%", "refused"),
        ] {
            assert_eq!(kind(spec), expected, "{spec:?}");
        }
    }
}
