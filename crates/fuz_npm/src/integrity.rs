//! npm's `integrity` field: the multi-token SRI string a lock entry or a
//! packument's `dist` carries, read down to the one sha512 fuzi trusts.
//!
//! npm vocabulary, not the engine's: the engine keys its plan, cache, and
//! fetch on a bare `fuz_crypto::ContentHash`, and the sha512-only rule is
//! enforced here, where an npm entry is read.

use fuz_crypto::{ContentHash, HashAlgo, HashError};

/// The sha512 trust gate for a registry tarball.
///
/// npm `integrity` may carry multiple space-separated SRI tokens
/// (`sha512-… sha256-…`); fuzi parses all, requires ≥1 sha512, keeps that, and
/// ignores every other algorithm. Wraps `fuz_crypto::ContentHash`; there is no
/// bespoke SRI parser.
#[derive(Debug, Clone)]
pub struct Integrity(ContentHash);

/// Outcome of parsing an `integrity` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityParse {
    /// A usable sha512 hash was selected.
    Ok(Integrity),
    /// Only sha1 token(s) present.
    Sha1Only,
    /// Field absent / empty / whitespace-only.
    Missing,
    /// A token failed base64 / length validation.
    Malformed(String),
}

impl Integrity {
    /// Parse an npm `integrity` field, selecting the sha512 token.
    ///
    /// Splits on whitespace first (npm packs multiple SRI tokens with a
    /// space), parses each via `ContentHash::parse_sri`, and selects the
    /// sha512. A `sha1-…` token surfaces as `HashError::UnknownAlgorithm`
    /// since sha1 is not a `HashAlgo` variant.
    ///
    /// Per SRI semantics an *unknown-algorithm* token is ignored rather than
    /// fatal — the sha512 is the trust gate, so a companion token `fuz_crypto`
    /// doesn't model must not void an otherwise-good entry. `sha1` is the one
    /// unknown algorithm tracked, purely so a sha1-*only* field reports the
    /// precise [`IntegrityParse::Sha1Only`] refusal instead of a vague
    /// "missing". A *malformed* token (bad base64, wrong digest length) is
    /// still fatal: that is corrupt data, not an unmodeled algorithm.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> IntegrityParse {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return IntegrityParse::Missing;
        };
        let mut sha512: Option<ContentHash> = None;
        let mut saw_sha1 = false;
        for token in s.split_whitespace() {
            match ContentHash::parse_sri(token) {
                Ok(h) if h.algo() == HashAlgo::Sha512 => match &sha512 {
                    // Two *different* sha512 digests for one tarball is a tamper
                    // signal npm never emits — refuse rather than silently pick one
                    // (a duplicate of the same digest is harmless and accepted).
                    Some(existing) if existing != &h => {
                        return IntegrityParse::Malformed(
                            "conflicting sha512 integrity tokens".to_string(),
                        );
                    }
                    _ => sha512 = Some(h),
                },
                Ok(_) => {} // sha256 etc. — ignore weaker
                // An algorithm fuz_crypto doesn't model is ignored (SRI
                // semantics); `sha1` is remembered only so a sha1-only field
                // gets the precise refusal.
                Err(HashError::UnknownAlgorithm(a)) => saw_sha1 |= a == "sha1",
                Err(e) => return IntegrityParse::Malformed(e.to_string()),
            }
        }
        match (sha512, saw_sha1) {
            (Some(h), _) => IntegrityParse::Ok(Self(h)),
            (None, true) => IntegrityParse::Sha1Only,
            (None, false) => IntegrityParse::Missing,
        }
    }

    /// Render for cache key / reporting (`sha512-<base64>`).
    #[must_use]
    pub fn to_sri(&self) -> String {
        self.0.to_sri()
    }

    /// The selected sha512, for the lock-copy and anchor comparisons.
    #[must_use]
    pub const fn content_hash(&self) -> &ContentHash {
        &self.0
    }

    /// The selected sha512 as the engine's plan and cache key.
    #[must_use]
    pub fn into_content_hash(self) -> ContentHash {
        self.0
    }
}

impl PartialEq for Integrity {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for Integrity {}

impl std::hash::Hash for Integrity {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_package::test_support::{sha256_sri, sha512_sri};

    #[test]
    fn single_sha512() {
        let sri = sha512_sri(b"abc");
        assert!(matches!(
            Integrity::parse(Some(&sri)),
            IntegrityParse::Ok(_)
        ));
    }

    #[test]
    fn multi_hash_sha512_first() {
        let sri = format!("{} {}", sha512_sri(b"abc"), sha256_sri(b"abc"));
        match Integrity::parse(Some(&sri)) {
            IntegrityParse::Ok(i) => assert!(i.to_sri().starts_with("sha512-")),
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn multi_hash_sha512_last() {
        let sri = format!("{} {}", sha256_sri(b"abc"), sha512_sri(b"abc"));
        match Integrity::parse(Some(&sri)) {
            IntegrityParse::Ok(i) => assert!(i.to_sri().starts_with("sha512-")),
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_identical_sha512_is_ok() {
        // The same digest twice is harmless (idempotent), not a conflict.
        let one = sha512_sri(b"abc");
        let sri = format!("{one} {one}");
        assert!(matches!(
            Integrity::parse(Some(&sri)),
            IntegrityParse::Ok(_)
        ));
    }

    #[test]
    fn conflicting_sha512_refused() {
        // Two *different* sha512 digests for one tarball — a tamper signal npm
        // never emits. Refuse rather than silently pick one.
        let sri = format!("{} {}", sha512_sri(b"abc"), sha512_sri(b"xyz"));
        assert!(matches!(
            Integrity::parse(Some(&sri)),
            IntegrityParse::Malformed(_)
        ));
    }

    #[test]
    fn sha1_only_refused() {
        // a sha1 SRI token: 20-byte digest, base64. Build a plausible one.
        let sri = "sha1-qZk+NkcGgWq6PiVxeFDCbJzQ2J0=";
        assert_eq!(Integrity::parse(Some(sri)), IntegrityParse::Sha1Only);
    }

    #[test]
    fn unknown_algorithm_beside_sha512_is_ignored() {
        // SRI allows tokens for algorithms a client doesn't model; the sha512 is
        // the trust gate, so a companion token must not void the entry (refusing
        // it would fail the whole install as MalformedIntegrity).
        let sri = format!("{} sha384-{}", sha512_sri(b"abc"), "A".repeat(64));
        assert!(matches!(
            Integrity::parse(Some(&sri)),
            IntegrityParse::Ok(_)
        ));
    }

    #[test]
    fn unknown_algorithm_alone_is_missing_not_malformed() {
        // No usable digest — but the honest report is "no integrity fuzi can
        // use", which teaches "regenerate the lockfile", not "malformed".
        let sri = format!("sha384-{}", "A".repeat(64));
        assert_eq!(Integrity::parse(Some(&sri)), IntegrityParse::Missing);
    }

    #[test]
    fn malformed_sha512_still_refused_beside_a_good_one() {
        // A *corrupt* token stays fatal — that is bad data, not an unmodeled
        // algorithm, and silently preferring the good one would hide tampering.
        let sri = format!("{} sha512-not_base64!!", sha512_sri(b"abc"));
        assert!(matches!(
            Integrity::parse(Some(&sri)),
            IntegrityParse::Malformed(_)
        ));
    }

    #[test]
    fn sha1_with_trailing_space_still_sha1_only() {
        let sri = "sha1-qZk+NkcGgWq6PiVxeFDCbJzQ2J0= ";
        assert_eq!(Integrity::parse(Some(sri)), IntegrityParse::Sha1Only);
    }

    #[test]
    fn missing_integrity() {
        assert_eq!(Integrity::parse(None), IntegrityParse::Missing);
        assert_eq!(Integrity::parse(Some("")), IntegrityParse::Missing);
        assert_eq!(Integrity::parse(Some("   ")), IntegrityParse::Missing);
    }

    #[test]
    fn malformed_base64() {
        assert!(matches!(
            Integrity::parse(Some("sha512-not_base64!!")),
            IntegrityParse::Malformed(_)
        ));
    }

    #[test]
    fn malformed_wrong_length() {
        // valid base64 but wrong digest length for sha512.
        assert!(matches!(
            Integrity::parse(Some("sha512-YWJj")),
            IntegrityParse::Malformed(_)
        ));
    }
}
