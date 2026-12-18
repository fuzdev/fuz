//! npm registry signatures: the keys fuzi ships, and the check of a version's
//! `dist.signatures` against them.
//!
//! The registry signs `<name>@<version>:<integrity>` — the `integrity` string
//! exactly as served — with ECDSA P-256 over SHA-256, and publishes each
//! signature as base64 DER beside the key's id (`SHA256:` and the unpadded
//! base64 of the SHA-256 over the key's OpenSSH `ecdsa-sha2-nistp256` blob).
//! fuzi verifies with graviola's ECDSA (the TLS provider's own crate).
//!
//! **The keys ship in fuzi** ([`NPM_REGISTRY_KEYS`]): no key is fetched or
//! trusted on first use, so a rotation reaches fuzi as an upgrade, and a
//! version signed only by a key fuzi doesn't know is refused naming that key.
//!
//! **The rule** for one version:
//!
//! - no signatures → [`FuziError::RegistrySignatureMissing`];
//! - any signature by a known key that does not verify → refused,
//!   [`FuziError::RegistrySignatureInvalid`], whatever else verifies;
//! - a known key's signature on a version published at or after the key's
//!   `end` → refused, [`FuziError::RegistryKeyExpired`] — checked only when
//!   the publish time is known (the full document's `time`), since an
//!   abbreviated document carries none. The residual: `time` is not signed,
//!   so a forged publish time defeats the expiry check; the signature itself
//!   still has to verify under the known key;
//! - otherwise at least one known key's signature that verifies passes, and
//!   signatures by unknown keyids beside it are ignored (a rotation window
//!   double-signs, and one fuzi that knows only the old key keeps working);
//! - signatures by unknown keyids only → [`FuziError::RegistryKeyUnknown`].
//!
//! npm itself checks signatures only in `npm audit signatures`, where every
//! signature must verify; fuzi's rule deviates there on purpose (the
//! rotation case above).
//!
//! **graviola asserts its CPU floor** on every entry point and, under
//! `panic = "abort"`, that ends the process: each call is gated on
//! `graviola::util::is_cpu_supported`, and a CPU without the instructions is
//! [`FuziError::UnsupportedCpu`] (78), the TLS client's refusal.

use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use graviola::hashing::Sha256;
use graviola::signing::ecdsa::{P256, VerifyingKey};

use super::packument::{RegistrySignature, parse_timestamp};
use crate::FuziError;

/// One of the registry's signing keys, for `npm:signatures`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryKey {
    /// `SHA256:` and the unpadded base64 fingerprint
    /// (`registry_keyid_of` recomputes it in the tests).
    pub keyid: &'static str,
    /// The public key, a DER `SubjectPublicKeyInfo` for P-256, base64.
    pub spki_base64: &'static str,
    /// When the key's validity starts (RFC 3339). Not enforced: npm doesn't,
    /// and every key's start predates its first signature.
    pub start: &'static str,
    /// When the key stopped signing (RFC 3339), if it has: a version
    /// published at or after it and signed by this key is refused.
    pub end: Option<&'static str>,
}

/// npm's registry signing keys for `npm:signatures`.
///
/// From npm's TUF target `registry.npmjs.org/keys.json` (Sigstore's TUF
/// repository) as of 2026-12-13. The same keys serve `npm:attestations`,
/// which fuzi doesn't read.
pub const NPM_REGISTRY_KEYS: &[RegistryKey] = &[
    RegistryKey {
        keyid: "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA",
        spki_base64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE1Olb3zMAFFxXKHiIkQO5cJ3Yhl5i6UPp+IhuteBJbuHcA5UogKo0EWtlWwW6KSaKoTNEYL7JlCQiVnkhBktUgg==",
        start: "1999-01-01T00:00:00.000Z",
        end: Some("2025-01-29T00:00:00.000Z"),
    },
    RegistryKey {
        keyid: "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U",
        spki_base64: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g==",
        start: "2025-01-13T00:00:00.000Z",
        end: None,
    },
];

/// The DER prefix of a P-256 `SubjectPublicKeyInfo` with an uncompressed
/// point: the `id-ecPublicKey` and `prime256v1` OIDs and the bit string's
/// header. The 65 bytes after it are the X9.62 point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Check `name@version`'s registry signatures against [`NPM_REGISTRY_KEYS`].
///
/// The module doc's rule. `integrity` is the version's `dist.integrity` as
/// served; `published` its publish time, when the full document gave it.
///
/// # Errors
///
/// [`FuziError::RegistrySignatureMissing`], [`FuziError::RegistrySignatureInvalid`],
/// [`FuziError::RegistryKeyExpired`], or [`FuziError::RegistryKeyUnknown`] by
/// the rule; [`FuziError::UnsupportedCpu`] when a signature needs checking
/// on a CPU graviola can't run on.
pub fn verify_registry_signatures(
    name: &str,
    version: &str,
    integrity: &str,
    signatures: &[RegistrySignature],
    published: Option<SystemTime>,
) -> Result<(), FuziError> {
    verify_with(
        NPM_REGISTRY_KEYS,
        name,
        version,
        integrity,
        signatures,
        published,
    )
}

/// [`verify_registry_signatures`] against `keys`.
fn verify_with(
    keys: &[RegistryKey],
    name: &str,
    version: &str,
    integrity: &str,
    signatures: &[RegistrySignature],
    published: Option<SystemTime>,
) -> Result<(), FuziError> {
    if signatures.is_empty() {
        return Err(FuziError::RegistrySignatureMissing {
            name: name.to_string(),
            version: version.to_string(),
        });
    }
    let message = format!("{name}@{version}:{integrity}");
    let mut verified = false;
    let mut unknown: Option<&str> = None;
    for signature in signatures {
        let Some(key) = keys.iter().find(|k| k.keyid == signature.keyid) else {
            unknown.get_or_insert(&signature.keyid);
            continue;
        };
        if !verifies(key, message.as_bytes(), &signature.sig)? {
            return Err(FuziError::RegistrySignatureInvalid {
                name: name.to_string(),
                version: version.to_string(),
                keyid: signature.keyid.clone(),
            });
        }
        if let (Some(published), Some(end)) = (published, key.end)
            && parse_timestamp(end).is_some_and(|end| published >= end)
        {
            return Err(FuziError::RegistryKeyExpired {
                name: name.to_string(),
                version: version.to_string(),
                keyid: signature.keyid.clone(),
                expired: end.to_string(),
            });
        }
        verified = true;
    }
    match unknown {
        Some(keyid) if !verified => Err(FuziError::RegistryKeyUnknown {
            name: name.to_string(),
            version: version.to_string(),
            keyid: keyid.to_string(),
        }),
        _ => Ok(()),
    }
}

/// Whether `signature_base64` is `key`'s signature over `message`. A key
/// whose SPKI isn't a P-256 one, or a signature that isn't base64 DER, does
/// not verify.
///
/// # Errors
///
/// [`FuziError::UnsupportedCpu`] before any graviola call on a CPU it can't
/// run on.
fn verifies(key: &RegistryKey, message: &[u8], signature_base64: &str) -> Result<bool, FuziError> {
    if !graviola::util::is_cpu_supported() {
        return Err(FuziError::UnsupportedCpu(fuz_sys::tls::UnsupportedCpu));
    }
    let Ok(spki) = STANDARD.decode(key.spki_base64) else {
        return Ok(false);
    };
    let Some(point) = spki.strip_prefix(P256_SPKI_PREFIX.as_slice()) else {
        return Ok(false);
    };
    let Ok(verifying_key) = VerifyingKey::<P256>::from_x962_uncompressed(point) else {
        return Ok(false);
    };
    let Ok(signature) = STANDARD.decode(signature_base64) else {
        return Ok(false);
    };
    Ok(verifying_key
        .verify_asn1::<Sha256>(&[message], &signature)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PackageName, Packument};
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use graviola::hashing::Hash as _;
    use std::time::Duration;

    /// The real svelte fixture (`packument.rs`'s tests read it too).
    const SVELTE_ABBREVIATED: &[u8] = include_bytes!("testdata/svelte.abbrev.json");

    const NEW_KEY: &str = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U";
    const OLD_KEY: &str = "SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA";

    /// npm's keyid for a P-256 SPKI: `SHA256:` and the unpadded base64 of
    /// the SHA-256 over the OpenSSH public key blob (string
    /// `ecdsa-sha2-nistp256`, string `nistp256`, string point).
    fn registry_keyid_of(spki_base64: &str) -> String {
        let spki = STANDARD.decode(spki_base64).unwrap();
        let point = spki.strip_prefix(P256_SPKI_PREFIX.as_slice()).unwrap();
        let mut blob = Vec::new();
        for field in [b"ecdsa-sha2-nistp256".as_slice(), b"nistp256", point] {
            blob.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(field);
        }
        format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::hash(&blob)))
    }

    #[test]
    fn every_shipped_keyid_is_its_keys_fingerprint() {
        for key in NPM_REGISTRY_KEYS {
            assert_eq!(registry_keyid_of(key.spki_base64), key.keyid);
            assert!(parse_timestamp(key.start).is_some(), "{}", key.keyid);
            assert!(key.end.is_none_or(|end| parse_timestamp(end).is_some()));
        }
        let mut ids: Vec<_> = NPM_REGISTRY_KEYS.iter().map(|k| k.keyid).collect();
        ids.dedup();
        assert_eq!(
            ids.len(),
            NPM_REGISTRY_KEYS.len(),
            "a keyid is listed twice"
        );
    }

    struct Vector {
        integrity: String,
        signatures: Vec<RegistrySignature>,
    }

    /// A real version's `dist` from the svelte fixture.
    fn vector(version: &str) -> Vector {
        let p = Packument::from_json(SVELTE_ABBREVIATED, &PackageName::parse("svelte").unwrap())
            .unwrap();
        let dist = &p.versions[version].dist;
        Vector {
            integrity: dist.integrity.clone().unwrap(),
            signatures: dist.signatures.clone(),
        }
    }

    fn check(version: &str, v: &Vector, published: Option<SystemTime>) -> Result<(), FuziError> {
        verify_registry_signatures("svelte", version, &v.integrity, &v.signatures, published)
    }

    fn unknown_signature() -> RegistrySignature {
        RegistrySignature {
            keyid: "SHA256:notakeyfuziknows".into(),
            sig: "MEUCIQ==".into(),
        }
    }

    #[test]
    fn the_real_vectors_verify() {
        // svelte@5.61.1: two signatures, both by the current key.
        let v = vector("5.61.1");
        assert_eq!(v.signatures.len(), 2);
        assert!(v.signatures.iter().all(|s| s.keyid == NEW_KEY));
        check("5.61.1", &v, None).unwrap();
        // svelte@4.2.19 (published 2024-08-23): one, by the retired key.
        let v = vector("4.2.19");
        assert_eq!(v.signatures[0].keyid, OLD_KEY);
        check("4.2.19", &v, None).unwrap();
    }

    #[test]
    fn a_tampered_message_does_not_verify() {
        let v = vector("5.61.1");
        let err = check("5.61.2", &v, None).unwrap_err();
        assert_eq!(err.kind(), "registry_signature_invalid");
        assert_eq!(
            err.to_string(),
            format!(
                "svelte@5.61.2: registry signature by {NEW_KEY} does not verify — the metadata was altered after npm signed it; do not install it"
            )
        );
        let mut v = vector("5.61.1");
        v.integrity.replace_range(7..8, "3");
        assert_eq!(
            check("5.61.1", &v, None).unwrap_err().kind(),
            "registry_signature_invalid"
        );
    }

    #[test]
    fn a_tampered_signature_does_not_verify() {
        let mut v = vector("5.61.1");
        let mut der = STANDARD.decode(&v.signatures[0].sig).unwrap();
        let last = der.len() - 1;
        der[last] ^= 1;
        v.signatures[0].sig = STANDARD.encode(der);
        assert_eq!(
            check("5.61.1", &v, None).unwrap_err().kind(),
            "registry_signature_invalid"
        );
        // Not base64 at all.
        v.signatures[0].sig = "!!".into();
        assert_eq!(
            check("5.61.1", &v, None).unwrap_err().kind(),
            "registry_signature_invalid"
        );
    }

    #[test]
    fn a_known_failure_refuses_even_beside_a_valid_one() {
        // Known-valid + known-invalid: refused, whichever comes first.
        for bad in [0, 1] {
            let mut v = vector("5.61.1");
            v.signatures[bad]
                .sig
                .clone_from(&vector("4.2.19").signatures[0].sig);
            assert_eq!(
                check("5.61.1", &v, None).unwrap_err().kind(),
                "registry_signature_invalid",
                "bad signature at {bad}"
            );
        }
    }

    #[test]
    fn unknown_keys_beside_a_known_valid_one_pass() {
        let mut v = vector("5.61.1");
        v.signatures.truncate(1);
        v.signatures.insert(0, unknown_signature());
        v.signatures.push(unknown_signature());
        check("5.61.1", &v, None).unwrap();
    }

    #[test]
    fn only_unknown_keys_is_key_unknown() {
        let v = Vector {
            integrity: vector("5.61.1").integrity,
            signatures: vec![unknown_signature(), unknown_signature()],
        };
        let err = check("5.61.1", &v, None).unwrap_err();
        assert_eq!(err.kind(), "registry_key_unknown");
        assert_eq!(
            err.to_string(),
            "svelte@5.61.1 is signed by SHA256:notakeyfuziknows, a key this fuzi does not know — if npm rotated its keys, upgrade fuzi"
        );
    }

    #[test]
    fn no_signatures_is_missing() {
        let v = Vector {
            integrity: vector("5.61.1").integrity,
            signatures: vec![],
        };
        let err = check("5.61.1", &v, None).unwrap_err();
        assert_eq!(err.kind(), "registry_signature_missing");
        assert_eq!(
            err.to_string(),
            "svelte@5.61.1 carries no registry signature"
        );
    }

    #[test]
    fn a_retired_key_is_refused_only_for_a_version_published_after_its_end() {
        let v = vector("4.2.19");
        let at = |s| parse_timestamp(s).unwrap();
        // The real publish time, before the key's end: passes.
        check("4.2.19", &v, Some(at("2024-08-23T16:10:33.537Z"))).unwrap();
        // Just before the end: inside.
        check(
            "4.2.19",
            &v,
            Some(at("2025-01-29T00:00:00.000Z") - Duration::from_millis(1)),
        )
        .unwrap();
        // The end itself, and after: refused (npm passes only
        // `published < expires`).
        for published in [
            at("2025-01-29T00:00:00.000Z"),
            at("2025-01-29T00:00:00.000Z") + Duration::from_millis(1),
        ] {
            let err = check("4.2.19", &v, Some(published)).unwrap_err();
            assert_eq!(err.kind(), "registry_key_expired");
        }
        // The current key has no end.
        check("5.61.1", &vector("5.61.1"), Some(SystemTime::now())).unwrap();
    }

    #[test]
    fn a_key_whose_spki_is_not_p256_does_not_verify() {
        let v = vector("5.61.1");
        let real = NPM_REGISTRY_KEYS[1];
        let mut spki = STANDARD.decode(real.spki_base64).unwrap();
        spki[3] ^= 1; // inside the prefix
        let spki = STANDARD.encode(spki);
        let keys = [RegistryKey {
            spki_base64: Box::leak(spki.into_boxed_str()),
            ..real
        }];
        let err =
            verify_with(&keys, "svelte", "5.61.1", &v.integrity, &v.signatures, None).unwrap_err();
        assert_eq!(err.kind(), "registry_signature_invalid");
        // The real key through the same path verifies (the control).
        verify_with(
            &[real],
            "svelte",
            "5.61.1",
            &v.integrity,
            &v.signatures,
            None,
        )
        .unwrap();
    }

    #[test]
    fn untrusted_fields_render_escaped() {
        const EVIL: &str = "x\u{1b}[2J\nforged\u{202e}";
        for err in [
            FuziError::RegistrySignatureInvalid {
                name: EVIL.into(),
                version: EVIL.into(),
                keyid: EVIL.into(),
            },
            FuziError::RegistrySignatureMissing {
                name: EVIL.into(),
                version: EVIL.into(),
            },
            FuziError::RegistryKeyUnknown {
                name: EVIL.into(),
                version: EVIL.into(),
                keyid: EVIL.into(),
            },
            FuziError::RegistryKeyExpired {
                name: EVIL.into(),
                version: EVIL.into(),
                keyid: EVIL.into(),
                expired: EVIL.into(),
            },
        ] {
            let shown = err.to_string();
            assert_eq!(shown.lines().count(), 1, "{shown:?}");
            assert!(
                !shown.chars().any(fuz_sys::text::is_unprintable),
                "{shown:?}"
            );
            assert_eq!(err.exit_code(), 65);
        }
    }
}
