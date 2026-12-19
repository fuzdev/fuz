//! The registry's per-package metadata document (a *packument*), as fuzi reads
//! it.
//!
//! Two shapes come from one URL, chosen by `Accept` ([`Doctype`]): the
//! **abbreviated** document (`application/vnd.npm.install-v1+json`: `name`,
//! `dist-tags`, `versions`, `modified`) and the **full** one
//! (`application/json`), which adds `time` — each version's publish time —
//! among much else fuzi doesn't read.
//!
//! **Unknown fields are ignored**, a deliberate exception to the workspace's
//! `deny_unknown_fields` for input. This is a third party's wire format, which
//! adds fields on its own schedule (`attestations`, `npm-signature`,
//! `fileCount`, `funding`, … are there today and unread); refusing every
//! packument the day the registry adds one would break every install with no
//! security gained, since a field fuzi doesn't read changes nothing it does.
//! What fuzi does rely on is checked at load ([`Packument::from_json`]): the
//! name is the one asked for, every version key is a version and matches its
//! entry's `version`, every `dist.integrity` parses, and every timestamp the
//! release cooldown reads (`modified`, `time.<version>`) is one.
//!
//! A third shape is the **per-version** document (`<registry>/<name>/<version>`,
//! [`VersionDocument`]): one version's manifest as the full document holds
//! it, `libc` included, which the abbreviated document lacks.
//!
//! The field types follow what the registry serves, not what npm's docs
//! promise — measured over a large sample of real packuments: `bin` is a map or a
//! single path (kept raw, as npm's normalization reads any shape),
//! `deprecated` a string or (rarely) a bool, `engines` an object,
//! array, or string (kept as raw JSON: fuzi checks no engines), and `libc` can
//! hold a `null` element. An abbreviated document carries no `libc` at all
//! (none seen); only the full one does.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use fuz_package::Json;
use serde::{Deserialize, Deserializer};

use super::name::PackageName;
use crate::classify::{RefuseReason, resolved_refusal};
use crate::integrity::{Integrity, IntegrityParse};
use crate::semver::NpmVersion;

/// npm's `Accept` for the abbreviated document (pacote's `corgiDoc`).
pub const ACCEPT_ABBREVIATED: &str =
    "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*";

/// npm's `Accept` for the full document (pacote's `fullDoc`).
pub const ACCEPT_FULL: &str = "application/json";

/// The largest abbreviated document fuzi reads, decoded: 32 MiB. The largest
/// measured is ~10 MiB (`typescript`'s ~8.8 MB among them), so the cap is
/// headroom, not a fit.
pub const MAX_ABBREVIATED_SIZE: u64 = 32 * 1024 * 1024;

/// The largest full document fuzi reads, decoded: 64 MiB. The largest
/// measured is ~39 MB (`vite`).
pub const MAX_FULL_SIZE: u64 = 64 * 1024 * 1024;

/// A field's value when the field is present, `null` included (`Some`);
/// with `#[serde(default)]`, an absent field stays `None`.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Json>, D::Error> {
    Json::deserialize(d).map(Some)
}

/// A version's `dependencies` as served, with the order of their names.
///
/// The names are in the order JS's `Object.keys` gives them (array-index
/// names first, ascending, then the document's order), which npm's
/// `bundleDependencies: true` copies. A repeated name keeps its first place
/// and its last spec, as `JSON.parse` leaves it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencySpecs {
    specs: BTreeMap<String, String>,
    keys: Vec<String>,
}

impl DependencySpecs {
    /// The names in `Object.keys` order.
    #[must_use]
    pub fn keys_in_order(&self) -> &[String] {
        &self.keys
    }
}

impl std::ops::Deref for DependencySpecs {
    type Target = BTreeMap<String, String>;

    fn deref(&self) -> &Self::Target {
        &self.specs
    }
}

impl<'de> Deserialize<'de> for DependencySpecs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let Json::Object(members) = Json::deserialize(d)? else {
            return Err(D::Error::custom(
                "invalid type: expected a map of names to specs",
            ));
        };
        let mut order = crate::js_json::JsObject::default();
        let mut specs = BTreeMap::new();
        for (name, spec) in members {
            let Json::String(spec) = spec else {
                return Err(D::Error::custom(format!(
                    "invalid type: {}, expected a string",
                    spec.shape()
                )));
            };
            order.set(name.clone(), ());
            specs.insert(name, spec);
        }
        Ok(Self {
            specs,
            keys: order.keys(),
        })
    }
}

/// The largest per-version document fuzi reads, decoded: 4 MiB.
///
/// The largest single version measured, over the versions of every full document in a
/// working npm cache (some 1700 packages), is ~270 KB (`vite` 2.x, which
/// carries its bundled licenses), so the cap is headroom over that.
pub const MAX_VERSION_DOCUMENT_SIZE: u64 = 4 * 1024 * 1024;

/// Which of the registry's two documents for a package.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, Deserialize,
)]
pub enum Doctype {
    /// The abbreviated ("corgi") document: what resolution needs.
    #[serde(rename = "abbrev")]
    Abbreviated,
    /// The full document: adds `time`, each version's publish time.
    #[serde(rename = "full")]
    Full,
}

impl Doctype {
    /// The `Accept` header that asks the registry for this document.
    #[must_use]
    pub const fn accept(self) -> &'static str {
        match self {
            Self::Abbreviated => ACCEPT_ABBREVIATED,
            Self::Full => ACCEPT_FULL,
        }
    }

    /// The tag in the cache file name (`<name>.<tag>.json`).
    #[must_use]
    pub const fn file_tag(self) -> &'static str {
        match self {
            Self::Abbreviated => "abbrev",
            Self::Full => "full",
        }
    }

    /// The decoded-size cap for this document.
    #[must_use]
    pub const fn max_size(self) -> u64 {
        match self {
            Self::Abbreviated => MAX_ABBREVIATED_SIZE,
            Self::Full => MAX_FULL_SIZE,
        }
    }
}

/// A package's registry metadata. Unknown fields are ignored (module doc).
#[derive(Debug, Clone, Deserialize)]
pub struct Packument {
    /// The package name — checked against the one asked for.
    pub name: String,
    /// Tag → version (`latest`, `next`, …).
    #[serde(rename = "dist-tags", default)]
    pub dist_tags: BTreeMap<String, String>,
    /// Version → that version's metadata. Absent (an unpublished package)
    /// reads as empty.
    #[serde(default)]
    pub versions: BTreeMap<String, VersionMeta>,
    /// When anything in the document last changed (both shapes carry it).
    #[serde(default)]
    pub modified: Option<String>,
    /// The full document's publish times: `created`, `modified`, and one key
    /// per version. Raw JSON, since an unpublished package's `unpublished`
    /// key holds an object; [`Packument::published_at`] reads a version's.
    #[serde(default)]
    pub time: Option<BTreeMap<String, serde_json::Value>>,
}

/// One version's metadata, as the registry serves it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionMeta {
    /// The version — equal to its key in [`Packument::versions`].
    pub version: String,
    /// Runtime dependencies: name → range, and their order
    /// (`bundleDependencies: true` bundles them in it).
    #[serde(default)]
    pub dependencies: DependencySpecs,
    /// Optional dependencies: name → range.
    #[serde(default)]
    pub optional_dependencies: BTreeMap<String, String>,
    /// Peer dependencies: name → range.
    #[serde(default)]
    pub peer_dependencies: BTreeMap<String, String>,
    /// Per-peer flags, as served (raw: a lock writes it back as it is, and
    /// a peer is optional by JS truthiness of `.optional`, as arborist reads
    /// it).
    #[serde(default)]
    pub peer_dependencies_meta: Option<serde_json::Value>,
    /// Development dependencies (the abbreviated document carries them; a
    /// resolver reads them for the root only).
    #[serde(default)]
    pub dev_dependencies: BTreeMap<String, String>,
    /// The executables the package ships, as served (a map, a path, an
    /// array of paths, or another shape npm drops), object members in
    /// document order: npm's normalization reads that order
    /// (`registry_bins`).
    #[serde(default)]
    pub bin: Option<Json>,
    /// The operating systems it supports (npm's `os`, `!`-negations included).
    #[serde(default)]
    pub os: Vec<String>,
    /// The CPU architectures it supports.
    #[serde(default)]
    pub cpu: Vec<String>,
    /// The libcs it supports. A `null` element is what the registry holds for
    /// some packages; it is kept, not guessed at.
    #[serde(default)]
    pub libc: Vec<Option<String>>,
    /// `engines`, as served (an object, array, or string; fuzi checks none).
    #[serde(default)]
    pub engines: Option<serde_json::Value>,
    /// The deprecation as served: a message or a bare `true`, `None` when
    /// not deprecated — npm's truthiness (`!mani.deprecated` in
    /// npm-pick-manifest): absent, `false`, `null`, and the empty string.
    #[serde(default, deserialize_with = "deprecation")]
    pub deprecated: Option<Deprecation>,
    /// Whether the package declares an install script (fuzi never runs one).
    #[serde(default)]
    pub has_install_script: bool,
    /// The names its tarball carries rather than the registry
    /// (`bundleDependencies`), as served, members in document order: an
    /// array, `true` (every dependency), an object, or `false`. Read through
    /// [`VersionMeta::bundled_names`].
    /// `null` is present (`Some(Json::Null)`): npm reads the misspelling
    /// only when this field is `undefined`, and `null` bundles nothing.
    #[serde(default, deserialize_with = "present")]
    pub bundle_dependencies: Option<Json>,
    /// The `bundledDependencies` spelling, read only when
    /// `bundleDependencies` is absent (npm's normalization).
    #[serde(default)]
    pub bundled_dependencies: Option<Json>,
    /// Where the tarball is and how it is checked.
    pub dist: Dist,
}

/// A version's deprecation, as its manifest writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deprecation {
    /// A message (never empty: an empty one is no deprecation).
    Message(String),
    /// A bare `true`.
    Flag,
}

impl Deprecation {
    /// The message: empty for a bare `true`.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Message(message) => message,
            Self::Flag => "",
        }
    }
}

/// A version's `dist`.
#[derive(Debug, Clone, Deserialize)]
pub struct Dist {
    /// The tarball URL, private: [`VersionMeta::checked_tarball`] is its one
    /// reader, so nothing reaches it unchecked.
    tarball: String,
    /// The SRI integrity, as served (an old version may carry only `shasum`).
    /// Kept as written: it is part of the message the registry signs.
    #[serde(default)]
    pub integrity: Option<String>,
    /// The legacy sha1 hex.
    #[serde(default)]
    pub shasum: Option<String>,
    /// The registry's ECDSA signatures over `<name>@<version>:<integrity>`.
    #[serde(default)]
    pub signatures: Vec<RegistrySignature>,
}

/// One `dist.signatures` entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RegistrySignature {
    /// `SHA256:` and the unpadded base64 of the signing key's SHA-256
    /// fingerprint.
    pub keyid: String,
    /// The DER signature, base64.
    pub sig: String,
}

/// `deprecated` as a string, or a bool (`true` with no message), or `null`.
fn deprecation<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Deprecation>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Message(String),
        Flag(bool),
    }
    Ok(match Option::<Raw>::deserialize(deserializer)? {
        // An empty message is falsy in JS: not deprecated.
        Some(Raw::Message(message)) if message.is_empty() => None,
        Some(Raw::Message(message)) => Some(Deprecation::Message(message)),
        Some(Raw::Flag(true)) => Some(Deprecation::Flag),
        Some(Raw::Flag(false)) | None => None,
    })
}

impl Packument {
    /// Parse a document fetched (or cached) for `name`, and check what fuzi
    /// relies on (module doc).
    ///
    /// # Errors
    ///
    /// The detail for [`FuziError::PackumentMalformed`](crate::FuziError::PackumentMalformed):
    /// the parser's message, or the check that refused.
    pub fn from_json(body: &[u8], name: &PackageName) -> Result<Self, String> {
        let packument: Self = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        packument.check(name)?;
        Ok(packument)
    }

    /// The load-time checks.
    fn check(&self, name: &PackageName) -> Result<(), String> {
        if self.name != name.as_str() {
            return Err(format!(
                "it names {:?}, not the package asked for",
                self.name
            ));
        }
        if let Some(modified) = &self.modified
            && parse_timestamp(modified).is_none()
        {
            return Err(format!("`modified` {modified:?} is not a timestamp"));
        }
        for (key, meta) in &self.versions {
            // A version npm reads, spelled canonically (no `v`, no
            // surrounding whitespace).
            if NpmVersion::parse(key).map_or(true, |v| v.to_string() != *key) {
                return Err(format!("version key {key:?} is not a version"));
            }
            if meta.version != *key {
                return Err(format!(
                    "version key {key:?} holds version {:?}",
                    meta.version
                ));
            }
            if let IntegrityParse::Malformed(why) = Integrity::parse(meta.dist.integrity.as_deref())
            {
                return Err(format!("{key}: integrity does not parse: {why}"));
            }
            if let Some(time) = &self.time
                && let Some(published) = time.get(key)
                && published.as_str().and_then(parse_timestamp).is_none()
            {
                return Err(format!(
                    "{key}: publish time {published} is not a timestamp"
                ));
            }
        }
        Ok(())
    }

    /// `modified` as a time (checked at load, so `None` only when absent).
    #[must_use]
    pub fn modified_at(&self) -> Option<SystemTime> {
        self.modified.as_deref().and_then(parse_timestamp)
    }

    /// When `version` was published — the full document's `time.<version>`;
    /// `None` from an abbreviated document, which has no `time`.
    #[must_use]
    pub fn published_at(&self, version: &str) -> Option<SystemTime> {
        self.time
            .as_ref()?
            .get(version)?
            .as_str()
            .and_then(parse_timestamp)
    }
}

impl VersionMeta {
    /// The names this version bundles, as npm normalizes the field before
    /// resolving (`@npmcli/package-json`'s `bundledDependencies` and
    /// `bundleDependencies` steps, which pacote runs on every registry
    /// manifest) and writes it to `package-lock.json`: `bundleDependencies`,
    /// else `bundledDependencies`; an array as its string elements in their
    /// order, repeats kept; `true` as the `dependencies` names in
    /// `Object.keys` order; an object as its keys in that order; anything
    /// else as none. An array's other elements are left out, where npm keeps
    /// them (they bundle nothing: npm matches names against them).
    #[must_use]
    pub fn bundled_names(&self) -> Vec<String> {
        let field = self
            .bundle_dependencies
            .as_ref()
            .or(self.bundled_dependencies.as_ref());
        match field {
            Some(Json::Array(items)) => items
                .iter()
                .filter_map(|item| match item {
                    Json::String(name) => Some(name.clone()),
                    _ => None,
                })
                .collect(),
            Some(Json::Bool(true)) => self.dependencies.keys_in_order().to_vec(),
            Some(Json::Object(members)) => {
                let mut keys = crate::js_json::JsObject::default();
                for (name, _) in members {
                    keys.set(name.clone(), ());
                }
                keys.keys()
            }
            _ => Vec::new(),
        }
    }

    /// `dist.tarball`, once it passes the same policy a lockfile's `resolved`
    /// does (`https` to a public host). Nothing may fetch a packument's
    /// tarball URL without it.
    ///
    /// # Errors
    ///
    /// The [`RefuseReason`] the policy gives (`non_https_resolved`,
    /// `blocked_resolved_host`, …), for the caller to raise as a
    /// [`Refusal`](crate::Refusal).
    pub fn checked_tarball(&self) -> Result<&str, RefuseReason> {
        resolved_refusal(&self.dist.tarball).map_or(Ok(self.dist.tarball.as_str()), Err)
    }
}

/// One version's own document (`<registry>/<name>/<version>`).
///
/// The version's manifest, as the full document holds it. fuzi reads it for
/// `libc`, which only the full shapes carry. Unknown fields are ignored
/// (module doc).
#[derive(Debug, Clone, Deserialize)]
pub struct VersionDocument {
    /// The package name — checked against the one asked for.
    pub name: String,
    /// The version's manifest.
    #[serde(flatten)]
    pub meta: VersionMeta,
}

/// The detail of a per-version document whose integrity disagrees with the
/// package document's.
pub const VERSION_INTEGRITY_DIFFERS: &str =
    "the version document's integrity differs from the package document's";

impl VersionDocument {
    /// Parse a document fetched (or cached) for `name@version`, and check
    /// what fuzi relies on: the name and version are the ones asked for, and
    /// `dist.integrity` is exactly `integrity`, the package document's for
    /// the version (a document with none differs).
    ///
    /// # Errors
    ///
    /// The detail for [`FuziError::PackumentMalformed`](crate::FuziError::PackumentMalformed);
    /// [`VERSION_INTEGRITY_DIFFERS`] when only the integrity is wrong.
    pub fn from_json(
        body: &[u8],
        name: &PackageName,
        version: &NpmVersion,
        integrity: &str,
    ) -> Result<Self, String> {
        let document: Self = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        if document.name != name.as_str() {
            return Err(format!(
                "the version document names {:?}, not the package asked for",
                document.name
            ));
        }
        let version = version.to_string();
        if document.meta.version != version {
            return Err(format!(
                "the version document for {version:?} holds version {:?}",
                document.meta.version
            ));
        }
        if document.meta.dist.integrity.as_deref() != Some(integrity) {
            return Err(VERSION_INTEGRITY_DIFFERS.to_string());
        }
        Ok(document)
    }
}

/// Where a release cooldown gets a package's publish times from, by the rule
/// the abbreviated document allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishTimes {
    /// The abbreviated document's `modified` is at least the window old, and
    /// no version can be newer than the document that lists it: every version
    /// is outside the window, with no further fetch.
    AllOutsideWindow,
    /// Something changed within the window (or `modified` is absent or in the
    /// future): the package's full document has each version's publish time.
    FullDocument,
}

/// Decide [`PublishTimes`] for a package from its abbreviated document,
/// measured at `now` against a cooldown `window`. No policy here — the
/// resolver applies one.
#[must_use]
pub fn publish_times(abbreviated: &Packument, window: Duration, now: SystemTime) -> PublishTimes {
    match abbreviated
        .modified_at()
        .and_then(|modified| now.duration_since(modified).ok())
    {
        Some(age) if age >= window => PublishTimes::AllOutsideWindow,
        _ => PublishTimes::FullDocument,
    }
}

/// Parse a registry timestamp, the one form the registry writes.
///
/// RFC 3339 in UTC: `YYYY-MM-DDTHH:MM:SS`, an optional fraction of up to nine
/// digits, and `Z`. Dates before 1970 are refused (no package predates npm).
#[must_use]
pub fn parse_timestamp(text: &str) -> Option<SystemTime> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    if b[16] != b':' || *b.last()? != b'Z' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<u32> {
        let digits = text.get(range)?;
        if !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let fraction = &text[19..text.len() - 1];
    let nanos = match fraction.strip_prefix('.') {
        None if fraction.is_empty() => 0,
        Some(digits)
            if (1..=9).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit()) =>
        {
            let scale = 10_u32.pow(9 - u32::try_from(digits.len()).ok()?);
            digits.parse::<u32>().ok()? * scale
        }
        _ => return None,
    };
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 || year < 1970 {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    let seconds =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second);
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(u64::try_from(seconds).ok()?, nanos))
}

/// Write `time` as a registry timestamp at second precision
/// (`YYYY-MM-DDTHH:MM:SSZ`), [`parse_timestamp`]'s inverse for whole seconds.
/// A time before 1970 writes as the epoch.
#[must_use]
pub fn format_timestamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX / 2);
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (Howard
/// Hinnant's `civil_from_days`, [`days_from_civil`]'s inverse).
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// Days in `month` of `year` (Gregorian).
const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_from_march = (month as i64 + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(raw: &str) -> PackageName {
        PackageName::parse(raw).unwrap()
    }

    const SHA512: &str = "sha512-2YU/U7NOZETqZwyug2CM/tGF361yMEq6XwRvs1pArKGUixpLTbPKUN8oFuDi26Vtzj0QDuullT3NEAuRW4j0FQ==";

    fn doc(extra_version_fields: &str) -> String {
        format!(
            r#"{{"name":"a","dist-tags":{{"latest":"1.0.0"}},"modified":"2026-12-15T08:09:34.943Z",
            "versions":{{"1.0.0":{{"name":"a","version":"1.0.0",{extra_version_fields}
            "dist":{{"tarball":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"{SHA512}","shasum":"00","fileCount":1}}}}}},
            "unknownTopLevel":{{"x":1}}}}"#
        )
    }

    #[test]
    fn a_minimal_document_parses_ignoring_unknown_fields() {
        let p = Packument::from_json(doc(r#""funding":"x","#).as_bytes(), &name("a")).unwrap();
        assert_eq!(p.dist_tags["latest"], "1.0.0");
        let v = &p.versions["1.0.0"];
        assert_eq!(v.dist.integrity.as_deref(), Some(SHA512));
        assert!(v.dist.signatures.is_empty());
        assert!(v.deprecated.is_none());
        assert!(!v.has_install_script);
        assert!(p.time.is_none());
        assert!(p.modified_at().is_some());
    }

    /// A real abbreviated document — svelte's, trimmed to two versions, as
    /// the registry served it to npm.
    const SVELTE_ABBREVIATED: &[u8] = include_bytes!("testdata/svelte.abbrev.json");

    #[test]
    fn a_real_abbreviated_document_parses() {
        let p = Packument::from_json(SVELTE_ABBREVIATED, &name("svelte")).unwrap();
        assert_eq!(p.dist_tags["latest"], "5.61.1");
        assert!(p.time.is_none());
        assert!(p.modified_at().is_some());
        let v = &p.versions["5.61.1"];
        assert_eq!(v.dependencies["acorn"], "^8.18.0");
        assert_eq!(v.dist.signatures.len(), 2);
        assert_eq!(
            v.checked_tarball().unwrap(),
            "https://registry.npmjs.org/svelte/-/svelte-5.61.1.tgz"
        );
        assert!(matches!(
            Integrity::parse(v.dist.integrity.as_deref()),
            IntegrityParse::Ok(_)
        ));
        assert_eq!(p.versions["4.2.19"].dist.signatures.len(), 1);
    }

    /// `peerDependenciesMeta` is kept raw: any shape parses, and the
    /// resolver reads it by JS truthiness.
    #[test]
    fn peer_dependencies_meta_parses_in_any_shape() {
        for (field, want) in [
            (r#""peerDependenciesMeta":null,"#, None),
            (
                r#""peerDependenciesMeta":{"p":{"optional":"yes"}},"#,
                Some(serde_json::json!({"p": {"optional": "yes"}})),
            ),
        ] {
            let p = Packument::from_json(doc(field).as_bytes(), &name("a")).unwrap();
            assert_eq!(p.versions["1.0.0"].peer_dependencies_meta, want, "{field}");
        }
    }

    #[test]
    fn the_wire_shapes_the_registry_serves() {
        let fields = r#""bin":"./cli.js","deprecated":true,"engines":["node >=0.6"],
            "libc":[null,"glibc"],"os":["linux"],"cpu":["x64"],"hasInstallScript":true,
            "peerDependencies":{"p":"^1"},"peerDependenciesMeta":{"p":{"optional":true,"other":1}},
            "optionalDependencies":{"o":"1"},"dependencies":{"d":"^2"},"#;
        let p = Packument::from_json(doc(fields).as_bytes(), &name("a")).unwrap();
        let v = &p.versions["1.0.0"];
        assert_eq!(v.bin, Some(Json::String("./cli.js".into())));
        assert_eq!(v.deprecated, Some(Deprecation::Flag));
        assert_eq!(v.libc, vec![None, Some("glibc".into())]);
        assert!(v.has_install_script);
        assert_eq!(
            v.peer_dependencies_meta,
            Some(serde_json::json!({"p": {"optional": true, "other": 1}}))
        );
        assert_eq!(v.dependencies["d"], "^2");
        assert_eq!(v.optional_dependencies["o"], "1");
        let p = Packument::from_json(
            doc(r#""bin":{"x":"b.js"},"deprecated":false,"#).as_bytes(),
            &name("a"),
        )
        .unwrap();
        let v = &p.versions["1.0.0"];
        assert_eq!(
            v.bin,
            Some(Json::Object(vec![(
                "x".into(),
                Json::String("b.js".into())
            )]))
        );
        assert!(v.deprecated.is_none());
        // npm's truthiness: an empty message is not deprecated, a message is.
        for (field, deprecated) in [
            (r#""deprecated":"","#, None),
            (r#""deprecated":null,"#, None),
            (
                r#""deprecated":"use b","#,
                Some(Deprecation::Message("use b".into())),
            ),
        ] {
            let p = Packument::from_json(doc(field).as_bytes(), &name("a")).unwrap();
            assert_eq!(p.versions["1.0.0"].deprecated, deprecated, "{field}");
        }
    }

    #[test]
    fn bundled_names_follow_npms_normalization() {
        let names = |fields: &str| {
            let p = Packument::from_json(doc(fields).as_bytes(), &name("a")).unwrap();
            p.versions["1.0.0"].bundled_names()
        };
        // Declared order, repeats kept; `true` and an object in
        // `Object.keys` order (an array-index name first).
        let deps = r#""dependencies":{"y":"2","x":"1","7":"1","y":"3"},"#;
        assert_eq!(
            names(r#""bundleDependencies":["y","x",1,"y"],"#),
            ["y", "x", "y"]
        );
        assert_eq!(
            names(&format!(r#"{deps}"bundleDependencies":true,"#)),
            ["7", "y", "x"]
        );
        assert_eq!(
            names(r#""bundleDependencies":{"z":"1","a":"2","3":"x"},"#),
            ["3", "z", "a"]
        );
        assert!(names(r#""bundleDependencies":false,"#).is_empty());
        assert!(names(&format!(r#"{deps}"bundleDependencies":"x","#)).is_empty());
        // The misspelling counts only when the right spelling is absent.
        assert_eq!(names(r#""bundledDependencies":["q"],"#), ["q"]);
        assert!(names(r#""bundleDependencies":[],"bundledDependencies":["q"],"#).is_empty());
        // `null` is present for npm: the misspelling is not read.
        assert!(names(r#""bundleDependencies":null,"bundledDependencies":["q"],"#).is_empty());
        assert!(names(&format!(r#"{deps}"bundleDependencies":null,"#)).is_empty());
        assert!(names("").is_empty());
    }

    #[test]
    fn a_version_document_is_checked_against_what_was_asked() {
        let body = format!(
            r#"{{"name":"a","version":"1.0.0","libc":["glibc"],"readme":"x",
            "dist":{{"tarball":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"{SHA512}"}}}}"#
        );
        let v = |text: &str| NpmVersion::parse(text).unwrap();
        let d =
            VersionDocument::from_json(body.as_bytes(), &name("a"), &v("1.0.0"), SHA512).unwrap();
        assert_eq!(d.meta.libc, vec![Some("glibc".into())]);
        assert_eq!(d.meta.dist.integrity.as_deref(), Some(SHA512));
        let refuse = |body: &str, who: &str, version: &str, want: &str| {
            let err = VersionDocument::from_json(body.as_bytes(), &name(who), &v(version), SHA512)
                .unwrap_err();
            assert!(err.contains(want), "{err}");
        };
        refuse(&body, "b", "1.0.0", "not the package asked for");
        refuse(&body, "a", "1.0.1", "holds version");
        for other in [
            body.replace(SHA512, "sha512-notbase64!"),
            body.replace(&format!(r#","integrity":"{SHA512}""#), ""),
        ] {
            assert_eq!(
                VersionDocument::from_json(other.as_bytes(), &name("a"), &v("1.0.0"), SHA512)
                    .unwrap_err(),
                VERSION_INTEGRITY_DIFFERS
            );
        }
        refuse("[]", "a", "1.0.0", "expected");
    }

    #[test]
    fn checks_refuse_what_fuzi_relies_on() {
        let refuse = |body: String, who: &str, want: &str| {
            let err = Packument::from_json(body.as_bytes(), &name(who)).unwrap_err();
            assert!(err.contains(want), "{err}");
        };
        refuse(doc(""), "b", "not the package asked for");
        refuse(
            doc("").replace("\"1.0.0\":{", "\"one\":{"),
            "a",
            "not a version",
        );
        // npm's reading, spelled canonically, with numbers npm reads exactly.
        for key in [
            "v1.0.0",
            " 1.0.0",
            "9007199254740992.0.0",
            "1.0.0-9007199254740992",
        ] {
            refuse(
                doc("")
                    .replace("\"1.0.0\":{", &format!("{key:?}:{{"))
                    .replace("\"version\":\"1.0.0\"", &format!("\"version\":{key:?}")),
                "a",
                "not a version",
            );
        }
        refuse(
            doc("").replace("\"version\":\"1.0.0\"", "\"version\":\"1.0.1\""),
            "a",
            "holds version",
        );
        refuse(
            doc("").replace(SHA512, "sha512-notbase64!"),
            "a",
            "integrity does not parse",
        );
        refuse(
            doc("").replace("2026-12-15T08:09:34.943Z", "yesterday"),
            "a",
            "is not a timestamp",
        );
        refuse(
            doc("").replace("\"modified\"", "\"time\":{\"1.0.0\":\"soon\"},\"modified\""),
            "a",
            "publish time",
        );
        refuse("not json".into(), "a", "expected");
        refuse(doc("").replace("\"dist\":", "\"distx\":"), "a", "dist");
    }

    #[test]
    fn a_sha1_only_or_absent_integrity_is_not_malformed() {
        // An old version may carry only `shasum`: the resolver refuses to
        // select it, but the document is well-formed.
        let body = doc("").replace(&format!(",\"integrity\":\"{SHA512}\""), "");
        let p = Packument::from_json(body.as_bytes(), &name("a")).unwrap();
        assert!(p.versions["1.0.0"].dist.integrity.is_none());
        let body = doc("").replace(SHA512, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert!(Packument::from_json(body.as_bytes(), &name("a")).is_ok());
    }

    #[test]
    fn full_document_times() {
        let body = doc("").replace(
            "\"modified\"",
            r#""time":{"created":"2020-01-01T00:00:00.000Z","1.0.0":"2026-12-14T00:00:00Z","unpublished":{"time":"x"}},"modified""#,
        );
        let p = Packument::from_json(body.as_bytes(), &name("a")).unwrap();
        assert_eq!(
            p.published_at("1.0.0"),
            Some(SystemTime::UNIX_EPOCH + Duration::from_hours(499_224))
        );
        assert_eq!(p.published_at("2.0.0"), None);
    }

    #[test]
    fn timestamps_format_back_at_second_precision() {
        for text in [
            "1970-01-01T00:00:00Z",
            "2000-02-29T23:59:59Z",
            "2026-12-15T08:09:34Z",
            "2100-03-01T12:00:00Z",
        ] {
            assert_eq!(format_timestamp(parse_timestamp(text).unwrap()), text);
        }
        assert_eq!(
            format_timestamp(parse_timestamp("2026-12-15T08:09:34.943Z").unwrap()),
            "2026-12-15T08:09:34Z"
        );
    }

    #[test]
    fn timestamps() {
        let at = |s| parse_timestamp(s);
        let secs = |n| Some(SystemTime::UNIX_EPOCH + Duration::from_secs(n));
        assert_eq!(at("1970-01-01T00:00:00Z"), secs(0));
        assert_eq!(at("2000-03-01T00:00:00Z"), secs(951_868_800));
        assert_eq!(at("2024-02-29T12:00:00Z"), secs(1_709_208_000));
        assert_eq!(
            at("2026-12-15T08:09:34.943Z"),
            Some(SystemTime::UNIX_EPOCH + Duration::new(1_797_322_174, 943_000_000))
        );
        for bad in [
            "2026-12-15T08:09:34",
            "2026-12-15 08:09:34Z",
            "2026-13-01T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2026-12-15T24:00:00Z",
            "2026-12-15T08:09:34.Z",
            "2026-12-15T08:09:34.1234567890Z",
            "2026-12-15T08:09:34+00:00",
            "1969-12-31T23:59:59Z",
            "+026-12-15T08:09:34Z",
            "",
        ] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn publish_times_follow_modified() {
        const DAY: Duration = Duration::from_hours(24);
        let p = Packument::from_json(doc("").as_bytes(), &name("a")).unwrap();
        let modified = p.modified_at().unwrap();
        assert_eq!(
            publish_times(&p, DAY, modified + DAY),
            PublishTimes::AllOutsideWindow
        );
        assert_eq!(
            publish_times(&p, DAY, modified + DAY - Duration::from_millis(1)),
            PublishTimes::FullDocument
        );
        // A `modified` in the future proves nothing.
        assert_eq!(
            publish_times(&p, DAY, modified - DAY),
            PublishTimes::FullDocument
        );
        let mut absent = p;
        absent.modified = None;
        assert_eq!(
            publish_times(&absent, DAY, modified + DAY * 30),
            PublishTimes::FullDocument
        );
    }

    #[test]
    fn a_tarball_url_passes_the_resolved_policy_first() {
        let mut p = Packument::from_json(doc("").as_bytes(), &name("a")).unwrap();
        let v = p.versions.get_mut("1.0.0").unwrap();
        assert_eq!(
            v.checked_tarball().unwrap(),
            "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
        );
        for (url, code) in [
            ("http://registry.npmjs.org/a.tgz", "non_https_resolved"),
            ("https://169.254.169.254/a.tgz", "blocked_resolved_host"),
            ("https://localhost/a.tgz", "blocked_resolved_host"),
            (
                "https://metadata.google.internal/a.tgz",
                "blocked_resolved_host",
            ),
            ("git+https://x.com/a.git", "git_dep"),
            ("file:../a.tgz", "file_dep"),
        ] {
            v.dist.tarball = url.into();
            assert_eq!(v.checked_tarball().unwrap_err().code(), code, "{url}");
        }
    }
}
