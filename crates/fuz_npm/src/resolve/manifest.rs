//! A version's manifest as the resolver reads it, from either of the two
//! places fuzi finds one: a registry document's version entry, or a
//! `package-lock.json` entry.
//!
//! **Dependency edges** follow arborist's `loadDeps`: one edge per name,
//! loaded in the order `peerDependencies` (each optional or not by
//! `peerDependenciesMeta`), `optionalDependencies` after `dependencies`, and
//! (at the root) `devDependencies` last, a later map's edge replacing an
//! earlier one's. So a name in both `dependencies` and
//! `optionalDependencies` is optional only (the `optionalDedupe` rule), a
//! peer also listed as a dependency is a dependency, and a
//! `peerDependenciesMeta` entry with no `peerDependencies` entry is ignored.
//! A bundled name (`bundleDependencies`) is no edge at all: its bytes come
//! from the tarball.
//!
//! **Names are parsed first** ([`PackageName::parse`]): a key the grammar
//! refuses is a [`Dependency::BadName`] and nothing is built from it.
//! **Specs** are classified as npm-package-arg does
//! ([`NpmSpec::classify`]): a version is its exact range, a tag is
//! [`Spec::Tag`], a file, git, URL, or `npm:` alias spec
//! [`Spec::NotRegistry`], and a refusal [`Spec::Invalid`], stricter than npm
//! when it is a named difference ([`RangeError::is_npm_difference`]).

use std::collections::BTreeMap;

use serde_json::Value;

use fuz_package::{
    DepClass, Dependency, DependencyMaps, Manifest, PlatformAxes, Spec, Strictness, libc_tokens,
    parse_bin_pair, parse_cpu_axis, parse_libc_axis, parse_os_axis,
};

use crate::FuziError;
use crate::bin_normalize::registry_bins;
use crate::integrity::{Integrity, IntegrityParse};
use crate::registry::{PackageName, VersionMeta};
use crate::semver::{NpmRange, NpmSemver, NpmSpec, RangeError};

use super::metadata::{NpmExtra, kept_raw};

/// A dependency as npm's types spell it.
pub type NpmDependency = Dependency<NpmSemver, PackageName>;

/// A manifest as npm's types spell it.
pub type NpmManifest = Manifest<NpmSemver, PackageName, NpmExtra>;

/// The detail of a manifest asked for a version with no sha512 integrity.
const NO_SHA512_INTEGRITY: &str = "it has no sha512 integrity";

/// One declared dependency's spec, as the manifest holds it.
#[derive(Debug, Clone, Copy)]
pub enum RawSpec<'a> {
    /// A string, as every real manifest writes one.
    Text(&'a str),
    /// Any other JSON value (a root `package.json` someone hand-wrote).
    Other(&'a Value),
}

/// The edges of one manifest: `entries` in arborist's load order (the
/// module doc), a later entry for a name replacing an earlier one, less the
/// `bundled` names; in name order.
pub fn edges<'a>(
    entries: impl IntoIterator<Item = (&'a str, DepClass, RawSpec<'a>)>,
    bundled: &[String],
) -> Vec<NpmDependency> {
    let mut by_name: BTreeMap<&str, (DepClass, RawSpec<'a>)> = BTreeMap::new();
    for (name, class, spec) in entries {
        by_name.insert(name, (class, spec));
    }
    by_name
        .into_iter()
        .filter(|(name, _)| !bundled.iter().any(|b| b == name))
        .map(|(raw, (class, spec))| match PackageName::parse(raw) {
            Ok(name) => Dependency::Edge {
                name,
                class,
                spec: classify_spec(spec),
            },
            Err(e) => Dependency::BadName {
                raw: raw.to_string(),
                class,
                reason: e.reason.to_string(),
            },
        })
        .collect()
}

/// A dependency map of strings as spec entries.
pub fn text_specs(map: &BTreeMap<String, String>) -> Vec<(&str, RawSpec<'_>)> {
    map.iter()
        .map(|(name, spec)| (name.as_str(), RawSpec::Text(spec.as_str())))
        .collect()
}

/// A dependency map of JSON values as spec entries.
pub fn value_specs(map: &serde_json::Map<String, Value>) -> Vec<(&str, RawSpec<'_>)> {
    map.iter()
        .map(|(name, spec)| {
            let spec = spec.as_str().map_or(RawSpec::Other(spec), RawSpec::Text);
            (name.as_str(), spec)
        })
        .collect()
}

/// The entries of the four dependency maps in arborist's load order: the
/// peers (optional by `peer_optional`), then `prod`, `optional`, and `dev`.
pub fn load_order<'a, S: Copy + 'a>(
    peer: impl IntoIterator<Item = (&'a str, S)>,
    peer_optional: impl Fn(&str) -> bool,
    prod: impl IntoIterator<Item = (&'a str, S)>,
    optional: impl IntoIterator<Item = (&'a str, S)>,
    dev: impl IntoIterator<Item = (&'a str, S)>,
) -> Vec<(&'a str, DepClass, S)> {
    let mut out = Vec::new();
    let (mut required, mut soft) = (Vec::new(), Vec::new());
    for (name, spec) in peer {
        if peer_optional(name) {
            soft.push((name, DepClass::OptionalPeer, spec));
        } else {
            required.push((name, DepClass::Peer, spec));
        }
    }
    out.extend(required);
    out.extend(soft);
    out.extend(prod.into_iter().map(|(n, s)| (n, DepClass::Prod, s)));
    out.extend(
        optional
            .into_iter()
            .map(|(n, s)| (n, DepClass::Optional, s)),
    );
    out.extend(dev.into_iter().map(|(n, s)| (n, DepClass::Dev, s)));
    out
}

/// Whether `meta` (a `peerDependenciesMeta` object, as written) marks
/// `name` optional, by JS truthiness as arborist reads `pm[name]?.optional`.
pub fn meta_marks_optional(meta: Option<&Value>, name: &str) -> bool {
    meta.and_then(|m| m.get(name))
        .and_then(|entry| entry.get("optional"))
        .is_some_and(js_truthy)
}

/// JS truthiness of a JSON value.
fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// Classify one spec (the module doc).
pub fn classify_spec(spec: RawSpec<'_>) -> Spec<NpmSemver> {
    let text = match spec {
        RawSpec::Text(text) => text,
        RawSpec::Other(value) => {
            return Spec::Invalid {
                spec: value.to_string(),
                reason: "it is not a string".to_string(),
                strictness: Strictness::Shared,
            };
        }
    };
    let invalid = |e: &RangeError| Spec::Invalid {
        spec: text.to_string(),
        reason: e.to_string(),
        strictness: if e.is_npm_difference() {
            Strictness::Stricter
        } else {
            Strictness::Shared
        },
    };
    match NpmSpec::classify(text) {
        // npm tests a version spec as a range (`semver.satisfies`), so it is
        // its exact range, written as the requirer wrote it.
        Ok(NpmSpec::Version(_)) => match NpmRange::parse(text) {
            Ok(range) => Spec::Range(range),
            Err(e) => invalid(&e),
        },
        Ok(NpmSpec::Range(range)) => Spec::Range(range),
        Ok(NpmSpec::Tag(tag)) => Spec::Tag { tag },
        Ok(NpmSpec::NotRegistry) => Spec::NotRegistry {
            spec: text.to_string(),
        },
        Err(e) => invalid(&e),
    }
}

/// The platform axes, or the malformed token's detail.
pub fn platform_axes(
    os: &[String],
    cpu: &[String],
    libc: &[String],
) -> Result<PlatformAxes, String> {
    let malformed = |token: String| format!("malformed platform token ({token})");
    Ok(PlatformAxes {
        os: parse_os_axis(os).map_err(malformed)?,
        cpu: parse_cpu_axis(cpu).map_err(malformed)?,
        libc: parse_libc_axis(libc).map_err(malformed)?,
    })
}

/// A registry version entry's manifest, with `libc` from its per-version
/// document (empty when the entry has no `os` or `cpu`, so none was read).
///
/// A `null` element of `libc` is kept as a token no host matches, so the
/// package is placed nowhere rather than everywhere.
///
/// # Errors
///
/// [`FuziError::PackumentMalformed`] when the version has no sha512
/// integrity, a tarball URL the resolved-URL policy refuses, a malformed
/// platform token, an array `bin` with an element that isn't a string, or a
/// normalized bin pair the engine refuses (a control or invisible
/// character).
pub fn registry_manifest(
    name: &PackageName,
    meta: &VersionMeta,
    libc: &[Option<String>],
) -> Result<NpmManifest, FuziError> {
    let malformed = |detail: String| FuziError::PackumentMalformed {
        name: name.to_string(),
        detail: format!("{}: {detail}", meta.version),
    };
    let IntegrityParse::Ok(integrity) = Integrity::parse(meta.dist.integrity.as_deref()) else {
        return Err(malformed(NO_SHA512_INTEGRITY.to_string()));
    };
    let resolved = meta
        .checked_tarball()
        .map_err(|reason| malformed(reason.why()))?
        .to_string();
    let bundled = meta.bundled_names();
    let optional = &meta.optional_dependencies;
    let declared = DependencyMaps {
        dependencies: meta
            .dependencies
            .iter()
            .filter(|(name, _)| !optional.contains_key(*name))
            .map(|(name, spec)| (name.clone(), spec.clone()))
            .collect(),
        optional_dependencies: optional.clone(),
        peer_dependencies: meta.peer_dependencies.clone(),
        dev_dependencies: BTreeMap::new(),
    };
    let peer_dependencies_meta = kept_raw(meta.peer_dependencies_meta.as_ref());
    let deps = declared_edges(&declared, peer_dependencies_meta.as_ref(), &bundled);
    // A `null` anywhere makes the whole list match no detected libc, as the
    // lock side reads it.
    let platform = platform_axes(&meta.os, &meta.cpu, &libc_tokens(libc)).map_err(malformed)?;
    // npm normalizes a picked manifest's `bin` (`bin_normalize`), so the
    // lock, the projection, and the `.bin` link all carry its form.
    let mut bins = BTreeMap::new();
    for (command, target) in registry_bins(name.as_str(), meta.bin.as_ref()).map_err(&malformed)? {
        let (command, target) = parse_bin_pair(&command, &target).map_err(&malformed)?;
        bins.insert(command, target);
    }
    Ok(Manifest {
        deps,
        platform,
        bins,
        extra: NpmExtra {
            integrity,
            resolved,
            has_install_script: meta.has_install_script,
            bundled,
            deprecated: meta.deprecated.clone(),
            engines: kept_raw(meta.engines.as_ref()),
            declared,
            peer_dependencies_meta,
            os: meta.os.clone(),
            cpu: meta.cpu.clone(),
            libc: libc.to_vec(),
            bundled_children: BTreeMap::new(),
        },
    })
}

/// The edges of declared maps (the module doc's load order: peers by
/// `peer_meta`, then `dependencies`, `optional_dependencies`, and
/// `dev_dependencies`, a later map's edge replacing an earlier one's), less
/// the `bundled` names.
pub fn declared_edges(
    maps: &DependencyMaps,
    peer_meta: Option<&Value>,
    bundled: &[String],
) -> Vec<NpmDependency> {
    edges(
        load_order(
            text_specs(&maps.peer_dependencies),
            |n| meta_marks_optional(peer_meta, n),
            text_specs(&maps.dependencies),
            text_specs(&maps.optional_dependencies),
            text_specs(&maps.dev_dependencies),
        ),
        bundled,
    )
}
