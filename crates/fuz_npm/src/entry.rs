//! A `package-lock.json` entry as classify reads it: the registry and link
//! entry shapes, npm's dependency-reason flags and the omit predicate over
//! them, and npm's `bin` field (a lock entry's, or a packument version's for
//! the resolver) parsed into the engine's typed bins.
//!
//! npm's lock schema, not the engine's: `classify` builds these, and
//! `build_plan` lowers them into the engine's `InstallPlan`.

use std::collections::BTreeMap;

use fuz_package::{
    BinCommand, BinTarget, Cpu, InstallPath, Libc, LinkTarget, Omit, Os, PlatformToken, json_shape,
    parse_bin_map, parse_bin_pair,
};
use serde_json::Value;

use crate::integrity::Integrity;

/// The materialization target — a registry tarball to fetch and place.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the flags mirror npm's per-entry boolean schema (`dev`, `optional`, `devOptional`, `peer`, `hasInstallScript`) and drive `retained_under` directly"
)]
pub struct RegistryEntry {
    /// Where the entry lands in `node_modules`.
    pub path: InstallPath,
    /// The locked `version` string (metadata; `fuzi verify` matches it against
    /// the materialized `package.json`). `None` for the rare entry npm wrote
    /// without one.
    pub version: Option<String>,
    /// `https://…` tarball URL (validated at classify time).
    pub resolved: String,
    /// sha512 integrity, already selected.
    pub integrity: Integrity,
    /// `os` axis tokens.
    pub os: Vec<PlatformToken<Os>>,
    /// `cpu` axis tokens.
    pub cpu: Vec<PlatformToken<Cpu>>,
    /// `libc` axis tokens.
    pub libc: Vec<PlatformToken<Libc>>,
    /// `hasInstallScript` — reported, never run.
    pub has_install_script: bool,
    /// `dev` dependency-reason flag.
    pub dev: bool,
    /// `optional` dependency-reason flag.
    pub optional: bool,
    /// `devOptional` dependency-reason flag.
    pub dev_optional: bool,
    /// `peer` dependency-reason flag.
    pub peer: bool,
    /// Validated `command → in-package target` bins, linked into
    /// `node_modules/.bin` during materialization. Parsed (not raw): a malformed
    /// or escaping bin was refused at classify time (`RefuseReason::MalformedBin`),
    /// so every pair here is provably safe to chmod + symlink.
    pub bins: BTreeMap<BinCommand, BinTarget>,
}

impl RegistryEntry {
    /// True iff this entry is kept under the given omit set — the one omit
    /// predicate, shared with link entries (which take their target's flags).
    #[must_use]
    pub fn retained_under(&self, omit: &[Omit]) -> bool {
        retained(
            DepFlags {
                dev: self.dev,
                optional: self.optional,
                dev_optional: self.dev_optional,
                peer: self.peer,
            },
            omit,
        )
    }
}

/// An entry's npm dependency-reason flags — the input to [`retained`].
///
/// A registry entry carries them itself; a `link: true` entry carries none, and
/// its flags come from the **target** entry npm writes beside it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the four bools mirror npm's per-entry flag schema 1:1"
)]
pub struct DepFlags {
    /// `dev`.
    pub dev: bool,
    /// `optional`.
    pub optional: bool,
    /// `devOptional` — survives `--omit dev` and `--omit optional` alone.
    pub dev_optional: bool,
    /// `peer`.
    pub peer: bool,
}

/// True iff an entry with `flags` is kept under the omit set.
///
/// `omitted = (Dev∈O && dev) || (Optional∈O && optional)
///            || (Dev∈O && Optional∈O && dev_optional) || (Peer∈O && peer)`
///
/// The engine's one omit predicate
/// ([`CopyFlags::omitted_under`](fuz_package::CopyFlags::omitted_under), which
/// the graph path's placed copies take), over a lock entry's flags: registry
/// entries reach it through [`RegistryEntry::retained_under`], links with
/// their target entry's flags.
#[must_use]
pub fn retained(flags: DepFlags, omit: &[Omit]) -> bool {
    !fuz_package::CopyFlags {
        dev: flags.dev,
        optional: flags.optional,
        dev_optional: flags.dev_optional,
        peer: flags.peer,
        extraneous: false,
    }
    .omitted_under(omit)
}

/// A `link: true` entry fuzi places: a symlink at `path` to a sibling directory.
///
/// Built only by classify, from the link entry (which npm writes as nothing but
/// `resolved` + `link`) and its target entry (which carries the package's
/// `version`, flags, `bin`, and — when it differs from the folder default — `name`).
#[derive(Debug, Clone)]
pub struct LinkEntry {
    /// Where the symlink lands — a depth-1 `node_modules/…` key.
    pub path: InstallPath,
    /// The validated sibling target.
    pub target: LinkTarget,
    /// The target entry's `name`. `None` when npm omitted it, which it does when
    /// the name equals npm's default for the target folder (`nameFromFolder`:
    /// the folder name, `@parent/<folder>` under an `@`-named parent); the
    /// link-target check resolves that default from the disk. Checked against
    /// the target's `package.json` before any network work; an alias link key
    /// may differ from it.
    pub name: Option<String>,
    /// The target entry's `version` (a mismatch with the target's
    /// `package.json` warns; it does not refuse).
    pub version: Option<String>,
    /// The target entry's `hasInstallScript` — reported, never run.
    pub has_install_script: bool,
    /// Validated bins from the target entry's `bin`, linked through the package
    /// link without ever touching the target.
    pub bins: BTreeMap<BinCommand, BinTarget>,
}

/// Parse + validate npm's `bin` field into typed `command → target` pairs.
///
/// npm normalizes `bin` to an object (`{cmd: path}`), read by the engine's
/// [`parse_bin_map`]; the bare-string form (`"bin": "cli.js"`, whose command
/// is the package's *unscoped* name) is npm's own and handled here,
/// defensively for hand-written or odd lockfiles.
///
/// Any **other** present shape — a `bin` that is an array/number/bool, or a
/// non-string target inside the object — is refused, not skipped. npm emits
/// only the two shapes above, so a third is the same "npm never emits this"
/// signal the escaping-target check already refuses on; silently dropping it
/// would instead produce a tree that installs clean and then fails at `vite:
/// command not found`, with nothing in the install output pointing at the
/// cause. An **absent** or explicitly `null` `bin` stays an honest absence (no
/// bins declared) — that is a package with no binaries, not a malformed one.
///
/// Each pair is held to the engine's rules ([`parse_bin_pair`]): a path-bearing
/// command or an escaping/absolute target is something **npm never emits** (an
/// attack or a corrupt lockfile), so it is a refuse-loud `Err` here, not a
/// silent skip. The `.bin`-surface analog of the
/// [`InstallPath::containment`] → `RefuseReason::MalformedInstallPath` gate.
///
/// # Errors
///
/// Returns a teaching detail string naming the offending command, target, or
/// shape.
pub fn parse_bins(
    bin: Option<&Value>,
    path: &InstallPath,
) -> Result<BTreeMap<BinCommand, BinTarget>, String> {
    match bin {
        Some(Value::Object(map)) => parse_bin_map(map),
        Some(Value::String(target)) => {
            let (command, target) = parse_bin_pair(unscoped_name(path.package_portion()), target)?;
            Ok(BTreeMap::from([(command, target)]))
        }
        // Absent or explicitly null — the package declares no binaries.
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(other) => Err(format!(
            "bin is not an object or string ({})",
            json_shape(other)
        )),
    }
}

/// The unscoped package name: `@scope/foo` → `foo`, `foo` → `foo`.
fn unscoped_name(portion: &str) -> &str {
    portion
        .strip_prefix('@')
        .and_then(|rest| rest.split_once('/'))
        .map_or(portion, |(_, name)| name)
}

// The live classification model is `classify::EntryDisposition` (Install / Link /
// SkipOptionalMismatch / Omitted / Skip) plus `classify::RefuseReason`. The
// classify precedence machine maps each entry straight to a disposition, so a
// separate "what kind of entry" enum would be a redundant parallel model.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::IntegrityParse;
    use fuz_package::test_support::sha512_sri;

    /// The npm [`Integrity`] of `data`'s sha512.
    fn integrity_of(data: &[u8]) -> Integrity {
        match Integrity::parse(Some(&sha512_sri(data))) {
            IntegrityParse::Ok(i) => i,
            other => panic!("expected Ok integrity, got {other:?}"),
        }
    }

    // --- F: retained_under truth table ---

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "the four bools mirror the dependency-reason flags under test"
    )]
    fn entry_with(dev: bool, optional: bool, dev_optional: bool, peer: bool) -> RegistryEntry {
        RegistryEntry {
            path: InstallPath::new("node_modules/x"),
            version: None,
            resolved: "https://registry.npmjs.org/x/-/x-1.0.0.tgz".to_string(),
            integrity: integrity_of(b"x"),
            os: vec![],
            cpu: vec![],
            libc: vec![],
            has_install_script: false,
            dev,
            optional,
            dev_optional,
            peer,
            bins: BTreeMap::new(),
        }
    }

    const ALL: &[Omit] = &[];
    const DEV: &[Omit] = &[Omit::Dev];
    const OPT: &[Omit] = &[Omit::Optional];
    const DEV_OPT: &[Omit] = &[Omit::Dev, Omit::Optional];
    const PEER: &[Omit] = &[Omit::Peer];

    #[test]
    fn truth_table_prod_required() {
        let e = entry_with(false, false, false, false);
        assert!(e.retained_under(ALL));
        assert!(e.retained_under(DEV));
        assert!(e.retained_under(OPT));
        assert!(e.retained_under(DEV_OPT));
        assert!(e.retained_under(PEER));
    }

    #[test]
    fn truth_table_dev() {
        let e = entry_with(true, false, false, false);
        assert!(e.retained_under(ALL));
        assert!(!e.retained_under(DEV));
        assert!(e.retained_under(OPT));
        assert!(!e.retained_under(DEV_OPT));
        assert!(e.retained_under(PEER));
    }

    #[test]
    fn truth_table_optional() {
        let e = entry_with(false, true, false, false);
        assert!(e.retained_under(ALL));
        assert!(e.retained_under(DEV));
        assert!(!e.retained_under(OPT));
        assert!(!e.retained_under(DEV_OPT));
        assert!(e.retained_under(PEER));
    }

    #[test]
    fn truth_table_dev_optional() {
        let e = entry_with(false, false, true, false);
        assert!(e.retained_under(ALL));
        assert!(e.retained_under(DEV)); // survives dev alone
        assert!(e.retained_under(OPT)); // survives optional alone
        assert!(!e.retained_under(DEV_OPT)); // only both drop it
        assert!(e.retained_under(PEER));
    }

    #[test]
    fn truth_table_peer() {
        let e = entry_with(false, false, false, true);
        assert!(e.retained_under(ALL));
        assert!(e.retained_under(DEV));
        assert!(e.retained_under(OPT));
        assert!(e.retained_under(DEV_OPT));
        assert!(!e.retained_under(PEER));
    }

    #[test]
    fn truth_table_peer_and_dev() {
        let e = entry_with(true, false, false, true);
        assert!(e.retained_under(ALL));
        assert!(!e.retained_under(DEV)); // dropped by dev
        assert!(e.retained_under(OPT));
        assert!(!e.retained_under(DEV_OPT));
        assert!(!e.retained_under(PEER)); // dropped by peer
    }

    // --- parse_bins (classify-time bin validation) ---

    #[test]
    fn parse_bins_string_form_uses_unscoped_name() {
        let path = InstallPath::new("node_modules/@scope/cli");
        let bins = parse_bins(Some(&serde_json::json!("dist/run.js")), &path).unwrap();
        assert_eq!(
            bins.get(&BinCommand::parse("cli").unwrap())
                .unwrap()
                .as_str(),
            "dist/run.js"
        );
    }

    #[test]
    fn parse_bins_absent_or_null_is_an_honest_absence() {
        // No `bin` at all, and an explicit null, both mean "this package declares
        // no binaries" — the one shape that is genuinely an absence rather than a
        // malformed declaration.
        let path = InstallPath::new("node_modules/x");
        assert!(parse_bins(None, &path).unwrap().is_empty());
        assert!(parse_bins(Some(&Value::Null), &path).unwrap().is_empty());
    }

    #[test]
    fn parse_bins_non_object_non_string_shape_refused() {
        let path = InstallPath::new("node_modules/x");
        let err = parse_bins(Some(&serde_json::json!([1, 2])), &path).unwrap_err();
        assert!(err.contains("not an object or string"), "{err}");
        assert!(err.contains("an array"), "must name the shape: {err}");
    }

    #[test]
    fn parse_bins_refuses_control_or_invisible_characters() {
        // The reviewer's shape: a bin name that clears the screen, forges a
        // line, and flips direction — it would become a file name in `.bin`.
        let path = InstallPath::new("node_modules/picocolors");
        let err = parse_bins(
            Some(&serde_json::json!({"x\u{1b}[2J\nforged\u{202e}": "picocolors.js"})),
            &path,
        )
        .unwrap_err();
        assert!(
            err.contains("command has a control or invisible character"),
            "{err:?}"
        );
        let err =
            parse_bins(Some(&serde_json::json!({"x": "bin/cli\u{200b}.js"})), &path).unwrap_err();
        assert!(
            err.contains("target has a control or invisible character"),
            "{err:?}"
        );
        // The bare-string form's target is held to the same rule.
        assert!(parse_bins(Some(&serde_json::json!("cli\u{3164}.js")), &path).is_err());
    }
}
