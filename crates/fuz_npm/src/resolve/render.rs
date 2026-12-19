//! A refused resolve as fuzi prints it: each refusal's approved text, then
//! the one combined allowance block; the `--json` shape; the exit code.
//!
//! Every payload string is escaped where it is printed (a range as written,
//! a spec, a key, a reason fragment); a range that displays as nothing (the
//! empty spec) prints as `""`, so it can't vanish from a sentence. The
//! refusals print in the core's order (the root's first, then by name),
//! except that the conflicts the allowance block answers (line and range
//! conflicts, a too-narrow allowance) come last, so the block follows the
//! text that introduces it. With one conflict text the block follows it
//! directly (a line conflict's or a too-narrow allowance's last line ends
//! in a colon); with several, each stands alone, no colon, and one
//! `Allow them in package.json:` line introduces the block.
//!
//! A refusal kind is a [`RefusalKind`]: a line or range conflict under an
//! allowance that leaves a requirement unanswered is `allowance_too_narrow`.

use std::fmt::{self, Write as _};
use std::time::SystemTime;

use serde::Serialize;

use fuz_package::{
    AllowanceBlock, DepClass, HeldBack, RangeNeed, Refused, Requirement, Requirer, ResolveRefusal,
    Slot, Unusable,
};
use fuz_sys::text::escape_untrusted;

use crate::registry::{PackageName, format_timestamp};
use crate::semver::{NpmRange, NpmSemver, VersionLine};

/// A refused resolve as npm's types spell it.
pub type NpmRefused = Refused<NpmSemver, PackageName>;

/// One refusal as npm's types spell it.
pub type NpmRefusal = ResolveRefusal<NpmSemver, PackageName>;

/// A refused resolve, with what its texts need from the policy.
#[derive(Debug, Clone)]
pub struct Unresolvable {
    /// The core's refusals, notes, and allowance block.
    pub refused: NpmRefused,
    /// The policy's allowances, for the texts that name the allowed slots.
    pub allowances: AllowanceBlock<NpmSemver, PackageName>,
    /// The cooldown's window in days, for its text.
    pub cooldown_days: u32,
}

/// What [`Unresolvable::text`] needs to know about the whole run.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// More than one conflict text prints (module doc).
    several_conflicts: bool,
}

/// A refusal's kind, as `--json` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalKind {
    /// No usable version satisfies a range.
    RangeUnsatisfiable,
    /// A spec that is no valid range.
    RangeInvalid,
    /// A dependency name npm's grammar refuses.
    NameInvalid,
    /// Not a registry spec.
    NonRegistrySpec,
    /// A dist-tag spec.
    TagSpec,
    /// Requirers need more lines than one.
    LineConflict,
    /// No version in one line satisfies every requirer.
    RangeConflict,
    /// An allowance that leaves a requirement unanswered.
    AllowanceTooNarrow,
    /// A required peer's range the selection misses.
    PeerConflict,
    /// A peer that would need a context per requirer.
    PeerNeedsContext,
    /// Every candidate is inside the cooldown, or has no publish time.
    Cooldown,
    /// The selections never settled.
    ResolutionUnsettled,
}

impl Unresolvable {
    /// 75 when every refusal is a cooldown that waiting fixes (a held
    /// candidate with a publish time); 65 otherwise.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        let waitable = |r: &NpmRefusal| {
            matches!(r, ResolveRefusal::Cooldown { held, .. }
                if held.iter().any(|h| h.qualifies_at.is_some()))
        };
        if !self.refused.refusals.is_empty() && self.refused.refusals.iter().all(waitable) {
            75
        } else {
            65
        }
    }

    /// How many conflict texts print: a line conflict is one, a too-narrow
    /// allowance one per unanswered requirement and per allowed line its
    /// entry splits, a range conflict one per line.
    fn conflict_texts(&self) -> usize {
        self.refused
            .refusals
            .iter()
            .map(|r| match r {
                ResolveRefusal::LineConflict { .. } | ResolveRefusal::RangeConflict { .. } => {
                    self.text(
                        r,
                        Run {
                            several_conflicts: true,
                        },
                    )
                    .1
                }
                _ => 0,
            })
            .sum()
    }

    /// Each refusal's kind and text, in print order (module doc).
    #[must_use]
    pub fn rendered(&self) -> Vec<(RefusalKind, &NpmRefusal, String)> {
        let run = Run {
            several_conflicts: self.conflict_texts() > 1,
        };
        let mut rendered: Vec<_> = self
            .refused
            .refusals
            .iter()
            .map(|r| (kind(r), r, self.text(r, run).0))
            .collect();
        // Stable: the conflicts last, each group in the core's order.
        rendered.sort_by_key(|(kind, _, _)| {
            matches!(
                kind,
                RefusalKind::LineConflict
                    | RefusalKind::RangeConflict
                    | RefusalKind::AllowanceTooNarrow
            )
        });
        rendered
    }

    /// The `--json` refusals, in print order.
    #[must_use]
    pub fn refusals_wire(&self) -> Vec<RefusalWire> {
        self.rendered()
            .into_iter()
            .map(|(kind, refusal, message)| RefusalWire {
                kind,
                package: refused_name(refusal),
                message,
            })
            .collect()
    }

    /// The combined allowance block, name → slots as a policy writes them.
    #[must_use]
    pub fn allowance_wire(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        self.refused
            .allowance
            .iter()
            .map(|(name, slots)| {
                (
                    name.to_string(),
                    slots.iter().map(ToString::to_string).collect(),
                )
            })
            .collect()
    }

    /// The allowed slots of `name`: the policy's, or the printed block's
    /// (a resolve goes on as if the block were allowed).
    fn slots_of(&self, name: &PackageName) -> &[Slot<NpmSemver>] {
        self.allowances
            .get(name)
            .or_else(|| self.refused.allowance.get(name))
            .map_or(&[], Vec::as_slice)
    }

    /// One refusal's text, and how many conflict texts it holds.
    fn text(&self, refusal: &NpmRefusal, run: Run) -> (String, usize) {
        let e = |s: &str| escape_untrusted(s);
        let one = |text: String| (text, 0);
        match refusal {
            ResolveRefusal::RangeUnsatisfiable {
                name,
                requirement,
                newest,
                unusable,
            } => {
                let mut text = format!(
                    "{}: no published version satisfies {} (from {})",
                    e(name.as_str()),
                    range_text(&requirement.range),
                    requirer_text(&requirement.requirer)
                );
                if let Some(newest) = newest {
                    let _ = write!(text, "; newest is {}", e(&newest.to_string()));
                }
                let count = |want: fn(&Unusable) -> bool| {
                    unusable.iter().filter(|u| want(&u.reason)).count()
                };
                match count(|u| matches!(u, Unusable::NoIntegrity)) {
                    0 => {}
                    1 => text.push_str(
                        "; 1 matching version has no sha512 integrity and can't be installed",
                    ),
                    n => {
                        let _ = write!(
                            text,
                            "; {n} matching versions have no sha512 integrity and can't be installed"
                        );
                    }
                }
                match count(|u| matches!(u, Unusable::ArtifactRefused { .. })) {
                    0 => {}
                    1 => text.push_str("; 1 matching version has a tarball URL fuzi refuses"),
                    n => {
                        let _ = write!(
                            text,
                            "; {n} matching versions have a tarball URL fuzi refuses"
                        );
                    }
                }
                one(text)
            }
            ResolveRefusal::RangeInvalid {
                name,
                requirer,
                spec,
                reason,
                ..
            } => one(format!(
                "{}: range \"{}\" (from {}) is not a valid semver range: {}",
                e(name.as_str()),
                e(spec),
                requirer_text(requirer),
                e(reason)
            )),
            ResolveRefusal::NameInvalid {
                raw,
                requirer,
                reason,
                ..
            } => one(format!(
                "{} depends on \"{}\", which is not a valid npm package name: {}",
                requirer_text(requirer),
                e(raw),
                e(reason)
            )),
            ResolveRefusal::NotRegistrySpec {
                name,
                requirer,
                spec,
                ..
            } => one(format!(
                "{}: \"{}\" (from {}) is not a registry version range; fuzi resolves registry packages only",
                e(name.as_str()),
                e(spec),
                requirer_text(requirer)
            )),
            ResolveRefusal::TagSpec {
                name,
                requirer,
                tag,
                ..
            } => one(format!(
                "{}: \"{}\" (from {}) is a dist-tag, which names whatever version the registry points it at; fuzi resolves version ranges only — use a range",
                e(name.as_str()),
                e(tag),
                requirer_text(requirer)
            )),
            ResolveRefusal::LineConflict {
                name,
                needs,
                allowed,
                unanswered,
                ..
            }
            | ResolveRefusal::RangeConflict {
                name,
                needs,
                allowed,
                unanswered,
                ..
            } if !allowed.is_empty() && !unanswered.is_empty() => {
                let mut texts: Vec<String> = unanswered
                    .iter()
                    .map(|r| {
                        format!(
                            "{}: {} needs {}, which none of the allowed versions ({}) satisfies — widen the entry{}",
                            e(name.as_str()),
                            requirer_text(&r.requirer),
                            range_text(&r.range),
                            slot_list(allowed),
                            if run.several_conflicts { "" } else { ":" }
                        )
                    })
                    .collect();
                // The entry may also split an allowed line into pins: each
                // such line's conflict prints too.
                let entry = match refusal {
                    ResolveRefusal::LineConflict { entry, .. }
                    | ResolveRefusal::RangeConflict { entry, .. } => entry.as_slice(),
                    _ => &[],
                };
                texts.extend(range_conflict_texts(
                    name,
                    needs,
                    &split_lines(allowed, entry),
                ));
                let n = texts.len();
                (texts.join("\n"), n)
            }
            ResolveRefusal::LineConflict { name, needs, .. } => {
                let mut lines: Vec<_> = needs.iter().map(|n| n.line).collect();
                lines.sort();
                lines.dedup();
                let mut text = format!(
                    "{}: requirers need {} compatibility lines, and package.json allows one:",
                    e(name.as_str()),
                    lines.len()
                );
                for need in needs {
                    let _ = write!(
                        text,
                        "\n  {} needs {} (line {}, newest {})",
                        requirer_text(&need.requirement.requirer),
                        range_text(&need.requirement.range),
                        e(&need.line.to_string()),
                        e(&need.pick.to_string())
                    );
                }
                let older: Vec<String> = needs
                    .iter()
                    .filter(|n| Some(&n.line) == lines.first())
                    .map(|n| requirer_text(&n.requirement.requirer))
                    .collect();
                let allow = if lines.len() > 2 {
                    format!("Allow all {} lines", lines.len())
                } else {
                    "Allow both lines".to_string()
                };
                let _ = write!(
                    text,
                    "\n{allow} in package.json, or upgrade {}",
                    older.join(", ")
                );
                if !run.several_conflicts {
                    text.push(':');
                }
                (text, 1)
            }
            ResolveRefusal::RangeConflict {
                name,
                needs,
                allowed,
                entry,
                ..
            } => {
                // Without an allowance, the one line the requirers share;
                // under one, each allowed line the entry splits into pins.
                let mut lines = split_lines(allowed, entry);
                if lines.is_empty() {
                    lines = needs.iter().map(|n| n.line).take(1).collect();
                }
                let texts = range_conflict_texts(name, needs, &lines);
                let n = texts.len();
                (texts.join("\n"), n)
            }
            ResolveRefusal::PeerConflict {
                name,
                selected,
                peer,
                others,
            } => {
                let mut text = format!(
                    "{}@{} does not satisfy {}'s peer range {}",
                    e(name.as_str()),
                    e(&selected.to_string()),
                    requirer_text(&peer.requirer),
                    range_text(&peer.range)
                );
                let others: Vec<String> = others
                    .iter()
                    .filter(|o| o.requirer != peer.requirer || o.class != peer.class)
                    .map(|o| format!("{}: {}", requirer_text(&o.requirer), range_text(&o.range)))
                    .collect();
                if !others.is_empty() {
                    let _ = write!(text, " ({})", others.join(", "));
                }
                one(text)
            }
            ResolveRefusal::PeerNeedsContext {
                name,
                peer,
                candidates,
            } => {
                let slots = slot_list(self.slots_of(name));
                one(if peer.class == DepClass::OptionalPeer {
                    format!(
                        "{}'s optional peer {} {} matches {} of the allowed versions ({}); a peer reaches one instance — narrow the entry or upgrade {}",
                        requirer_text(&peer.requirer),
                        e(name.as_str()),
                        range_text(&peer.range),
                        candidates.len(),
                        slots,
                        requirer_text(&peer.requirer)
                    )
                } else {
                    format!(
                        "{}'s peer {} {} needs the one {}, and package.json allows {}; a peer reaches one instance — upgrade the requirers so one version of {} serves them all",
                        requirer_text(&peer.requirer),
                        e(name.as_str()),
                        range_text(&peer.range),
                        e(name.as_str()),
                        slots,
                        e(name.as_str())
                    )
                })
            }
            ResolveRefusal::Cooldown {
                name,
                requirements,
                held,
            } => one(self.cooldown_text(name, requirements, held)),
            ResolveRefusal::Unsettled { changing } => {
                let names: Vec<String> = changing.iter().map(|c| e(c.name.as_str())).collect();
                let subject = match &names[..] {
                    [a, b, ..] => format!("{a} and {b} keep changing each other's version"),
                    [a] => format!("{a} keeps changing its version"),
                    [] => "the selections keep changing".to_string(),
                };
                let flip = changing
                    .first()
                    .filter(|c| c.versions.len() >= 2)
                    .map_or_else(String::new, |c| {
                        format!(
                            " ({}@{} ↔ {}@{})",
                            e(c.name.as_str()),
                            e(&c.versions[0].to_string()),
                            e(c.name.as_str()),
                            e(&c.versions[1].to_string())
                        )
                    });
                one(format!(
                    "resolution does not settle: {subject}{flip} — pin one in package.json"
                ))
            }
        }
    }

    /// The cooldown's text: when the first held candidate qualifies, or
    /// that none has a publish time.
    fn cooldown_text(
        &self,
        name: &PackageName,
        requirements: &[Requirement<NpmSemver, PackageName>],
        held: &[HeldBack<NpmSemver>],
    ) -> String {
        let n = escape_untrusted(name.as_str());
        let mut seen = std::collections::HashSet::new();
        let ranges: Vec<String> = requirements
            .iter()
            .map(|r| range_text(&r.range))
            .filter(|r| seen.insert(r.clone()))
            .collect();
        let ranges = ranges.join(", ");
        let first: Option<(&HeldBack<NpmSemver>, SystemTime)> = held
            .iter()
            .filter_map(|h| h.qualifies_at.map(|at| (h, at)))
            .min_by_key(|(_, at)| *at);
        match (first, held.first()) {
            (Some((h, at)), _) => {
                let days = self.cooldown_days;
                let window = if days == 1 {
                    "1 day".to_string()
                } else {
                    format!("{days} days")
                };
                format!(
                    "{n}: every version satisfying {ranges} was published less than {window} ago; {n}@{} qualifies at {} — wait, or exempt {n} in package.json \"fuz\".cooldown.exempt",
                    escape_untrusted(&h.version.to_string()),
                    format_timestamp(at)
                )
            }
            (None, Some(h)) => format!(
                "{n}: {n}@{} satisfies {ranges}, but the registry gives no publish time for it, so fuzi can't tell its age — exempt {n} in package.json \"fuz\".cooldown.exempt, or narrow the range",
                escape_untrusted(&h.version.to_string())
            ),
            (None, None) => format!(
                "{n}: every version satisfying {ranges} is held back by the cooldown — exempt {n} in package.json \"fuz\".cooldown.exempt"
            ),
        }
    }
}

impl fmt::Display for Unresolvable {
    /// Every refusal's text, then the combined allowance block.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let texts: Vec<String> = self.rendered().into_iter().map(|(_, _, t)| t).collect();
        f.write_str(&texts.join("\n"))?;
        if !self.refused.allowance.is_empty() {
            if self.conflict_texts() > 1 {
                f.write_str("\nAllow them in package.json:")?;
            }
            let entries: Vec<String> = self
                .refused
                .allowance
                .iter()
                .map(|(name, slots)| {
                    let slots: Vec<String> = slots
                        .iter()
                        .map(|s| format!("\"{}\"", escape_untrusted(&s.to_string())))
                        .collect();
                    format!(
                        "\"{}\": [{}]",
                        escape_untrusted(name.as_str()),
                        slots.join(", ")
                    )
                })
                .collect();
            write!(
                f,
                "\n  \"fuz\": {{ \"allow_versions\": {{ {} }} }}",
                entries.join(", ")
            )?;
        }
        Ok(())
    }
}

/// The allowed lines an entry splits into pins: each line slot of
/// `allowed` the entry holds as exact versions instead.
fn split_lines(allowed: &[Slot<NpmSemver>], entry: &[Slot<NpmSemver>]) -> Vec<VersionLine> {
    allowed
        .iter()
        .filter(|s| matches!(s, Slot::Line(_)) && !entry.contains(s))
        .map(Slot::line)
        .filter(|line| {
            entry
                .iter()
                .any(|e| matches!(e, Slot::Exact(_)) && e.line() == *line)
        })
        .collect()
}

/// The range-conflict text of each of `lines`.
fn range_conflict_texts(
    name: &PackageName,
    needs: &[RangeNeed<NpmSemver, PackageName>],
    lines: &[VersionLine],
) -> Vec<String> {
    lines
        .iter()
        .map(|line| {
            let mut text = format!(
                "{}: no version in line {} satisfies every requirer:",
                escape_untrusted(name.as_str()),
                escape_untrusted(&line.to_string())
            );
            for need in needs.iter().filter(|n| n.line == *line) {
                let _ = write!(
                    text,
                    "\n  {} needs {}",
                    requirer_text(&need.requirement.requirer),
                    range_text(&need.requirement.range)
                );
            }
            text.push_str("\n— upgrade one of them");
            text
        })
        .collect()
}

/// One refusal under `--json`: its kind, the package it concerns (absent
/// for a bad name or an unsettled run), and its text.
#[derive(Debug, Clone, Serialize)]
pub struct RefusalWire {
    /// The refusal's kind.
    pub kind: RefusalKind,
    /// The package.
    pub package: Option<String>,
    /// The printed text (escaped).
    pub message: String,
}

/// The kind of one refusal (module doc).
const fn kind(refusal: &NpmRefusal) -> RefusalKind {
    match refusal {
        ResolveRefusal::RangeUnsatisfiable { .. } => RefusalKind::RangeUnsatisfiable,
        ResolveRefusal::RangeInvalid { .. } => RefusalKind::RangeInvalid,
        ResolveRefusal::NameInvalid { .. } => RefusalKind::NameInvalid,
        ResolveRefusal::NotRegistrySpec { .. } => RefusalKind::NonRegistrySpec,
        ResolveRefusal::TagSpec { .. } => RefusalKind::TagSpec,
        ResolveRefusal::LineConflict {
            allowed,
            unanswered,
            ..
        }
        | ResolveRefusal::RangeConflict {
            allowed,
            unanswered,
            ..
        } if !allowed.is_empty() && !unanswered.is_empty() => RefusalKind::AllowanceTooNarrow,
        ResolveRefusal::LineConflict { .. } => RefusalKind::LineConflict,
        ResolveRefusal::RangeConflict { .. } => RefusalKind::RangeConflict,
        ResolveRefusal::PeerConflict { .. } => RefusalKind::PeerConflict,
        ResolveRefusal::PeerNeedsContext { .. } => RefusalKind::PeerNeedsContext,
        ResolveRefusal::Cooldown { .. } => RefusalKind::Cooldown,
        ResolveRefusal::Unsettled { .. } => RefusalKind::ResolutionUnsettled,
    }
}

/// The package a refusal concerns.
fn refused_name(refusal: &NpmRefusal) -> Option<String> {
    match refusal {
        ResolveRefusal::RangeUnsatisfiable { name, .. }
        | ResolveRefusal::RangeInvalid { name, .. }
        | ResolveRefusal::NotRegistrySpec { name, .. }
        | ResolveRefusal::TagSpec { name, .. }
        | ResolveRefusal::LineConflict { name, .. }
        | ResolveRefusal::RangeConflict { name, .. }
        | ResolveRefusal::PeerConflict { name, .. }
        | ResolveRefusal::PeerNeedsContext { name, .. }
        | ResolveRefusal::Cooldown { name, .. } => Some(name.to_string()),
        ResolveRefusal::NameInvalid { .. } | ResolveRefusal::Unsettled { .. } => None,
    }
}

/// `package.json` for the root, `name@version` for an instance.
fn requirer_text(requirer: &Requirer<NpmSemver, PackageName>) -> String {
    match requirer {
        Requirer::Root => "package.json".to_string(),
        Requirer::Instance(id) => escape_untrusted(&id.to_string()),
    }
}

/// A range as written, escaped; the empty range as `""`.
fn range_text(range: &NpmRange) -> String {
    let text = range.to_string();
    if text.is_empty() {
        "\"\"".to_string()
    } else {
        escape_untrusted(&text)
    }
}

/// Slots as a policy writes them, comma-separated.
fn slot_list(slots: &[Slot<NpmSemver>]) -> String {
    slots
        .iter()
        .map(|s| escape_untrusted(&s.to_string()))
        .collect::<Vec<_>>()
        .join(", ")
}
