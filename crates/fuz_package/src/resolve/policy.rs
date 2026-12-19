//! The project's resolution policy: allowances past one version per
//! package, and the release cooldown.
//!
//! The model and its rules are the engine's; reading the policy from a
//! project file (npm: the `"fuz"` block of the root `package.json`) is the
//! bridge's, which hands [`Policy::new`] names and patterns its own grammar
//! already parsed.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use super::scheme::{Slot, VersionScheme};
use super::source::NamePattern;

/// The cooldown's window when the project sets none, in whole days.
pub const DEFAULT_COOLDOWN_DAYS: u32 = 1;

/// Seconds in a cooldown day.
const DAY_SECONDS: u64 = 24 * 60 * 60;

/// The release cooldown: a new selection must have been published at least
/// the window ago, unless its name is exempt.
#[derive(Debug, Clone)]
pub struct Cooldown<P> {
    /// The window in whole days; 0 turns the cooldown off.
    pub days: u32,
    /// Exempt names, each with the evidence the exemption rests on.
    pub exempt: Vec<(P, Evidence)>,
}

impl<P> Cooldown<P> {
    /// No cooldown.
    pub const fn off() -> Self {
        Self {
            days: 0,
            exempt: Vec::new(),
        }
    }

    /// The cutoff a candidate must predate when resolving at `now`, or
    /// `None` when the cooldown is off. A window reaching past the clock's
    /// start holds back every version.
    pub fn cutoff(&self, now: SystemTime) -> Option<SystemTime> {
        (self.days > 0).then(|| {
            now.checked_sub(Duration::from_secs(u64::from(self.days) * DAY_SECONDS))
                .unwrap_or(SystemTime::UNIX_EPOCH)
        })
    }

    /// When a version published at `published` leaves the window.
    pub fn qualifies_at(&self, published: SystemTime) -> Option<SystemTime> {
        published.checked_add(Duration::from_secs(u64::from(self.days) * DAY_SECONDS))
    }

    /// Whether `name` is exempt.
    pub fn exempts<N>(&self, name: &N) -> bool
    where
        P: NamePattern<N>,
    {
        self.exempt
            .iter()
            .any(|(pattern, evidence)| match evidence {
                Evidence::Name => pattern.matches(name),
            })
    }
}

/// What an exemption trusts.
///
/// The release-record level (`release_log`, a version whose record our
/// publish step wrote) is planned, not accepted: a bridge refuses it until
/// the record exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Any release under a matching name: trusts whoever holds the
    /// publishing credential.
    Name,
}

/// The project's resolution policy.
///
/// Built only by [`Policy::new`], so every allowance holds two or more
/// disjoint slots.
#[derive(Debug, Clone)]
pub struct Policy<S: VersionScheme, N, P> {
    allow: BTreeMap<N, Vec<Slot<S>>>,
    cooldown: Cooldown<P>,
}

/// One invalid policy entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyInvalid<S: VersionScheme, N> {
    /// The allowance's package.
    pub name: N,
    /// What is wrong with it.
    pub problem: PolicyProblem<S>,
}

/// What is wrong with an allowance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyProblem<S: VersionScheme> {
    /// Fewer than two slots: one version per package needs no allowance.
    TooFewSlots {
        /// How many it has.
        count: usize,
    },
    /// A slot that is neither a line nor an exact version.
    BadSlot {
        /// The slot as written.
        text: String,
        /// Why, as a reason fragment ([`VersionScheme::parse_slot`]).
        reason: String,
    },
    /// Two slots some version could share: equal slots, or a line and an
    /// exact version on it.
    Overlap {
        /// The lower slot.
        first: Slot<S>,
        /// The higher slot.
        second: Slot<S>,
    },
    /// The package has more than one allowance.
    Duplicate,
}

impl<S: VersionScheme, N: Ord + Clone, P> Policy<S, N, P> {
    /// Build a policy from allowances (each package's slots as written) and
    /// a cooldown.
    ///
    /// # Errors
    ///
    /// Every invalid allowance, in input order: fewer than two slots, a
    /// slot [`VersionScheme::parse_slot`] refuses, overlapping slots, or a
    /// package listed twice.
    pub fn new(
        allow: Vec<(N, Vec<String>)>,
        cooldown: Cooldown<P>,
    ) -> Result<Self, Vec<PolicyInvalid<S, N>>> {
        let mut invalid = Vec::new();
        let mut entries = BTreeMap::new();
        for (name, texts) in allow {
            if entries.contains_key(&name) {
                invalid.push(PolicyInvalid {
                    name,
                    problem: PolicyProblem::Duplicate,
                });
                continue;
            }
            match parse_entry::<S>(&texts) {
                Ok(slots) => {
                    entries.insert(name, slots);
                }
                Err(problems) => {
                    entries.insert(name.clone(), Vec::new());
                    invalid.extend(problems.into_iter().map(|problem| PolicyInvalid {
                        name: name.clone(),
                        problem,
                    }));
                }
            }
        }
        if invalid.is_empty() {
            Ok(Self {
                allow: entries,
                cooldown,
            })
        } else {
            Err(invalid)
        }
    }

    /// No allowances and no cooldown.
    pub const fn none() -> Self {
        Self {
            allow: BTreeMap::new(),
            cooldown: Cooldown::off(),
        }
    }

    /// `name`'s allowed slots, in slot order.
    pub fn slots(&self, name: &N) -> Option<&[Slot<S>]> {
        self.allow.get(name).map(Vec::as_slice)
    }

    /// Every allowance, by name.
    pub const fn allowances(&self) -> &BTreeMap<N, Vec<Slot<S>>> {
        &self.allow
    }

    /// The cooldown.
    pub const fn cooldown(&self) -> &Cooldown<P> {
        &self.cooldown
    }
}

/// One allowance's slots, sorted, or every problem with it.
fn parse_entry<S: VersionScheme>(texts: &[String]) -> Result<Vec<Slot<S>>, Vec<PolicyProblem<S>>> {
    let mut problems = Vec::new();
    if texts.len() < 2 {
        problems.push(PolicyProblem::TooFewSlots { count: texts.len() });
    }
    let mut slots = Vec::new();
    for text in texts {
        match S::parse_slot(text) {
            Ok(slot) => slots.push(slot),
            Err(reason) => problems.push(PolicyProblem::BadSlot {
                text: text.clone(),
                reason,
            }),
        }
    }
    slots.sort();
    for (i, first) in slots.iter().enumerate() {
        for second in &slots[i + 1..] {
            if first.overlaps(second) {
                problems.push(PolicyProblem::Overlap {
                    first: first.clone(),
                    second: second.clone(),
                });
            }
        }
    }
    if problems.is_empty() {
        Ok(slots)
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{ToyLine, ToyPattern, ToyScheme, ToyVersion};

    type ToyPolicy = Policy<ToyScheme, String, ToyPattern>;

    fn entry(name: &str, slots: &[&str]) -> (String, Vec<String>) {
        (
            name.to_string(),
            slots.iter().map(ToString::to_string).collect(),
        )
    }

    fn problems(allow: Vec<(String, Vec<String>)>) -> Vec<(String, PolicyProblem<ToyScheme>)> {
        ToyPolicy::new(allow, Cooldown::off())
            .unwrap_err()
            .into_iter()
            .map(|p| (p.name, p.problem))
            .collect()
    }

    #[test]
    fn allowances_hold_two_or_more_disjoint_slots_in_version_order() {
        let policy = ToyPolicy::new(
            vec![
                entry("minimatch", &["11", "3"]),
                entry("fsevents", &["2.3.3", "2.3.2"]),
                entry("tiny", &["0.0.4", "0.30", "1"]),
            ],
            Cooldown::off(),
        )
        .unwrap();
        assert_eq!(
            policy.slots(&"minimatch".to_string()).unwrap(),
            [
                Slot::Line(ToyLine::Major(3)),
                Slot::Line(ToyLine::Major(11))
            ]
        );
        assert_eq!(
            policy.slots(&"fsevents".to_string()).unwrap(),
            [
                Slot::Exact(ToyVersion(2, 3, 2)),
                Slot::Exact(ToyVersion(2, 3, 3))
            ]
        );
        assert_eq!(
            policy.slots(&"tiny".to_string()).unwrap(),
            [
                Slot::Line(ToyLine::Patch(4)),
                Slot::Line(ToyLine::Minor(30)),
                Slot::Line(ToyLine::Major(1))
            ]
        );
        assert!(policy.slots(&"other".to_string()).is_none());
    }

    #[test]
    fn invalid_allowances_are_refusal_data() {
        assert_eq!(
            problems(vec![entry("a", &["3"])]),
            [("a".to_string(), PolicyProblem::TooFewSlots { count: 1 })]
        );
        assert_eq!(
            problems(vec![entry("a", &["3", "x"])]),
            [(
                "a".to_string(),
                PolicyProblem::BadSlot {
                    text: "x".into(),
                    reason: "it is not a line or a version".into()
                }
            )]
        );
        // A line and an exact version on it, equal slots, equal lines.
        for slots in [&["2", "2.3.2"][..], &["2.3.2", "2.3.2"], &["3", "3"]] {
            let found = problems(vec![entry("a", slots)]);
            assert!(
                matches!(found[..], [(_, PolicyProblem::Overlap { .. })]),
                "{slots:?}: {found:?}"
            );
        }
        assert_eq!(
            problems(vec![entry("a", &["1", "2"]), entry("a", &["3", "4"])]),
            [("a".to_string(), PolicyProblem::Duplicate)]
        );
        // Every problem is reported, not the first.
        assert_eq!(
            problems(vec![entry("a", &["1"]), entry("b", &["x", "y"])]).len(),
            3
        );
    }

    #[test]
    fn cooldown_window_counts_whole_days_back_from_now() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10 * DAY_SECONDS);
        let mut cooldown = Cooldown::<ToyPattern>::off();
        assert_eq!(cooldown.cutoff(now), None);
        cooldown.days = 1;
        assert_eq!(
            cooldown.cutoff(now),
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(9 * DAY_SECONDS))
        );
        // Far past anything published: every version is held back.
        cooldown.days = u32::MAX;
        assert!(cooldown.cutoff(now).unwrap() <= SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn exemptions_match_by_pattern() {
        let cooldown = Cooldown {
            days: 1,
            exempt: vec![
                (ToyPattern::parse("@fuzdev/*"), Evidence::Name),
                (ToyPattern::parse("left-pad"), Evidence::Name),
            ],
        };
        assert!(cooldown.exempts(&"@fuzdev/gro".to_string()));
        assert!(cooldown.exempts(&"left-pad".to_string()));
        assert!(!cooldown.exempts(&"left-pad2".to_string()));
        assert!(!cooldown.exempts(&"@fuzdevx/gro".to_string()));
    }
}
