//! The staleness guard: a lock's root against the root file as it is now,
//! and its slots against the policy.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fuz_sys::text::escape_untrusted as e;

use crate::resolve::{Policy, Slot, VersionScheme};

use super::schema::{DepField, Lock, LockArm, LockRoot};

type Sc<A> = <A as LockArm>::Scheme;
type Nm<A> = <A as LockArm>::Name;

/// One way the root file drifted from the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleLine<S: VersionScheme> {
    /// A dependency the root file declares and the lock's root doesn't.
    MissingFromLock {
        /// The field.
        field: DepField,
        /// The name.
        name: String,
    },
    /// A dependency whose spec differs.
    SpecDiffers {
        /// The field.
        field: DepField,
        /// The name.
        name: String,
        /// The root file's spec.
        now: String,
        /// The lock's spec.
        lock: String,
    },
    /// A dependency the lock's root declares and the root file doesn't.
    MissingFromRootFile {
        /// The field.
        field: DepField,
        /// The name.
        name: String,
    },
    /// A difference in the arm's root fields, as the arm wrote it: the arm
    /// escapes any untrusted part (npm's line has none).
    Arm(String),
    /// Two or more instances of a name the policy allows one.
    AllowsOne {
        /// The name.
        name: String,
        /// Its versions in the lock.
        versions: Vec<S::Version>,
    },
    /// A slot the lock uses that the policy no longer lists.
    SlotNotListed {
        /// The name.
        name: String,
        /// The slot.
        slot: Slot<S>,
        /// The policy's slots for the name.
        slots: Vec<Slot<S>>,
    },
}

impl<S: VersionScheme> StaleLine<S> {
    /// The line, for `A`'s texts.
    #[must_use]
    pub fn line<A: LockArm>(&self) -> String {
        let tool = A::TOOL;
        let file = A::ROOT_FILE;
        let allow = A::ALLOWANCES;
        match self {
            Self::MissingFromLock { field, name } => format!(
                "{}: `{}` in {file}, missing from {tool}.lock",
                A::field_name(*field),
                e(name)
            ),
            Self::SpecDiffers {
                field,
                name,
                now,
                lock,
            } => format!(
                "{}: `{}` range differs ({file} `{}` vs {tool}.lock `{}`)",
                A::field_name(*field),
                e(name),
                e(now),
                e(lock)
            ),
            Self::MissingFromRootFile { field, name } => format!(
                "{}: `{}` in {tool}.lock, missing from {file}",
                A::field_name(*field),
                e(name)
            ),
            Self::Arm(line) => line.clone(),
            Self::AllowsOne { name, versions } => format!(
                "{allow}: {tool}.lock holds {} versions of `{}` ({}), and {file} allows one",
                versions.len(),
                e(name),
                versions
                    .iter()
                    .map(|v| e(&v.to_string()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::SlotNotListed { name, slot, slots } => format!(
                "{allow}.{}: {tool}.lock uses slot \"{}\", which {file} no longer lists ({})",
                e(name),
                e(&slot.to_string()),
                slots
                    .iter()
                    .map(|s| e(&s.to_string()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// The root file drifted from the lock: a resolve with the lock as its
/// preference catches it up, and `--frozen` refuses. `Display` is the
/// refusal's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stale<A: LockArm> {
    /// Every difference: the maps by field then name, the arm's, then the
    /// policy's by name.
    pub lines: Vec<StaleLine<Sc<A>>>,
}

impl<A: LockArm> fmt::Display for Stale<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} drifted from {tool}.lock ({tool} install resolves it again; --frozen refuses):",
            A::ROOT_FILE,
            tool = A::TOOL
        )?;
        for line in &self.lines {
            write!(f, "\n  {}", line.line::<A>())?;
        }
        Ok(())
    }
}

impl<A: LockArm> std::error::Error for Stale<A> {}

/// Hold `lock` to the root file as it is now (`now`: its maps and arm
/// fields, as the lock's root would be written from it; slots ignored) and
/// to `policy`.
///
/// The maps compare as exact spec strings (`now` already normalized as the
/// writer normalizes, npm's `optionalDedupe` included); the arm compares
/// its own fields ([`LockArm::root_differences`]). Every name with two or
/// more instances in the lock needs an allowance listing each slot the
/// lock's edges use, compared as parsed slots. Only allowances are held to
/// the lock: the cooldown never stales it.
///
/// # Errors
///
/// [`Stale`] with every difference.
pub fn check_stale<A: LockArm, P>(
    lock: &Lock<A>,
    now: &LockRoot<A>,
    policy: &Policy<Sc<A>, Nm<A>, P>,
) -> Result<(), Stale<A>> {
    let mut lines = Vec::new();
    for field in DepField::ALL {
        let ours = now.maps.get(field);
        let theirs = lock.root.maps.get(field);
        for (name, spec) in ours {
            match theirs.get(name) {
                None => lines.push(StaleLine::MissingFromLock {
                    field,
                    name: name.clone(),
                }),
                Some(locked) if locked != spec => lines.push(StaleLine::SpecDiffers {
                    field,
                    name: name.clone(),
                    now: spec.clone(),
                    lock: locked.clone(),
                }),
                Some(_) => {}
            }
        }
        for name in theirs.keys() {
            if !ours.contains_key(name) {
                lines.push(StaleLine::MissingFromRootFile {
                    field,
                    name: name.clone(),
                });
            }
        }
    }
    lines.extend(
        A::root_differences(&lock.root.extra, &now.extra)
            .into_iter()
            .map(StaleLine::Arm),
    );

    let mut used: BTreeMap<String, BTreeSet<Slot<Sc<A>>>> = BTreeMap::new();
    let all_slots =
        std::iter::once(&lock.root.slots).chain(lock.packages.values().map(|e| &e.slots));
    for slots in all_slots {
        for (name, slot) in slots {
            used.entry(name.clone()).or_default().insert(slot.clone());
        }
    }
    let mut by_name: BTreeMap<&Nm<A>, Vec<<Sc<A> as VersionScheme>::Version>> = BTreeMap::new();
    for id in lock.packages.keys() {
        by_name
            .entry(&id.name)
            .or_default()
            .push(id.version.clone());
    }
    for (name, versions) in by_name {
        if versions.len() < 2 {
            continue;
        }
        let text = name.to_string();
        match policy.slots(name) {
            None => lines.push(StaleLine::AllowsOne {
                name: text,
                versions,
            }),
            Some(slots) => {
                for slot in used.get(&text).into_iter().flatten() {
                    if !slots.contains(slot) {
                        lines.push(StaleLine::SlotNotListed {
                            name: text.clone(),
                            slot: slot.clone(),
                            slots: slots.to_vec(),
                        });
                    }
                }
            }
        }
    }

    if lines.is_empty() {
        Ok(())
    } else {
        Err(Stale { lines })
    }
}
