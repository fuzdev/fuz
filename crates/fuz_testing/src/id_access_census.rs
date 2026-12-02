//! The id-access census: every spec's id-access declarations are well formed.
//!
//! The overview is the crate doc § The id-access census. Twin of `fuz_app`'s
//! `testing/cross_backend/id_access_census.ts`, which checks the half that
//! needs an input schema (an undeclared id field, a declaration on a non-id
//! field); the lines both twins emit are byte-identical, in the same order.

use fuz_actions::ActionSpec;
use fuz_auth::{IdAccess, IdAccessAdminGate, ROLE_ADMIN, ROLE_KEEPER};

/// The method-name prefix of the keeper-only testing backdoors, which a
/// `testing_*` binary mounts and no deployment does: the census skips them.
/// Twin of `fuz_app`'s `ID_ACCESS_CENSUS_SKIPPED_PREFIX`.
pub const ID_ACCESS_CENSUS_SKIPPED_PREFIX: &str = "_testing_";

/// Whether `path` follows the field-path grammar: segments joined by `.`,
/// each `[A-Za-z_][A-Za-z0-9_]*` followed by any run of `[]` / `{}`.
fn is_valid_id_access_path(path: &str) -> bool {
    path.split('.').all(|segment| {
        let bytes = segment.as_bytes();
        let Some((&first, rest)) = bytes.split_first() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return false;
        }
        let name_len = rest
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .count();
        rest[name_len..]
            .chunks(2)
            .all(|suffix| suffix == b"[]" || suffix == b"{}")
    })
}

/// Whether the spec is admin-gated: it has at least one role and every role
/// in its gate is `admin` or `keeper`. Gates are any-of, so a mixed list
/// (`admin`, `teacher`) admits non-admins and is not admin-gated.
fn is_admin_role_gated(spec: &ActionSpec) -> bool {
    let roles = spec.auth.roles.unwrap_or(&[]);
    !roles.is_empty()
        && roles
            .iter()
            .all(|role| *role == ROLE_ADMIN || *role == ROLE_KEEPER)
}

/// One spec's field lines, `(key, rank, line)`; `rank` orders the lines of
/// one key.
fn spec_lines(spec: &ActionSpec, lines: &mut Vec<(String, u8, String)>) {
    let method = spec.method;
    let declared = spec.id_access;
    let admin_gated = is_admin_role_gated(spec);
    for (index, (path, access)) in declared.iter().enumerate() {
        let key = format!("{method}.{path}");
        let mut push = |rank: u8, line: String| lines.push((key.clone(), rank, line));
        // on the path's second row only, however many times it repeats
        if declared[..index].iter().filter(|(p, _)| p == path).count() == 1 {
            push(
                1,
                format!("duplicate id_access declaration: {key} — declare each field once"),
            );
        }
        if !is_valid_id_access_path(path) {
            push(
                2,
                format!(
                    "malformed id_access field: {key} — keys joined by '.', '[]' after an array, '{{}}' after a record"
                ),
            );
        }
        match access {
            IdAccess::Admin(IdAccessAdminGate::Role) if !admin_gated => push(
                10,
                format!(
                    "admin:role without an admin role gate: {key} — the method's roles are not all admin or keeper; a handler-level gate declares admin:field"
                ),
            ),
            IdAccess::Admin(IdAccessAdminGate::Field) if admin_gated => push(
                11,
                format!(
                    "admin:field on an admin-gated method: {key} — its roles are all admin or keeper, declare admin:role"
                ),
            ),
            IdAccess::Bound { to } if to == path => {
                push(12, format!("bound to itself: {key}"));
            }
            IdAccess::Bound { to } => {
                let targets = declared.iter().filter(|(p, _)| p == to);
                let mut found = false;
                let mut bound = false;
                for (_, target) in targets {
                    found = true;
                    bound |= matches!(target, IdAccess::Bound { .. });
                }
                if !found {
                    push(13, format!("bound to an undeclared field: {key} → {to}"));
                } else if bound {
                    push(
                        14,
                        format!(
                            "bound to a bound field: {key} → {to} — bind to the field that carries the check"
                        ),
                    );
                }
            }
            _ => {}
        }
    }
}

/// The census's pure half: one line per offense, every offense listed, empty
/// when the census holds.
///
/// Each spec's own declarations are checked (no table: with no input schema
/// the Rust side can't find an undeclared field, so it has nothing to exempt
/// or override). The lines, sorted by `{method}.{path}` in byte order and,
/// within one key, in this order:
///
/// - a path declared twice in one spec;
/// - a path outside the grammar (crate doc § The id-access census);
/// - `admin:role` on a method that isn't admin-gated — it has no role, or a
///   role other than `admin` or `keeper` (gates are any-of, so a mixed list
///   admits non-admins);
/// - `admin:field` on an admin-gated method, every role `admin` or `keeper`;
/// - `bound` to the field itself, to a path the spec doesn't declare, or to
///   a field that is itself `bound`.
///
/// A [`ID_ACCESS_CENSUS_SKIPPED_PREFIX`] method yields no line. The `admin`
/// and `bound` rules' lines are the TS twin's word for word.
#[must_use]
pub fn check_id_access_census(specs: &[ActionSpec]) -> Vec<String> {
    let mut lines: Vec<(String, u8, String)> = Vec::new();
    for spec in specs {
        if spec.method.starts_with(ID_ACCESS_CENSUS_SKIPPED_PREFIX) {
            continue;
        }
        spec_lines(spec, &mut lines);
    }
    lines.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    // a duplicated row repeats its other lines; list each once
    lines.dedup_by(|a, b| a.2 == b.2);
    lines.into_iter().map(|(_, _, line)| line).collect()
}

/// Assert the id-access census over `specs`, listing every offense
/// ([`check_id_access_census`]).
///
/// # Panics
///
/// On any offense, with `id access census failed:` and one line per offense.
pub fn assert_id_access_census(specs: &[ActionSpec]) {
    let problems = check_id_access_census(specs);
    assert!(
        problems.is_empty(),
        "id access census failed:\n  {}",
        problems.join("\n  ")
    );
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fuz_actions::ActionSpec;
    use fuz_auth::{
        AuthSpec, CredentialGate, IdAccess, IdAccessAdminGate, IdAccessDecls, IdAccessGrain,
    };
    use fuz_http::InputShape;
    use serde_json::Value;

    use super::{check_id_access_census, is_valid_id_access_path};

    const ADMIN: &[&str] = &["admin"];
    const KEEPER: &[&str] = &["keeper"];

    fn spec(
        method: &'static str,
        roles: Option<&'static [&'static str]>,
        decls: IdAccessDecls,
    ) -> ActionSpec {
        let auth = roles.map_or_else(
            || AuthSpec::authenticated(CredentialGate::Any),
            |roles| AuthSpec::authenticated_gated(CredentialGate::Any, roles),
        );
        ActionSpec::no_db(
            method,
            auth,
            InputShape::Object,
            false,
            Arc::new(|_params, _ctx| Box::pin(async { Ok(Value::Null) })),
        )
        .with_id_access(decls)
    }

    #[test]
    fn a_clean_spec_passes() {
        let specs = [
            spec(
                "thing_update",
                None,
                &[
                    ("thing_id", IdAccess::Edit),
                    ("parent.owner_id", IdAccess::Bound { to: "thing_id" }),
                    ("ids[]", IdAccess::Own(IdAccessGrain::Account)),
                    ("tags{}", IdAccess::View),
                    ("grid[][]", IdAccess::View),
                    ("account_id", IdAccess::Admin(IdAccessAdminGate::Field)),
                ],
            ),
            spec(
                "thing_purge",
                Some(ADMIN),
                &[("thing_id", IdAccess::Admin(IdAccessAdminGate::Role))],
            ),
            spec("thing_list", None, &[]),
        ];
        assert!(check_id_access_census(&specs).is_empty());
    }

    #[test]
    fn a_duplicate_field_fails_once() {
        let specs = [spec(
            "thing_get",
            None,
            &[
                ("thing_id", IdAccess::View),
                ("thing_id", IdAccess::Edit),
                ("thing_id", IdAccess::View),
            ],
        )];
        assert_eq!(
            check_id_access_census(&specs),
            ["duplicate id_access declaration: thing_get.thing_id — declare each field once"]
        );
    }

    #[test]
    fn a_malformed_path_fails() {
        for path in ["a..b", "a[]x", "", "1a", "a.", "a[", "a[}", "a-b", ".a"] {
            assert!(!is_valid_id_access_path(path), "{path:?}");
        }
        for path in [
            "a",
            "_a",
            "a_b1",
            "a.b",
            "a[]",
            "a[][]",
            "a{}",
            "a[].b{}",
            "_meta.progressToken",
        ] {
            assert!(is_valid_id_access_path(path), "{path:?}");
        }
        let specs = [spec(
            "thing_get",
            None,
            &[
                ("a..b", IdAccess::View),
                ("a[]x", IdAccess::View),
                ("", IdAccess::View),
            ],
        )];
        assert_eq!(
            check_id_access_census(&specs),
            [
                "malformed id_access field: thing_get. — keys joined by '.', '[]' after an array, '{}' after a record",
                "malformed id_access field: thing_get.a..b — keys joined by '.', '[]' after an array, '{}' after a record",
                "malformed id_access field: thing_get.a[]x — keys joined by '.', '[]' after an array, '{}' after a record",
            ]
        );
    }

    #[test]
    fn admin_role_needs_an_admin_or_keeper_role_gate() {
        let decls: IdAccessDecls = &[("account_id", IdAccess::Admin(IdAccessAdminGate::Role))];
        assert_eq!(
            check_id_access_census(&[spec("account_purge", None, decls)]),
            [
                "admin:role without an admin role gate: account_purge.account_id — the method's roles are not all admin or keeper; a handler-level gate declares admin:field"
            ]
        );
        assert_eq!(
            check_id_access_census(&[spec("account_purge", Some(&["teacher"]), decls)]),
            [
                "admin:role without an admin role gate: account_purge.account_id — the method's roles are not all admin or keeper; a handler-level gate declares admin:field"
            ]
        );
        assert!(check_id_access_census(&[spec("account_purge", Some(KEEPER), decls)]).is_empty());
        assert!(check_id_access_census(&[spec("account_purge", Some(ADMIN), decls)]).is_empty());
        assert!(
            check_id_access_census(&[spec("account_purge", Some(&["admin", "keeper"]), decls)])
                .is_empty()
        );
    }

    /// Gates are any-of, so a mixed `admin` + `teacher` gate admits a
    /// teacher: `admin:role` is refused there and `admin:field` accepted.
    #[test]
    fn a_mixed_role_gate_is_not_admin_gated() {
        const MIXED: &[&str] = &["admin", "teacher"];
        assert_eq!(
            check_id_access_census(&[spec(
                "classroom_update",
                Some(MIXED),
                &[("teacher_actor_id", IdAccess::Admin(IdAccessAdminGate::Role))],
            )]),
            [
                "admin:role without an admin role gate: classroom_update.teacher_actor_id — the method's roles are not all admin or keeper; a handler-level gate declares admin:field"
            ]
        );
        assert!(
            check_id_access_census(&[spec(
                "classroom_update",
                Some(MIXED),
                &[(
                    "teacher_actor_id",
                    IdAccess::Admin(IdAccessAdminGate::Field)
                )],
            )])
            .is_empty()
        );
    }

    #[test]
    fn admin_field_on_an_admin_gated_method_fails() {
        let specs = [spec(
            "classroom_create",
            Some(ADMIN),
            &[(
                "teacher_actor_id",
                IdAccess::Admin(IdAccessAdminGate::Field),
            )],
        )];
        assert_eq!(
            check_id_access_census(&specs),
            [
                "admin:field on an admin-gated method: classroom_create.teacher_actor_id — its roles are all admin or keeper, declare admin:role"
            ]
        );
    }

    #[test]
    fn bound_to_itself_fails() {
        let specs = [spec(
            "thing_get",
            None,
            &[("thing_id", IdAccess::Bound { to: "thing_id" })],
        )];
        assert_eq!(
            check_id_access_census(&specs),
            ["bound to itself: thing_get.thing_id"]
        );
    }

    /// The target must be declared on the same spec: another spec declaring
    /// a field of that name doesn't count.
    #[test]
    fn bound_to_an_undeclared_field_fails() {
        let specs = [
            spec(
                "member_remove",
                None,
                &[("actor_id", IdAccess::Bound { to: "group_id" })],
            ),
            spec("group_get", None, &[("group_id", IdAccess::Member)]),
        ];
        assert_eq!(
            check_id_access_census(&specs),
            ["bound to an undeclared field: member_remove.actor_id → group_id"]
        );
    }

    #[test]
    fn bound_to_a_bound_field_fails() {
        let specs = [spec(
            "member_remove",
            None,
            &[
                ("group_id", IdAccess::Manage),
                ("actor_id", IdAccess::Bound { to: "group_id" }),
                ("role_id", IdAccess::Bound { to: "actor_id" }),
            ],
        )];
        assert_eq!(
            check_id_access_census(&specs),
            [
                "bound to a bound field: member_remove.role_id → actor_id — bind to the field that carries the check"
            ]
        );
    }

    #[test]
    fn testing_backdoors_yield_no_lines() {
        let specs = [spec(
            "_testing_thing",
            None,
            &[
                ("", IdAccess::Admin(IdAccessAdminGate::Role)),
                ("", IdAccess::Bound { to: "" }),
            ],
        )];
        assert!(check_id_access_census(&specs).is_empty());
    }

    /// Lines sort by `{method}.{path}` in byte order, then by rule, whatever
    /// order the specs and their rows come in.
    #[test]
    fn lines_sort_by_key_then_rule() {
        let specs = [
            spec(
                "zeta_set",
                None,
                &[
                    ("b_id", IdAccess::Bound { to: "missing" }),
                    ("a_id", IdAccess::Admin(IdAccessAdminGate::Role)),
                ],
            ),
            spec(
                "alpha_set",
                Some(ADMIN),
                &[
                    ("x_id", IdAccess::Admin(IdAccessAdminGate::Field)),
                    ("x..id", IdAccess::Admin(IdAccessAdminGate::Field)),
                    ("x_id", IdAccess::Admin(IdAccessAdminGate::Field)),
                ],
            ),
        ];
        assert_eq!(
            check_id_access_census(&specs),
            [
                "malformed id_access field: alpha_set.x..id — keys joined by '.', '[]' after an array, '{}' after a record",
                "admin:field on an admin-gated method: alpha_set.x..id — its roles are all admin or keeper, declare admin:role",
                "duplicate id_access declaration: alpha_set.x_id — declare each field once",
                "admin:field on an admin-gated method: alpha_set.x_id — its roles are all admin or keeper, declare admin:role",
                "admin:role without an admin role gate: zeta_set.a_id — the method's roles are not all admin or keeper; a handler-level gate declares admin:field",
                "bound to an undeclared field: zeta_set.b_id → missing",
            ]
        );
    }

    #[test]
    #[should_panic(expected = "id access census failed:\n  bound to itself: thing_get.thing_id")]
    fn the_assert_panics_on_an_offense() {
        super::assert_id_access_census(&[spec(
            "thing_get",
            None,
            &[("thing_id", IdAccess::Bound { to: "thing_id" })],
        )]);
    }
}
