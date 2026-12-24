//! The env gates a cross-process test binary's rate limiters open through.
//!
//! Every limiter is off by default: the standard cross suites fire hundreds of
//! requests from one host, far past any budget. The login-security and action
//! rate-limit projects spawn the binary with a gate on, to drive the 429 over a
//! real socket. `fuz_app`'s testing server reads the same variables
//! (`testing/cross_backend/spine_surface_constants.ts`).

use fuz_actions::server::StartupError;
use fuz_auth::RateLimiterMode;

/// Enables the login and bootstrap limiters, and the signup ones unless the
/// binary turns them off, as `testing_spine_stub` does.
pub const LOGIN_RATE_LIMIT_ENABLED_ENV: &str = "FUZ_LOGIN_RATE_LIMIT_ENABLED";

/// Enables the action limiters.
pub const ACTION_RATE_LIMIT_ENABLED_ENV: &str = "FUZ_ACTION_RATE_LIMIT_ENABLED";

/// Replaces every action limiter's `max_attempts`.
pub const ACTION_RATE_LIMIT_MAX_ATTEMPTS_ENV: &str = "FUZ_ACTION_RATE_LIMIT_MAX_ATTEMPTS";

/// The action limiters' mode, and the cap that replaces each one's
/// `max_attempts` when given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionRateLimitGate {
    /// Whether the limiters throttle.
    pub mode: RateLimiterMode,
    /// The cap, `None` for each limiter's own.
    pub max_attempts: Option<u32>,
}

/// The login limiters' mode, from `FUZ_LOGIN_RATE_LIMIT_ENABLED`.
///
/// # Errors
///
/// [`StartupError::Config`] when the var is set to something outside
/// [`fuz_sys::env::parse_stringbool`]'s closed set.
pub fn login_rate_limiter_mode_from_vars(
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<RateLimiterMode, StartupError> {
    limiter_mode_from_var(get, LOGIN_RATE_LIMIT_ENABLED_ENV)
}

/// The action limiters' gate, from `FUZ_ACTION_RATE_LIMIT_ENABLED` and
/// `FUZ_ACTION_RATE_LIMIT_MAX_ATTEMPTS`.
///
/// # Errors
///
/// [`StartupError::Config`] on an unrecognized gate value, or as
/// [`action_rate_limit_cap_from_var`].
pub fn action_rate_limit_gate_from_vars(
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<ActionRateLimitGate, StartupError> {
    let mode = limiter_mode_from_var(get, ACTION_RATE_LIMIT_ENABLED_ENV)?;
    Ok(ActionRateLimitGate {
        mode,
        max_attempts: action_rate_limit_cap_from_var(
            get,
            ACTION_RATE_LIMIT_MAX_ATTEMPTS_ENV,
            mode,
        )?,
    })
}

/// The action limiter cap the var `name` sets, `None` when it's unset.
///
/// # Errors
///
/// [`StartupError::Config`] when it isn't a positive integer, or when `mode`
/// isn't enforced: a cap that silently does nothing would leave a suite
/// asserting a throttle the binary never built.
pub fn action_rate_limit_cap_from_var(
    get: &dyn Fn(&str) -> Option<String>,
    name: &str,
    mode: RateLimiterMode,
) -> Result<Option<u32>, StartupError> {
    let Some(raw) = get(name) else {
        return Ok(None);
    };
    let max_attempts = raw
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            StartupError::Config(format!("{name}: expected a positive integer, got {raw:?}"))
        })?;
    if mode != RateLimiterMode::Enforced {
        return Err(StartupError::Config(format!(
            "{name} is set but {ACTION_RATE_LIMIT_ENABLED_ENV} is not"
        )));
    }
    Ok(Some(max_attempts))
}

/// Unset is off, and an unrecognized value is refused, never a silent off.
fn limiter_mode_from_var(
    get: &dyn Fn(&str) -> Option<String>,
    name: &str,
) -> Result<RateLimiterMode, StartupError> {
    let enabled = match get(name) {
        None => false,
        Some(raw) => fuz_sys::env::parse_stringbool(&raw)
            .map_err(|e| StartupError::Config(format!("{name}: {e}")))?,
    };
    Ok(if enabled {
        RateLimiterMode::Enforced
    } else {
        RateLimiterMode::DisabledForTesting
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENFORCED: RateLimiterMode = RateLimiterMode::Enforced;
    const DISABLED: RateLimiterMode = RateLimiterMode::DisabledForTesting;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    fn login(value: Option<&str>) -> Result<RateLimiterMode, StartupError> {
        let pairs: Vec<_> = value
            .map(|value| (LOGIN_RATE_LIMIT_ENABLED_ENV, value))
            .into_iter()
            .collect();
        login_rate_limiter_mode_from_vars(&vars(&pairs))
    }

    fn action(
        enabled: Option<&str>,
        cap: Option<&str>,
    ) -> Result<ActionRateLimitGate, StartupError> {
        let pairs: Vec<_> = [
            enabled.map(|value| (ACTION_RATE_LIMIT_ENABLED_ENV, value)),
            cap.map(|value| (ACTION_RATE_LIMIT_MAX_ATTEMPTS_ENV, value)),
        ]
        .into_iter()
        .flatten()
        .collect();
        action_rate_limit_gate_from_vars(&vars(&pairs))
    }

    #[test]
    fn the_login_gate_reads_the_stringbool_set() {
        assert_eq!(login(None).ok(), Some(DISABLED));
        assert_eq!(login(Some("true")).ok(), Some(ENFORCED));
        assert_eq!(login(Some("off")).ok(), Some(DISABLED));
        assert!(login(Some("ture")).is_err());
    }

    #[test]
    fn the_action_limiters_are_off_unless_gated() {
        let off = ActionRateLimitGate {
            mode: DISABLED,
            max_attempts: None,
        };
        assert_eq!(action(None, None).ok(), Some(off));
        assert_eq!(action(Some("false"), None).ok(), Some(off));
    }

    #[test]
    fn the_action_gate_enforces_with_an_optional_cap() {
        for (cap, max_attempts) in [(None, None), (Some(" 6 "), Some(6))] {
            assert_eq!(
                action(Some("1"), cap).ok(),
                Some(ActionRateLimitGate {
                    mode: ENFORCED,
                    max_attempts
                })
            );
        }
    }

    #[test]
    fn a_bad_action_pair_refuses_to_start() {
        // a cap without the gate would do nothing
        for enabled in [None, Some("false")] {
            assert_eq!(
                action(enabled, Some("6")).expect_err("refused").to_string(),
                "invalid configuration: FUZ_ACTION_RATE_LIMIT_MAX_ATTEMPTS is set but FUZ_ACTION_RATE_LIMIT_ENABLED is not"
            );
        }
        for cap in ["0", "-1", "", "six", "4294967296"] {
            assert!(action(Some("true"), Some(cap)).is_err(), "{cap}");
        }
        assert!(action(Some("enable"), None).is_err());
    }
}
