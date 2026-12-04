//! The key spaces of the per-account failure limiter
//! (`login_account_rate_limiter`), one prefix each, so no bucket can be
//! charged through another's key.
//!
//! - [`login_account_rate_key`] — a login whose submitted username or email
//!   resolved to an account: every failure against that account, whichever
//!   identifier named it, shares one bucket.
//! - [`login_name_rate_key`] — a login that resolved to no account, keyed by
//!   the submitted string. Without the prefixes a miss submitting an
//!   account's id as its username would charge that account's bucket.
//! - [`password_change_rate_key`] — `POST /password`'s wrong-`current_password`
//!   budget. Apart from login's, so failed logins against a username (anyone
//!   can make them) never block its owner's password change.
//!
//! The bucket a login fills is still a lockout: anyone who knows a username
//! can spend its budget and refuse the owner's logins until the window
//! passes. Twin of the TS `auth/account_rate_keys.ts`; the strings match byte
//! for byte.

use uuid::Uuid;

/// The login failure key of a resolved account.
#[must_use]
pub fn login_account_rate_key(account_id: Uuid) -> String {
    format!("login_account:{account_id}")
}

/// The login failure key of a submitted identifier that resolved to no
/// account.
#[must_use]
pub fn login_name_rate_key(submitted: &str) -> String {
    format!("login_name:{submitted}")
}

/// The `POST /password` failure key of an account.
#[must_use]
pub fn password_change_rate_key(account_id: Uuid) -> String {
    format!("password_change:{account_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_match_the_ts_twin() {
        let id = Uuid::parse_str("0b9e1a52-3c4d-4e5f-8a6b-7c8d9e0f1a2b").unwrap();
        assert_eq!(
            login_account_rate_key(id),
            "login_account:0b9e1a52-3c4d-4e5f-8a6b-7c8d9e0f1a2b"
        );
        assert_eq!(login_name_rate_key("alice"), "login_name:alice");
        assert_eq!(
            password_change_rate_key(id),
            "password_change:0b9e1a52-3c4d-4e5f-8a6b-7c8d9e0f1a2b"
        );
    }
}
