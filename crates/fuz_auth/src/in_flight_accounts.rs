//! One piece of work in flight per account, in this process.
//!
//! What a rate limit can't give a route whose work is long, such as an upload:
//! an account starts another only once the one before has ended, however it
//! ended.

use std::collections::HashSet;
use std::sync::Arc;

use parking_lot::Mutex;
use uuid::Uuid;

/// The accounts with a piece of work in flight, each of which holds one place.
/// Clones share the set.
#[derive(Clone, Debug, Default)]
pub struct InFlightAccounts(Arc<Mutex<HashSet<Uuid>>>);

impl InFlightAccounts {
    /// Claim `account_id`'s one place, `None` while it is held.
    #[must_use]
    pub fn claim(&self, account_id: Uuid) -> Option<InFlightClaim> {
        let claimed = self.0.lock().insert(account_id);
        claimed.then(|| InFlightClaim {
            accounts: self.clone(),
            account_id,
        })
    }
}

/// An account's one place, given back when dropped.
#[derive(Debug)]
pub struct InFlightClaim {
    accounts: InFlightAccounts,
    account_id: Uuid,
}

impl Drop for InFlightClaim {
    fn drop(&mut self) {
        self.accounts.0.lock().remove(&self.account_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One claim an account at a time, across clones, given back when dropped.
    #[test]
    fn an_account_holds_one_claim_at_a_time() {
        let accounts = InFlightAccounts::default();
        let clone = accounts.clone();
        let (ada, bea) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let claim = accounts.claim(ada).expect("the first");
        assert!(accounts.claim(ada).is_none());
        assert!(clone.claim(ada).is_none());
        assert!(accounts.claim(bea).is_some());
        // a refused claim gave nothing back
        assert!(accounts.claim(ada).is_none());
        drop(claim);
        assert!(clone.claim(ada).is_some());
    }
}
