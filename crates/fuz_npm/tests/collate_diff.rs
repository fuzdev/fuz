//! The ICU `en` differential: `locale_compare_en` against the order node's
//! `localeCompare(…, 'en')` gives the keys `scripts/collate-diff/gen.mjs`
//! enumerates (every ASCII character, every printable pair, triples over
//! the package-name alphabet, ignorable controls, and the shapes npm's
//! lockfiles hold).
//!
//! Two checks: each key against the next in node's order (less, or equal
//! where node ties them), and the keys sorted from code point order with
//! the collator and a stable sort, which must be node's sequence exactly.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a malformed table"
)]

use std::cmp::Ordering;

use fuz_npm::locale_compare_en;
use serde_json::Value;

const EXPECTED: &str = include_str!("collate/expected.json");

fn table() -> (Vec<String>, Vec<usize>) {
    let table: Value = serde_json::from_str(EXPECTED).unwrap();
    let sorted = table["sorted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_string())
        .collect();
    let ties = table["ties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| usize::try_from(i.as_u64().unwrap()).unwrap())
        .collect();
    (sorted, ties)
}

#[test]
fn each_key_compares_to_the_next_as_node_does() {
    let (sorted, ties) = table();
    let mut wrong = Vec::new();
    for (i, pair) in sorted.windows(2).enumerate() {
        let want = if ties.contains(&i) {
            Ordering::Equal
        } else {
            Ordering::Less
        };
        let got = locale_compare_en(&pair[0], &pair[1]);
        if got != want {
            wrong.push(format!(
                "{:?} vs {:?}: {got:?}, node {want:?}",
                pair[0], pair[1]
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn a_stable_sort_from_code_point_order_is_nodes() {
    let (sorted, _) = table();
    let mut keys = sorted.clone();
    keys.sort();
    keys.sort_by(|a, b| locale_compare_en(a, b));
    assert_eq!(keys, sorted);
}
