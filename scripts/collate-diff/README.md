# ICU `en` collation differential

npm sorts a lockfile's keys with `json-stringify-nice`, which compares
them by `a.localeCompare(b, 'en')`: ICU's root collation, not code point
order (`a_b` before `a-b`, `a` before `A` before `a_b`, no numeric
collation). `fuz_npm`'s `locale_compare_en` is a hand collator over ASCII
for the `package-lock.json` projection. This directory produces the table
it is tested against: node's own order over an enumeration of keys. The
Rust side, `crates/fuz_npm/tests/collate_diff.rs`, reads the table and runs
no node.

## The table

`crates/fuz_npm/tests/collate/expected.json`, checked in: the keys in
node's order (from a code point sorted start, so keys that compare equal
keep that order, as a stable sort does), the indices where a key ties the
next, and the node and ICU versions that produced it. The keys are every
ASCII character, every pair of printable ASCII characters, triples over
the package-name alphabet and its separators, ignorable control
characters inside keys, and the shapes npm's lockfiles hold (`node_modules/`
paths, scoped names, field names).

The test holds each key to the next (less, or equal at a tie) and sorts the
keys from code point order with the collator, which must give node's
sequence. Beyond ASCII the collator is an approximation (the module's
rustdoc); the table holds no such key.

## Regenerate

```sh
node scripts/collate-diff/gen.mjs   # after changing gen.mjs, or under a new node or ICU
cargo test -p fuz_npm --test collate_diff
```

`--keys <file.json>` (repeatable) adds every object key of a JSON file, for
a local run over real lockfiles; `--out <file>` writes the table elsewhere.
The committed table is the enumeration alone.
