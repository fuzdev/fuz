# node-semver differential

`fuz_npm`'s `semver` module (`NpmVersion`, `NpmRange`, `NpmSpec`) reads
versions, ranges, and dependency specs as npm does. This directory produces
the table it is tested against: what the `semver` and `npm-package-arg`
bundled in npm say about each case. The Rust side,
`crates/fuz_npm/tests/semver_diff.rs`, reads the table and runs no node.

## Files

In `crates/fuz_npm/tests/semver/`, all checked in:

- `corpus.json` — the dependency specs real projects use (`collect.mjs`).
- `upstream_cases.json` — node-semver's own test fixture case lists, inputs
  only, with the node-semver commit they came from (`upstream.mjs`).
- `expected.json` — the table (`gen.mjs`), from the two files above plus a
  grammar enumeration and hand edge cases in `gen.mjs` itself.

## What is compared

- **Ranges**: node-semver's strict normalized string (`new Range(r).range`)
  must equal `NpmRange::as_str`; where strict refuses and loose accepts, the
  Rust side must refuse with `LooseOnly` and npm's loose reading. Ranges from
  the enumeration, edge cases, and upstream are tested against a version grid
  (each version's `test`, and `max_satisfying`'s pick); ranges from the
  corpus, edge cases, and upstream also against probe versions around their
  bounds. `gen.mjs` fails if strict and loose ever disagree on a range strict
  accepts (its normalized string, or `test` over the grid).
- **Versions**: the strict parse (`.version` and the build metadata), the
  loose reading where only loose accepts, and the order of every accepted
  version.
- **Specs**: npm-package-arg's type (`version`, `range`, `tag`, the
  non-registry types, its errors) and npm's reading of a version or range.

A refusal on the Rust side passes where npm refuses too, or where it is a
named difference the input exhibits (over the length cap, an empty `||`
alternative, a prerelease number above 2^53−1 npm accepts); non-ASCII is
always refused, and named exactly where npm reads it.
See the `semver` module's documentation.

## Regenerate

```sh
node scripts/semver-diff/gen.mjs   # after changing gen.mjs or an input, or under a new npm
cargo test -p fuz_npm --test semver_diff
```

`gen.mjs` loads the oracle from `$(npm root -g)/npm/node_modules` and records
its versions. When the recorded semver version differs from the one loaded, it
writes the new table and exits 1, so an npm upgrade is a reviewed change. CI's
`semver-diff` job installs the pinned npm, runs `gen.mjs`, and fails on any
diff in `crates/fuz_npm/tests/semver/`; moving the pin and the table together
is one change.

The inputs, both manual and workspace-local:

```sh
node scripts/semver-diff/collect.mjs <project-dir>...   # the projects whose specs the corpus holds
node scripts/semver-diff/upstream.mjs [node-semver-dir] # default: ../node-semver beside this checkout
```

The corpus is public, so `collect.mjs` takes the projects to read by name
and walks nothing else. The checked-in corpus comes from public projects,
checked out beside this one:

```sh
node scripts/semver-diff/collect.mjs ../fuz_schema ../fuz_util ../gro ../fuz_css \
	../fuz_code ../mdz ../fuz_ui ../fuz_app ../fuz_template ../fuz_blog ../fuz_repos \
	../zzz ../fuz_forge ../zap ../cord ../fuz.dev ../docs.fuz.dev ../tsv.fuz.dev \
	../ryanatkn.com ../svelte-docinfo ../blake3 ../syntax-highlighter-bench ../pglet \
	../vscode-extension-tsv-format
```

It keeps only registry specs (no `file:`, `npm:`, git, or URL specs, which
carry local paths and names), skips a directory without a `package.json`,
and records no project names.
`upstream.mjs` runs the fixture modules, so point it only at a node-semver
checkout you trust. Run `gen.mjs` after either.
