# fuzi resolution gate

Holds the resolver (`fuz_package::resolve` over `fuz_npm`'s npm adapter) to
npm: each project is resolved by fuzi and by `npm install
--package-lock-only` over one frozen metadata snapshot, and every
difference between the two graphs must be a named, intended one. Local
only: the snapshot is hundreds of MB of registry documents and is not
committed.

## Files

- `../../crates/fuz_npm/examples/resolve.rs` — fuzi's side:
  `cargo run -p fuz_npm --example resolve -- <dir> --cache <dir> --now <time>
  [--offline] [--policy <json>] [--prefer-lock] --json`. Prints the settled
  graph, or the refusal with its allowance block and notes, as one JSON
  document on stdout (the same bytes for the same inputs), and the run's
  source calls and registry requests as `{"fetches": …}`, the last line of
  stderr (offline, a request shows as a write to the cache). Every graph
  passes `check_invariants`, and its placed tree `check_placement`; a
  violation exits 70.
- `snapshot.mjs` — the snapshot's two stores: fuzi's metadata cache
  (`fuzi-cache/`, filled by fuzi's online runs) and what only npm asked for
  (`npm/`, recorded by `serve.mjs --record`). A name's document is fuzi's
  when fuzi's cache holds it, so both resolvers read the same one.
- `serve.mjs` — a loopback registry over the snapshot: every packument GET
  gets the abbreviated document whatever `Accept` says, with
  `Content-Length`; a recorded tarball is served at its `dist.tarball`
  path. `--record` passes a miss through to registry.npmjs.org (an
  abbreviated document; a tarball only for a version with
  `bundleDependencies`, which `--package-lock-only` extracts), records it,
  and serves it.
- `npm-lock.sh` — npm's side: a copy of the project's `package.json`,
  `npm install --package-lock-only --ignore-scripts --allow-remote=all
  --no-audit --no-fund --no-update-notifier`, a fresh `--cache`, empty
  `--userconfig` and `--globalconfig`, `HOME` in the run directory, the
  registry on loopback. A replay runs inside `unshare -rn`, where only
  loopback exists.
- `compare.mjs` — both resolutions as one instance graph (`name@version`
  instances; npm's edges by Node's resolution walk from each placement)
  and every difference classified into a kind its header lists; an
  unclassified one fails. So does a shared edge whose class differs, or a
  shared instance whose integrity (where npm's lock has one), `os`, or
  `cpu` differs. Against npm's fresh lock, `resolved`, `deprecated`, the
  install script, and `bin` (less a `./` prefix) must match too; against
  the committed lock, `resolved` and `deprecated` where both sides have
  one, and `libc` where the lock has it. `license` is left out, and so is
  `libc` against npm's fresh lock: abbreviated documents carry neither, and
  `libc` changes no npm resolution (arborist reads it only to mark an
  optional package inert).
- `npm.mjs` — the npm on `PATH`, found through its links to its package
  directory, never run: its version and its bundled modules come from
  there, and nothing reads the real `HOME`'s npm config or writes under
  `~/.npm`. An `npm` that is a shim script rather than a link to npm's
  own (a version manager's wrapper) has no npm package above it, and the
  gate fails loudly naming it.
- `run.mjs` — the runner (below).
- `tests/` — `compare.mjs`'s fixture tests:
  `node --test scripts/fuzi-resolve-gate/tests/`.

## Run

```sh
gate=<dir outside the repo>   # holds the snapshot, the fill, and each replay
node scripts/fuzi-resolve-gate/run.mjs fill --gate "$gate" <project-dir>...
node scripts/fuzi-resolve-gate/run.mjs replay --gate "$gate" <project-dir>...
```

`fill` is the one online step. It pins `now`, copies each project's
`package.json` and `package-lock.json` into the fill (every later step,
npm's included, reads the copies), and runs fuzi online for each project
with a `package-lock.json`, fresh and then `--prefer-lock`. No project has
a `"fuz"` block, so each refusal's printed allowance block (and, for a
cooldown refusal, an exemption of the refused name) is passed back as
`--policy` until the run settles; `--prefer-lock` starts from fresh's
settled policy, and the report shows what each mode's own rounds added.
npm then runs once per project through the recording registry.
Fill once per snapshot: documents captured at different times give npm
`ETARGET`. Only the projects' dependency closures go out, the requests
`npm install` makes for them.

`replay` is offline. Per project it re-runs every fuzi step with
`--offline` inside `unshare -rnm`, with no network at all and the
snapshot mounted read-only (stdout must be byte-identical to the online
run's, with no request), runs npm inside the loopback namespace, and
compares fuzi fresh with npm fresh, and fuzi `--prefer-lock` with the
committed lock (expected: one-version unifications). A refused tree is
reported as refused, not compared: only its refusals are classified. It
writes `report.json` and `report.md` under `<gate>/replay-<time>/` and
exits 1 on an unclassified difference, a replay that differs, or a new
file under `~/.npm/_logs`.

`--label <name> --resolve <binary>` fills and replays another build of the
example over the same snapshot, its steps kept apart (`fill-<name>/`).
`fill --label <name> --offline` re-runs the fuzi steps against the
snapshot as filled, at its `now`, with no request and no npm run, for a
changed fuzi over an unchanged snapshot; its replay then shows the steps
are deterministic offline, and a step that misses the cache shows the
snapshot needs a refill.

The projects are the workspace's repos with a `package-lock.json`, checked
out beside this one; the public ones:

```sh
node scripts/fuzi-resolve-gate/run.mjs fill --gate "$gate" ../fuz_schema ../fuz_util \
	../gro ../fuz_css ../fuz_code ../mdz ../fuz_ui ../fuz_app ../fuz_template ../fuz_blog \
	../fuz_repos ../zzz ../fuz_forge ../zap ../cord ../fuz.dev ../docs.fuz.dev ../tsv.fuz.dev \
	../ryanatkn.com ../svelte-docinfo ../blake3 ../syntax-highlighter-bench ../pglet \
	../vscode-extension-tsv-format ../tsv ../corpora ../debgno
```

plus the workspace's other projects, by path. A directory without both files is skipped.

## Needs

cargo, node, npm (the one on `PATH` is the oracle, and its bundled
`semver` and `npm-pick-manifest` classify), `unshare` with unprivileged
user and mount namespaces, and `ip`.
