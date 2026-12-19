// Extracts node-semver's test fixture case lists — the input strings only —
// into `crates/fuz_npm/tests/semver/upstream_cases.json`, with the checkout's
// commit. Expected values never come from the fixtures: `gen.mjs` computes
// them from the node-semver bundled in npm. Inputs that need an option
// (`loose`, `includePrerelease`) are kept as plain inputs; `gen.mjs` reads
// every input the way npm does.
//
// Loading a fixture runs it (they are CommonJS modules), so point this only
// at a node-semver checkout you trust.
//
// Usage: node scripts/semver-diff/upstream.mjs [path-to-node-semver]
//   (default: `node-semver` beside this checkout)

import {execFileSync} from 'node:child_process';
import {writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const upstream = resolve(process.argv[2] ?? join(repo, '..', 'node-semver'));
const out = join(repo, 'crates/fuz_npm/tests/semver/upstream_cases.json');

// Which row positions hold a range and which a version, per fixture.
const FIXTURES = {
	'range-parse.js': {ranges: [0]},
	'range-include.js': {ranges: [0], versions: [1]},
	'range-exclude.js': {ranges: [0], versions: [1]},
	'version-gt-range.js': {ranges: [0], versions: [1]},
	'version-lt-range.js': {ranges: [0], versions: [1]},
	'version-not-gt-range.js': {ranges: [0], versions: [1]},
	'version-not-lt-range.js': {ranges: [0], versions: [1]},
	'range-intersection.js': {ranges: [0, 1]},
	'comparator-intersection.js': {ranges: [0, 1]},
	'comparisons.js': {versions: [0, 1]},
	'equality.js': {versions: [0, 1]},
	'valid-versions.js': {versions: [0]},
	'invalid-versions.js': {versions: [0]},
	'increments.js': {versions: [0]},
	'truncations.js': {versions: [0]},
};

const require = createRequire(import.meta.url);
const ranges = new Set();
const versions = new Set();
for (const [file, shape] of Object.entries(FIXTURES)) {
	const rows = require(join(upstream, 'test/fixtures', file));
	for (const row of rows) {
		for (const i of shape.ranges ?? []) {
			if (typeof row[i] === 'string') ranges.add(row[i]);
		}
		for (const i of shape.versions ?? []) {
			if (typeof row[i] === 'string') versions.add(row[i]);
		}
	}
}

const commit = execFileSync('git', ['-C', upstream, 'rev-parse', 'HEAD'], {encoding: 'utf8'}).trim();
const sorted = (set) => [...set].sort(compare_strings);
const doc = {
	node_semver_commit: commit,
	ranges: sorted(ranges),
	versions: sorted(versions),
};
writeFileSync(out, JSON.stringify(doc, null, '\t') + '\n');
console.log(
	`wrote ${out}: ${doc.ranges.length} ranges, ${doc.versions.length} versions ` +
		`(node-semver ${commit})`,
);

/** Code-unit order, so the output never depends on the locale. */
function compare_strings(a, b) {
	return a < b ? -1 : a > b ? 1 : 0;
}
