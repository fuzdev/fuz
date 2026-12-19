// Collects the dependency specs real projects use into
// `crates/fuz_npm/tests/semver/corpus.json`: every registry spec (version,
// range, or tag, as npm-package-arg reads it) in each project's
// `package.json` and in every entry of its `package-lock.json`. Specs that
// aren't registry specs (`file:`, `npm:`, git, URLs) are left out — they
// would carry local paths and names — as are the projects' names: the
// corpus is a sorted list of distinct spec strings.
//
// Manual and workspace-local: run it after the projects' dependencies move,
// then `gen.mjs`, and commit both outputs. The corpus is public: name only
// projects whose dependency specs may be published (a directory without a
// package.json is skipped).
//
// Usage: node scripts/semver-diff/collect.mjs <project-dir>...

import {readFileSync, writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const out = join(repo, 'crates/fuz_npm/tests/semver/corpus.json');

const npm_root = execFileSync('npm', ['root', '-g'], {encoding: 'utf8'}).trim();
const require = createRequire(join(npm_root, 'npm', 'package.json'));
const npa = require('npm-package-arg');

const FIELDS = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];

const dirs = process.argv.slice(2).map((d) => resolve(d));
if (dirs.length === 0) {
	console.error('usage: node scripts/semver-diff/collect.mjs <project-dir>...');
	process.exit(2);
}

const specs = new Set();
const add_fields = (manifest) => {
	for (const field of FIELDS) {
		for (const spec of Object.values(manifest?.[field] ?? {})) {
			if (typeof spec === 'string') specs.add(spec);
		}
	}
};
const read_json = (path) => {
	try {
		return JSON.parse(readFileSync(path, 'utf8'));
	} catch {
		return null;
	}
};

let projects = 0;
for (const dir of dirs) {
	const manifest = read_json(join(dir, 'package.json'));
	if (!manifest) continue;
	projects++;
	add_fields(manifest);
	const lock = read_json(join(dir, 'package-lock.json'));
	for (const entry of Object.values(lock?.packages ?? {})) add_fields(entry);
}

const registry = [...specs].filter((spec) => {
	try {
		return ['version', 'range', 'tag'].includes(npa.resolve('x', spec, repo).type);
	} catch {
		return true; // refused by npa: still a useful case
	}
});
registry.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
writeFileSync(out, JSON.stringify(registry, null, '\t') + '\n');
console.log(`wrote ${out}: ${registry.length} specs from ${projects} projects`);
