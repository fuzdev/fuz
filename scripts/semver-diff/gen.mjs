// Generates `crates/fuz_npm/tests/semver/expected.json`: what npm's own
// node-semver and npm-package-arg say about every case, for `fuz_npm`'s
// `semver_diff` test to hold `fuz_npm::NpmRange` and friends to.
//
// Inputs, all checked in: `corpus.json` (`collect.mjs`), `upstream_cases.json`
// (`upstream.mjs`), and the grammar enumeration and edge cases below. The
// oracle is the npm on PATH: `semver` and `npm-package-arg` are loaded from
// `$(npm root -g)/npm/node_modules`, and their versions are recorded. The
// output is deterministic (sorted, one case per line), so `git diff
// --exit-code` over it is the drift check CI runs.
//
// Exits 1 after writing when the recorded semver version differs from the
// one loaded: the table then moved because npm did, and needs review.
//
// Usage: node scripts/semver-diff/gen.mjs

import {execFileSync} from 'node:child_process';
import {existsSync, readFileSync, writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const dir = join(repo, 'crates/fuz_npm/tests/semver');
const out = join(dir, 'expected.json');

const npm_root = execFileSync('npm', ['root', '-g'], {encoding: 'utf8'}).trim();
const require = createRequire(join(npm_root, 'npm', 'package.json'));
const semver = require('semver');
const npa = require('npm-package-arg');
const semver_version = require('semver/package.json').version;
const npa_version = require('npm-package-arg/package.json').version;

const corpus = JSON.parse(readFileSync(join(dir, 'corpus.json'), 'utf8'));
const upstream = JSON.parse(readFileSync(join(dir, 'upstream_cases.json'), 'utf8'));

const MAX = '9007199254740991'; // Number.MAX_SAFE_INTEGER, 2^53-1
const OVER = '9007199254740992';

// The version grid every range is tested against.
const grid = [];
for (const M of [0, 1, 2]) {
	for (const m of [0, 1, 2]) {
		for (const p of [0, 1, 3]) {
			for (const pr of ['', '-0', '-alpha', '-alpha.1', '-beta.2', '-rc.1']) {
				grid.push(`${M}.${m}.${p}${pr}`);
			}
		}
	}
}
// Equal versions differing in build metadata: the first wins a max.
grid.push('1.1.1+a', '1.1.1+b', '1.1.1-rc.1+a', `${MAX}.0.0`, `0.0.0-${MAX}`);

// The grammar enumeration: partial versions under each operator, then pairs,
// alternatives, and hyphen ranges built from them.
const partials = [];
for (const M of ['0', '1', 'x', '*']) {
	partials.push(M);
	for (const m of ['0', '1', 'x']) {
		partials.push(`${M}.${m}`);
		for (const p of ['0', '3', 'x']) {
			const pres = p === 'x' ? ['', '-beta.1'] : ['', '-0', '-beta.1'];
			for (const pr of pres) partials.push(`${M}.${m}.${p}${pr}`);
		}
	}
}
const OPS = ['', '=', '>', '>=', '<', '<=', '~', '^', '~>', 'v', '>= ', '^ '];
const atoms = [];
for (const op of OPS) for (const p of partials) atoms.push(op + p);
const enumerated = new Set(atoms);
// A fixed stride through the atoms, so the combinations are deterministic.
const pick = (i) => atoms[(i * 7919) % atoms.length];
for (let i = 0; i < 300; i++) enumerated.add(`${pick(i)} ${pick(i + 1)}`);
for (let i = 0; i < 200; i++) enumerated.add(`${pick(i)} || ${pick(i + 3)}`);
for (let i = 0; i < 60; i++) enumerated.add(`${pick(i)} ${pick(i + 5)} || ${pick(i + 7)}`);
for (const a of ['1', '1.2', '1.2.3', '1.2.3-beta', 'x', '0.x', 'v1.2.3', '1.2.x']) {
	for (const b of ['2', '2.3', '2.3.4', '2.3.4-rc.1', 'x', '2.x', '2.3.x']) {
		enumerated.add(`${a} - ${b}`);
	}
}

// Hand edge cases: whitespace, build metadata, the named differences, and
// the corners of the desugaring.
const edges = [
	'', ' ', '||', '|| 1', '1 ||', '^1.0.0 ||', '1 || || 2', '1 || +b', '+b', '1 |', '1 | 2',
	'  ^1.2.3  ', '\t>=1.0.0\n<2.0.0', '>=1.0.0\u000b<2.0.0', '>=1.0.0\f<2.0.0', '>=1.0.0\r\n<2.0.0',
	'> 1.0.0', '>  1.0.0', '> = 1.0.0', '>=  v1.0.0', '~ 1.2', '~> 1.2', '^ 1.2', '~  1.2', '^  1',
	'1.2.3 - 2.3.4', '1.2.3  -  2.3.4', '1.2.3 -2.3.4', '1.2.3- 2.3.4', '1 - 2 || 3 - 4', '1 - 2 - 3',
	'- 1', '1 -', '1.2.3+b - 2.3.4+c', '1.2.3 +b - 2', 'v1 - v2', '=1 - =2', '>1 - 2',
	'^1.2.3+build', '1.2.3+a.b-c', '1.2.3+', '1.2.3+.a', '>=1.2.3+b <2', '~1.2.3+b',
	'>*', '<*', '>=*', '<=*', '=*', '*.*', 'x.x.x', '*.1', 'x.1.x', '1.x.1', '1.*.3', 'X', '1.X', '1.2.X',
	'>1', '>1.2', '>1.2.3', '<=1', '<=1.2', '<1.x', '>=1.x', '>0.x', '<0.0.x', '=1.x', '==1',
	'^0', '^0.0', '^0.0.0', '^0.0.1', '^0.1', '^0.1.0-rc.1', '^0.0.1-rc.1', '~0', '~0.0', '~0.0.1-rc.1',
	'>=0.0.0', '>= 0.0.0', '>=0.0.0 <1', '>=0.0.0-0', '<0.0.0-0', '<0.0.0-0 || 1', '>=1 <0.0.0-0', '1 || <0.0.0-0',
	'1.1.1', '=1.1.1', '1.1.1-rc.1', '>=1.1.1 <=1.1.1', '>=1.0.0 >=1.0.0', '1.0.0 1.0.0', '* 1', '1 *', 'x || 1', '1 || x', '>=0.0.0 || 1',
	'1.2.3-beta.01', '1.2.3-01', '01.2.3', '1.02.3', '>=01', '~01.2', '^1.2.3beta', '1.2.3beta', '1.2.3-beta+',
	'1.2.3.4', '1.2.3-', 'a', 'latest', 'next', '1.2.3 latest', 'v', '=v1.2.3', 'v=1.2.3', '==1.2.3', '>>1', '<>1',
	'~>~1', '^^1', '~^1', '^~1', '>=1.2.3<2', '1.2.3<2', '>=1.2.3, <2', '1,2',
	`${MAX}.0.0`, `^${MAX}.0.0`, `~${MAX}`, `~0.${MAX}`, `^0.0.${MAX}`, `>${MAX}`, `<=${MAX}.x`, `${MAX}.x`,
	`${OVER}.0.0`, `>=${OVER}`, `>=1.0.0-${MAX}`, `>=1.0.0-${OVER}`, `1.0.0 - ${MAX}`, `1.0.0 - 1.${MAX}`,
	`>=1 x.${OVER}`, `>=1 >${OVER}.x`, '99999999999999999999999', '>=1.0.0 99999999999999999999.x',
	'>=1 >999999999999999999999.x', '1 - 999999999999999999999.x', `>=1.0.0-${OVER} || ^${MAX}`,
	`01.2.3-${OVER}`, `>=1.2.3beta.${OVER}`, `1.007.211 == v10 <= 2.10.1-${OVER}.rc`,
	'~ 1.2 ~ 1.3', '~> 1 ~> 2', '^ 1 ^ 2',
	'^1.0.0\u00a0', '\u00a0^1.0.0', '^1.0.0 || \u00a0', '^1.0.0 \u2028', '>=1.0.0 é', '\u0001', '1\u0000',
	'\uff3e1.0.0', '^1.0.0 \uff3e2.0.0', '\u200b^1.0.0', '^1.0.0\u200b', '>=1.0.0 \u{1f600}', '1.0.0 - \uff12.0.0',
	'\u3000^1.0.0', '^1.0.0 || é', 'é || ^1.0.0', '\u00a0\uff3e1.0.0', 'éé', '\uff3e'.repeat(86),
	'>=1.0.0 ' + '1.0.0 '.repeat(41), '>=1.0.0 ' + '1.0.0 '.repeat(42), '1'.repeat(257), '1.0.0-' + 'a'.repeat(250),
];

// Each range is tested over the grid, its own probes (below), or both: the
// enumeration's small numbers sit inside the grid, while the corpus's sit
// mostly above it, where only probes reach.
const ranges = new Map(); // input -> {grid, probes}
for (const r of enumerated) ranges.set(r, {grid: true, probes: false});
for (const r of [...edges, ...upstream.ranges]) {
	if (!ranges.has(r)) ranges.set(r, {grid: true, probes: true});
}
for (const r of corpus) {
	if (!ranges.has(r)) ranges.set(r, {grid: false, probes: true});
}

const try_range = (r, loose) => {
	try {
		return new semver.Range(r, {loose});
	} catch {
		return null;
	}
};
const bits = (range, versions) => {
	let hex = '';
	for (let i = 0; i < versions.length; i += 4) {
		let nibble = 0;
		for (let j = 0; j < 4 && i + j < versions.length; j++) {
			if (range.test(versions[i + j])) nibble |= 1 << j;
		}
		hex += nibble.toString(16);
	}
	return hex;
};
const max_index = (versions, r) => {
	const max = semver.maxSatisfying(versions, r);
	return max === null ? null : versions.indexOf(max);
};
// Versions around each comparator's bound: the bound, the next patch, minor,
// and major, the previous patch, and the prerelease neighbors that the
// prerelease rule turns on.
const probes_for = (range) => {
	const set = new Set();
	for (const comps of range.set) {
		for (const c of comps) {
			if (c.semver === semver.Comparator.ANY) continue;
			const v = c.semver;
			const base = `${v.major}.${v.minor}.${v.patch}`;
			set.add(v.version);
			if (v.prerelease.length > 0) {
				set.add(base);
				set.add(semver.inc(v.version, 'prerelease'));
			} else {
				set.add(`${base}-0`);
			}
			for (const kind of ['patch', 'minor', 'major']) set.add(semver.inc(v.version, kind));
			if (v.patch > 0) set.add(`${v.major}.${v.minor}.${v.patch - 1}`);
		}
	}
	return [...set].filter((v) => typeof v === 'string' && semver.valid(v) === v && !grid.includes(v)).sort(compare_strings);
};

const range_cases = [];
for (const input of [...ranges.keys()].sort(compare_strings)) {
	const strict = try_range(input, false);
	const loose = try_range(input, true);
	// `loose` only where strict refuses: elsewhere the two are checked equal.
	const entry = {input, strict: strict?.range ?? null};
	if (!strict) entry.loose = loose?.range ?? null;
	if (strict) {
		// npm reads specs loosely; strict is fuzi's only safe stand-in where
		// the two agree. A disagreement is a new npm difference to handle.
		if (loose.range !== strict.range || bits(loose, grid) !== bits(strict, grid)) {
			throw new Error(`strict and loose disagree on ${JSON.stringify(input)}`);
		}
		const kind = ranges.get(input);
		if (kind.grid) {
			entry.test = bits(strict, grid);
			entry.max = max_index(grid, strict);
		}
		if (kind.probes) {
			const probes = probes_for(strict);
			if (probes.length > 0) {
				entry.probes = probes;
				entry.probe_test = bits(strict, probes);
				entry.probe_max = max_index(probes, strict);
			}
		}
	}
	range_cases.push(entry);
}

const version_inputs = new Set([
	...grid,
	...corpus.filter((s) => semver.valid(s, true)),
	...upstream.versions,
	' v1.2.3 ', 'v1.2.3', '=1.2.3', 'v 1.2.3', '1.2.3beta', '1.2.3-01', '01.2.3', '1.2.3+01', '1.2.3-a.01b',
	'1.2', '1.2.3.4', '1.2.3-', '1.2.3+', '1.2.3\u00a0', '\uff11.2.3', '1.2.3\u200b', '\u00a0v1.2.3', '1.2.3beta\u00a0', `${MAX}.0.0`, `${OVER}.0.0`, `1.0.0-${MAX}`,
	`1.0.0-${OVER}`, `1.0.0-${MAX}.a`, `01.2.3-${OVER}`, `1.2.3beta.${OVER}`, `v01.2.3-${OVER}`, `${OVER}.0.0-${OVER}`, '1.0.0-' + 'a'.repeat(250), '1.0.0-' + 'a'.repeat(251),
	'1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1',
	'1.0.0-0A', '1.0.0-a-b', '1.0.0--', '1.0.0-0.0', '1.0.0+a', '1.0.0+b',
]);
const try_version = (v, loose) => {
	try {
		return new semver.SemVer(v, {loose});
	} catch {
		return null;
	}
};
const version_cases = [...version_inputs].sort(compare_strings).map((input) => {
	const strict = try_version(input, false);
	const loose = try_version(input, true);
	const entry = {input, strict: strict?.version ?? null, loose: loose?.version ?? null};
	if (strict) entry.build = strict.build.join('.');
	return entry;
});
// Rank among every strict version (equal versions share one).
const strict_versions = version_cases.filter((c) => c.strict !== null);
const ordered = [...strict_versions].sort((a, b) => semver.compare(a.input, b.input));
let rank = -1;
ordered.forEach((c, i) => {
	if (i === 0 || semver.compare(ordered[i - 1].input, c.input) !== 0) rank++;
	c.rank = rank;
});

const spec_inputs = new Set([
	...corpus,
	'', ' ', 'latest', 'next', 'beta-1', "it's", 'a(b)', '*', 'x', '1', 'v1.2.3', '=1.2.3', ' 1.2.3 ',
	'1.2.3beta', '^1 ||', 'a b', 'tag%', 'tag#x', 'npm:x@1', 'NPM:x@1', 'file:x', './x', '../x', '/x',
	'~/x', 'C:x', 'x.tgz', 'x.tar.gz', 'x.TAR', 'a/b', 'github:a/b', 'git+ssh://x', 'git://x', 'http://x',
	'workspace:^', 'catalog:', 'link:x', 'é', '\uff3e1.0.0', '^1.0.0\u00a0', '>=1.0.0 é', '1.2.3\u00a0',
	'\u00a0latest', '\u3000next', ' .x\u00a0', '\u00a0' + '\uff3e'.repeat(86), `${OVER}`, `^${MAX}.0.0`, '1'.repeat(257),
	`01.2.3-${OVER}`, `1.2.3beta.${OVER}`, `v01.2.3-${OVER}`, '99999999999999999999',
]);
const spec_cases = [...spec_inputs].sort(compare_strings).map((input) => {
	try {
		const res = npa.resolve('x', input, '/');
		const entry = {input, npa: res.type};
		// npm's reading (loose), for a version or range.
		if (res.type === 'version') entry.reading = semver.valid(res.fetchSpec, true);
		if (res.type === 'range') entry.reading = semver.validRange(res.fetchSpec, true);
		return entry;
	} catch (e) {
		return {input, npa: `error:${e.code ?? 'unknown'}`};
	}
});

const previous = existsSync(out) ? JSON.parse(readFileSync(out, 'utf8')).semver : null;

const lines = (cases) => cases.map((c) => '\t\t' + JSON.stringify(c)).join(',\n');
const text =
	'{\n' +
	`\t"semver": ${JSON.stringify(semver_version)},\n` +
	`\t"npm_package_arg": ${JSON.stringify(npa_version)},\n` +
	`\t"node_semver_commit": ${JSON.stringify(upstream.node_semver_commit)},\n` +
	`\t"grid": ${JSON.stringify(grid)},\n` +
	`\t"ranges": [\n${lines(range_cases)}\n\t],\n` +
	`\t"versions": [\n${lines(version_cases)}\n\t],\n` +
	`\t"specs": [\n${lines(spec_cases)}\n\t]\n` +
	'}\n';
writeFileSync(out, text);
console.log(
	`wrote ${out}: ${range_cases.length} ranges, ${version_cases.length} versions, ` +
		`${spec_cases.length} specs (semver ${semver_version}, npm-package-arg ${npa_version})`,
);
if (previous !== null && previous !== semver_version) {
	console.error(
		`semver-diff: the table recorded semver ${previous}; npm here bundles ${semver_version}. ` +
			`The table was regenerated from ${semver_version}: review it, run the fuz_npm tests, and ` +
			`commit it (node scripts/semver-diff/gen.mjs), or run under an npm that bundles semver ${previous}.`,
	);
	process.exit(1);
}

/** Code-unit order, so the output never depends on the locale. */
function compare_strings(a, b) {
	return a < b ? -1 : a > b ? 1 : 0;
}
