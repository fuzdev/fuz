// Fixture tests for compare.mjs: a kind's positive case and the negatives
// its predicate's conjuncts exist for, and differences no kind may swallow.
//
//   node --test scripts/fuzi-resolve-gate/tests/
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';

import {compare} from '../compare.mjs';

// A snapshot holding abbreviated documents in the npm store.
const snapshot = mkdtempSync(join(tmpdir(), 'fuzi-resolve-gate-'));
process.on('exit', () => rmSync(snapshot, {recursive: true, force: true}));
const packument = (name, latest, versions) => {
	const doc = {name, 'dist-tags': {latest}, versions: {}};
	for (const [v, extra] of Object.entries(versions)) doc.versions[v] = {name, version: v, dist: {tarball: `https://registry.npmjs.org/${name}/-/${name}-${v}.tgz`}, ...extra};
	mkdirSync(join(snapshot, 'npm', 'abbrev'), {recursive: true});
	writeFileSync(join(snapshot, 'npm', 'abbrev', `${name}.json`), JSON.stringify(doc));
};
const inst = (name, version, edges = {}) => ({name, version, integrity: null, has_install_script: false, os: [], cpu: [], bin: {}, edges});
const doc = (root, instances) => ({status: 'resolved', root, instances: Object.fromEntries(instances.map((i) => [`${i.name}@${i.version}`, i])), notes: []});
const e = (spec, target) => ({spec, target});
// The fill's `now` every case runs at.
const NOW = '2026-12-19T04:00:44Z';
const run = (lock, fuzi, mode = 'fresh', now = NOW) => compare({lock: {packages: lock}, fuzi, snapshot, mode, now});
const kinds = (r) => r.differences.map((d) => d.kind);

// --- slot_assignment -----------------------------------------------------------

packument('m', '1.2.0', {'1.1.0': {}, '1.2.0': {}});
const slot_fuzi = doc({prod: {m: e('1.1.0', 'm@1.1.0'), a: e('1.0.0', 'a@1.0.0'), c: e('1.0.0', 'c@1.0.0')}}, [
	inst('m', '1.1.0'),
	inst('m', '1.2.0'),
	inst('a', '1.0.0', {prod: {m: e('^1.1.0', 'm@1.2.0')}}),
	inst('c', '1.0.0', {prod: {m: e('1.2.0', 'm@1.2.0')}}),
]);

test('slot_assignment: npm reuses the root copy, fuzi takes its own pick', () => {
	const r = run(
		{
			'': {dependencies: {m: '1.1.0', a: '1.0.0', c: '1.0.0'}},
			'node_modules/m': {version: '1.1.0'},
			'node_modules/a': {version: '1.0.0', dependencies: {m: '^1.1.0'}},
			'node_modules/c': {version: '1.0.0', dependencies: {m: '1.2.0'}},
			'node_modules/c/node_modules/m': {version: '1.2.0'},
		},
		slot_fuzi,
	);
	assert.deepEqual(r.unclassified, []);
	assert.ok(kinds(r).includes('slot_assignment'));
});

test('slot_assignment needs npm on its root copy', () => {
	const r = run(
		{
			'': {dependencies: {m: '1.2.0', a: '1.0.0', c: '1.0.0'}},
			'node_modules/m': {version: '1.2.0'},
			'node_modules/a': {version: '1.0.0', dependencies: {m: '^1.1.0'}},
			'node_modules/a/node_modules/m': {version: '1.1.0'},
			'node_modules/c': {version: '1.0.0', dependencies: {m: '1.2.0'}},
		},
		doc({prod: {m: e('1.2.0', 'm@1.2.0'), a: e('1.0.0', 'a@1.0.0'), c: e('1.0.0', 'c@1.0.0')}}, [
			inst('m', '1.1.0'),
			inst('m', '1.2.0'),
			inst('a', '1.0.0', {prod: {m: e('^1.1.0', 'm@1.2.0')}}),
			inst('c', '1.0.0', {prod: {m: e('1.2.0', 'm@1.2.0')}}),
		]),
	);
	assert.ok(r.unclassified.some((u) => u.what === 'edge' && u.requirer === 'a@1.0.0'));
});

test("slot_assignment needs fuzi on the range's own tier pick", () => {
	packument('n', '1.2.0', {'1.1.0': {}, '1.1.5': {}, '1.2.0': {deprecated: 'no'}});
	const r = run(
		{
			'': {dependencies: {n: '1.1.0', a: '1.0.0', c: '1.0.0'}},
			'node_modules/n': {version: '1.1.0'},
			'node_modules/a': {version: '1.0.0', dependencies: {n: '^1.1.0'}},
			'node_modules/c': {version: '1.0.0', dependencies: {n: '1.2.0'}},
			'node_modules/c/node_modules/n': {version: '1.2.0'},
		},
		doc({prod: {n: e('1.1.0', 'n@1.1.0'), a: e('1.0.0', 'a@1.0.0'), c: e('1.0.0', 'c@1.0.0')}}, [
			inst('n', '1.1.0'),
			inst('n', '1.2.0'),
			inst('a', '1.0.0', {prod: {n: e('^1.1.0', 'n@1.2.0')}}),
			inst('c', '1.0.0', {prod: {n: e('1.2.0', 'n@1.2.0')}}),
		]),
	);
	assert.ok(r.unclassified.some((u) => u.what === 'edge' && u.requirer === 'a@1.0.0'));
});

// --- required_peer_two_slots ---------------------------------------------------

const peer_lock = {
	'': {dependencies: {r: '1.0.0', p: '2.0.0'}},
	'node_modules/r': {version: '1.0.0', peerDependencies: {p: '>=1'}},
	'node_modules/p': {version: '2.0.0'},
};
const refused = (cls, requirer = 'r@1.0.0') => ({
	status: 'unresolvable',
	refusals: [{kind: 'peer_needs_context', package: 'p', message: 'p: …', detail: {requirer, class: cls, range: '>=1', candidates: ['p@1.0.0', 'p@2.0.0']}}],
});

test('required_peer_two_slots: a required peer npm resolves', () => {
	assert.deepEqual(kinds(run(peer_lock, refused('peer'))), ['required_peer_two_slots']);
});
test('required_peer_two_slots is never an optional peer', () => {
	assert.equal(run(peer_lock, refused('optional_peer')).unclassified.length, 1);
});
test('required_peer_two_slots needs npm to resolve the peer', () => {
	const lock = structuredClone(peer_lock);
	delete lock['node_modules/p'];
	assert.equal(run(lock, refused('peer')).unclassified.length, 1);
});

// --- differences no kind may swallow -------------------------------------------

test('loose_only: a range only the loose parse reads', () => {
	const fuzi = {
		status: 'unresolvable',
		refusals: [{
			kind: 'range_invalid',
			package: 'x',
			message: 'x: fuzi refuses range "1.2.3beta" (from package.json), which npm may accept: it needs npm\'s loose parsing (npm reads it as "1.2.3-beta") — edit it in package.json',
			detail: {class: 'prod', requirer: null, spec: '1.2.3beta', reason: 'it needs npm\'s loose parsing (npm reads it as "1.2.3-beta")', stricter: true},
		}],
	};
	assert.deepEqual(kinds(run({'': {}}, fuzi)), ['loose_only']);
});

test('loose_only is the loose-parse reason, not any message holding "loose"', () => {
	const fuzi = {
		status: 'unresolvable',
		refusals: [{
			kind: 'range_invalid',
			package: 'js-tokens',
			message: 'js-tokens: fuzi refuses range "^3.0.0 ||" (from loose-envify@1.4.0), which npm may accept: it has an empty "||" alternative, which npm reads as "*" — upgrade loose-envify@1.4.0, or install with npm',
			detail: {class: 'prod', requirer: 'loose-envify@1.4.0', spec: '^3.0.0 ||', stricter: true},
		}],
	};
	assert.equal(run({'': {}}, fuzi).unclassified.length, 1);
});

test('optional_peer_unsatisfied needs npm to call the peer optional', () => {
	packument('y', '2.0.0', {'1.0.0': {}, '2.0.0': {}});
	const r = run(
		{
			'': {dependencies: {v: '1.0.0', y: '1.0.0'}},
			'node_modules/v': {version: '1.0.0', peerDependencies: {y: '^2'}}, // no peerDependenciesMeta: required
			'node_modules/v/node_modules/y': {version: '2.0.0'},
			'node_modules/y': {version: '1.0.0'},
		},
		doc({prod: {v: e('1.0.0', 'v@1.0.0'), y: e('1.0.0', 'y@1.0.0')}}, [
			inst('v', '1.0.0', {optional_peer: {y: {spec: '^2', absent: 'unsatisfied', selected: ['y@1.0.0']}}}),
			inst('y', '1.0.0'),
		]),
	);
	assert.ok(r.unclassified.length > 0, JSON.stringify(r.counts));
});

test("one_version needs fuzi's version to be one npm holds", () => {
	const r = run(
		{
			'': {dependencies: {foo: '^1.0.0', bar: '1.0.0'}},
			'node_modules/foo': {version: '1.0.0'},
			'node_modules/bar': {version: '1.0.0', dependencies: {foo: '^1.1.0'}},
			'node_modules/bar/node_modules/foo': {version: '1.1.0'},
		},
		doc({prod: {foo: e('^1.0.0', 'foo@1.2.0'), bar: e('1.0.0', 'bar@1.0.0')}}, [
			inst('foo', '1.2.0'),
			inst('bar', '1.0.0', {prod: {foo: e('^1.1.0', 'foo@1.2.0')}}),
		]),
	);
	assert.ok(r.unclassified.length > 0, JSON.stringify(r.counts));
});

test('a shared instance whose integrity differs fails', () => {
	const fuzi = doc({prod: {z: e('1.0.0', 'z@1.0.0')}}, [{...inst('z', '1.0.0'), integrity: 'sha512-AAAA'}]);
	const r = run({'': {dependencies: {z: '1.0.0'}}, 'node_modules/z': {version: '1.0.0', integrity: 'sha512-BBBB'}}, fuzi);
	assert.ok(r.unclassified.length > 0);
});

test('an edge whose class differs fails', () => {
	const fuzi = doc({dev: {z: e('1.0.0', 'z@1.0.0')}}, [inst('z', '1.0.0')]);
	const r = run({'': {dependencies: {z: '1.0.0'}}, 'node_modules/z': {version: '1.0.0'}}, fuzi);
	assert.ok(r.unclassified.length > 0);
});

// --- shared-instance fields --------------------------------------------------------

// One instance `z@1.0.0` the root requires, with these lock-entry and fuzi
// fields.
const field_case = (entry, fi, mode) =>
	run(
		{'': {dependencies: {z: '1.0.0'}}, 'node_modules/z': {version: '1.0.0', ...entry}},
		doc({prod: {z: e('1.0.0', 'z@1.0.0')}}, [{...inst('z', '1.0.0'), ...fi}]),
		mode,
	);
const gated = (r, field) => r.unclassified.some((u) => u.what === 'field' && u.field === field);

for (const mode of ['fresh', 'lock']) {
	test(`${mode}: an os or cpu mismatch fails, and a match passes`, () => {
		assert.ok(gated(field_case({os: ['linux']}, {os: ['darwin']}, mode), 'os'));
		assert.ok(gated(field_case({cpu: 'x64'}, {cpu: ['arm64']}, mode), 'cpu'));
		assert.deepEqual(field_case({os: 'linux', cpu: ['x64']}, {os: ['linux'], cpu: ['x64']}, mode).unclassified, []);
	});
	test(`${mode}: resolved and deprecated mismatches fail where both sides have one`, () => {
		assert.ok(gated(field_case({resolved: 'https://a/z.tgz'}, {resolved: 'https://b/z.tgz'}, mode), 'resolved'));
		assert.ok(gated(field_case({deprecated: 'old'}, {deprecated: 'older'}, mode), 'deprecated'));
		assert.ok(gated(field_case({deprecated: true}, {deprecated: 'old'}, mode), 'deprecated'));
		assert.deepEqual(field_case({resolved: 'https://a/z.tgz', deprecated: true}, {resolved: 'https://a/z.tgz', deprecated: ''}, mode).unclassified, []);
	});
}

test('lock: a resolved or deprecated the lock omits passes', () => {
	assert.deepEqual(field_case({}, {resolved: 'https://a/z.tgz', deprecated: 'old'}, 'lock').unclassified, []);
	assert.deepEqual(field_case({deprecated: 'old'}, {deprecated: null}, 'lock').unclassified, []);
});

test('lock: a libc list holding a null matches fuzi\'s ?', () => {
	assert.deepEqual(field_case({libc: ['glibc', null]}, {libc: ['?']}, 'lock').unclassified, []);
	assert.ok(gated(field_case({libc: ['glibc', null]}, {libc: ['glibc']}, 'lock'), 'libc'));
});

test('compare refuses a missing mode or now', () => {
	assert.throws(() => compare({lock: {packages: {'': {}}}, fuzi: doc({}, []), snapshot, now: NOW}));
	assert.throws(() => compare({lock: {packages: {'': {}}}, fuzi: doc({}, []), snapshot, mode: 'fresh'}));
});

test('fresh: a bin whose target differs fails', () => {
	assert.ok(gated(field_case({bin: {z: 'cli.js'}}, {bin: {z: './other.js'}}, 'fresh'), 'bin'));
	assert.ok(gated(field_case({bin: {z: 'cli.js'}}, {bin: {y: './cli.js'}}, 'fresh'), 'bin'));
	assert.deepEqual(field_case({bin: {z: './cli.js'}}, {bin: {z: 'cli.js'}}, 'fresh').unclassified, []);
});

// --- cooldown ------------------------------------------------------------------

// foo in two lines: fuzi holds 1.3.0 back (young) and picks 1.2.0 for the
// root's ^1.0.0; bar's ^2.0.0 gets 2.0.0 on both sides.
packument('foo', '2.0.0', {'1.1.0': {}, '1.2.0': {}, '1.3.0': {}, '2.0.0': {}});
const cooldown_lock = {
	'': {dependencies: {foo: '^1.0.0', bar: '1.0.0'}},
	'node_modules/foo': {version: '1.3.0'},
	'node_modules/bar': {version: '1.0.0', dependencies: {foo: '^2.0.0'}},
	'node_modules/bar/node_modules/foo': {version: '2.0.0'},
};
const cooldown_fuzi = (held) => ({
	...doc({prod: {foo: e('^1.0.0', 'foo@1.2.0'), bar: e('1.0.0', 'bar@1.0.0')}}, [
		inst('foo', '1.2.0'),
		inst('foo', '2.0.0'),
		inst('bar', '1.0.0', {prod: {foo: e('^2.0.0', 'foo@2.0.0')}}),
	]),
	notes: [{kind: 'cooldown_held_back', instance: 'foo@1.2.0', held}],
});
const young_held = [{version: '1.3.0', published: '2026-12-18T12:00:00Z', qualifies_at: '2026-12-19T12:00:00Z'}];

test("cooldown: the pick is its own rule's over the instance's own ranges", () => {
	// The name's ranges (^1.0.0 and ^2.0.0) have no common version; the
	// instance's own (^1.0.0) pick 1.2.0 once 1.3.0 is out.
	const r = run(cooldown_lock, cooldown_fuzi(young_held));
	assert.deepEqual(r.unclassified, []);
	assert.ok(kinds(r).includes('cooldown'), JSON.stringify(r.counts));
});

test('cooldown: a version published well before now is no hold-back (probe J)', () => {
	const old = [{version: '1.3.0', published: '2025-12-19T00:00:00Z', qualifies_at: '2025-12-20T00:00:00Z'}];
	const r = run(cooldown_lock, cooldown_fuzi(old));
	assert.ok(r.unclassified.some((u) => u.what === 'edge' && u.dep === 'foo'), JSON.stringify(r.counts));
	assert.ok(!kinds(r).includes('cooldown'));
});

test('cooldown: no publish time holds back whatever now is', () => {
	const r = run(cooldown_lock, cooldown_fuzi([{version: '1.3.0', published: null, qualifies_at: null}]));
	assert.deepEqual(r.unclassified, []);
	assert.ok(kinds(r).includes('cooldown_time_missing'));
});

test('cooldown refusal: only while the held versions are young', () => {
	const refusal = (held) => ({status: 'unresolvable', refusals: [{kind: 'cooldown', package: 'foo', message: 'foo: …', detail: {held}}]});
	assert.deepEqual(kinds(run({'': {}}, refusal(young_held))), ['cooldown']);
	assert.equal(run({'': {}}, refusal(young_held), 'fresh', '2026-12-20T00:00:00Z').unclassified.length, 1);
});
