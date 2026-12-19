// Differences no kind or field rule may swallow: the cooldown's own pick,
// and the fields each mode gates.
//
//   node --test scripts/fuzi-resolve-gate/tests/
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';

import {compare} from '../compare.mjs';

// Before the held version qualifies, so the own-pick rule decides.
const NOW = '2026-12-18T12:00:00Z';
const snapshot = mkdtempSync(join(tmpdir(), 'fuzi-resolve-gate-'));
process.on('exit', () => rmSync(snapshot, {recursive: true, force: true}));
const packument = (name, latest, versions) => {
	const doc = {name, 'dist-tags': {latest}, versions: {}};
	for (const [v, extra] of Object.entries(versions)) doc.versions[v] = {name, version: v, dist: {}, ...extra};
	mkdirSync(join(snapshot, 'npm', 'abbrev'), {recursive: true});
	writeFileSync(join(snapshot, 'npm', 'abbrev', `${name}.json`), JSON.stringify(doc));
};
const inst = (name, version, extra = {}) => ({name, version, integrity: null, has_install_script: false, os: [], cpu: [], bin: {}, edges: {}, ...extra});
const one = (name, version, entry, fi) => ({
	lock: {packages: {'': {dependencies: {[name]: version}}, [`node_modules/${name}`]: {version, ...entry}}},
	fuzi: {status: 'resolved', root: {prod: {[name]: {spec: version, target: `${name}@${version}`}}}, instances: {[`${name}@${version}`]: inst(name, version, fi)}, notes: []},
});

test("cooldown needs fuzi's pick to be its own rule's once the held versions are out", () => {
	packument('foo', '1.3.0', {'1.1.0': {}, '1.2.0': {}, '1.3.0': {}});
	const r = compare({
		now: NOW,
		mode: 'fresh',
		snapshot,
		lock: {packages: {'': {dependencies: {foo: '^1.0.0'}}, 'node_modules/foo': {version: '1.3.0'}}},
		fuzi: {
			status: 'resolved',
			root: {prod: {foo: {spec: '^1.0.0', target: 'foo@1.1.0'}}},
			instances: {'foo@1.1.0': inst('foo', '1.1.0')},
			notes: [{kind: 'cooldown_held_back', instance: 'foo@1.1.0', held: [{version: '1.3.0', published: '2026-12-18T00:00:00Z', qualifies_at: '2026-12-19T00:00:00Z'}]}],
		},
	});
	assert.ok(r.unclassified.length > 0, JSON.stringify(r.counts));
});

for (const [field, entry, fi] of [
	['deprecated', {deprecated: 'old'}, {deprecated: null}],
	['resolved', {resolved: 'https://registry.npmjs.org/bar/-/bar-1.0.0.tgz'}, {resolved: null}],
	['has_install_script', {hasInstallScript: true}, {has_install_script: false}],
]) {
	test(`fresh mode: a ${field} mismatch fails even when one side is null`, () => {
		const r = compare({now: NOW, mode: 'fresh', snapshot, ...one('bar', '1.0.0', entry, fi)});
		assert.ok(r.unclassified.some((u) => u.field === field), JSON.stringify(r.fields));
	});
}

test('fresh mode: a bin differing only by ./ passes', () => {
	const r = compare({now: NOW, mode: 'fresh', snapshot, ...one('bar', '1.0.0', {bin: {bar: 'cli.js'}}, {bin: {bar: './cli.js'}})});
	assert.deepEqual(r.unclassified, []);
});

test('an os or cpu mismatch fails', () => {
	for (const [entry, fi] of [[{os: ['linux']}, {os: ['darwin']}], [{cpu: ['x64']}, {cpu: ['arm64']}]]) {
		assert.ok(compare({now: NOW, mode: 'fresh', snapshot, ...one('b', '1.0.0', entry, fi)}).unclassified.length > 0);
	}
});

test('lock mode: a libc mismatch fails', () => {
	const r = compare({now: NOW, mode: 'lock', snapshot, ...one('b', '1.0.0', {libc: ['musl']}, {libc: ['glibc']})});
	assert.ok(r.unclassified.length > 0);
});
