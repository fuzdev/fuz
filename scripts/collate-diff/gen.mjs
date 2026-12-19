// Generates `crates/fuz_npm/tests/collate/expected.json`: node's
// `a.localeCompare(b, 'en')` order (ICU's root collation, the order npm's
// `json-stringify-nice` sorts a lockfile's keys in) over an enumeration of
// ASCII keys, for `fuz_npm`'s `collate_diff` test to hold
// `fuz_npm::locale_compare_en` to.
//
// The table is the keys in node's order, from a code point sorted start
// (so equal keys keep that order, as a stable sort does), with the indices
// where a key compares equal to the next one, and the node and ICU versions
// that produced it. Deterministic: rerun it and `git diff` the table.
//
// Usage: node scripts/collate-diff/gen.mjs [--out <file>] [--keys <file.json>]...
//   --keys adds every object key (at any depth) of each JSON file, for a
//   local run over real lockfiles; the committed table is the enumeration
//   alone.

import {readFileSync, writeFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
let out = join(repo, 'crates/fuz_npm/tests/collate/expected.json');
const key_files = [];
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
	if (argv[i] === '--out') out = argv[++i];
	else if (argv[i] === '--keys') key_files.push(argv[++i]);
	else throw Error(`unknown argument ${argv[i]}`);
}

const keys = new Set();

// Every ASCII character alone.
const ascii = [];
for (let c = 0; c < 128; c++) ascii.push(String.fromCharCode(c));
for (const c of ascii) keys.add(c);

// Every pair of printable ASCII characters.
const printable = ascii.slice(0x20, 0x7f);
for (const a of printable) for (const b of printable) keys.add(a + b);

// Triples over the package-name alphabet, cases, and the separators.
const names = [...'aAz0-_.~/@!\'()*'];
for (const a of names) for (const b of names) for (const c of names) keys.add(a + b + c);

// Ignorable controls inside and around keys; case and length against
// punctuation; the shapes npm writes.
for (const c of ['\u0000', '\u0001', '\u0008', '\u000e', '\u001f', '\u007f']) {
	keys.add(`a${c}b`).add(`${c}ab`).add(`ab${c}`).add(`A${c}b`);
}
for (const k of [
	'ab', 'aB', 'Ab', 'AB', 'a-b', 'a_b', 'a.b', 'a/b', 'a@b', 'a~b', 'a1', 'a10', 'a2', 'a-10', 'a-2',
	'@s/a', '@s/a-b', '@s-a/b', '@sa/b', '@s/a/b', 'node_modules/a', 'node_modules/@s/a',
	'node_modules/a/node_modules/b', 'node_modules/a-b', 'node_modules/a_b', 'node_modules/a.b',
	'node_modules/A', 'node_modules/ab', 'dependencies', 'devDependencies', 'devOptional', 'dev',
	'peerDependencies', 'peerDependenciesMeta', 'optionalDependencies', 'hasInstallScript',
	'engines', 'libc', 'license', 'funding', 'bin', 'cpu', 'os', 'deprecated', 'resolved',
	'integrity', 'version', 'name', 'lockfileVersion', 'requires', 'packages', 'inBundle',
	'extraneous', 'optional', 'peer', 'node', 'npm', 'vscode', 'yarn', 'pnpm', 'bun', 'deno',
]) {
	keys.add(k);
}

const walk = (value) => {
	if (Array.isArray(value)) value.forEach(walk);
	else if (value && typeof value === 'object') {
		for (const [k, v] of Object.entries(value)) {
			keys.add(k);
			walk(v);
		}
	}
};
for (const file of key_files) walk(JSON.parse(readFileSync(file, 'utf8')));

const code_point = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const sorted = [...keys].sort(code_point).sort((a, b) => a.localeCompare(b, 'en'));
const ties = [];
for (let i = 0; i + 1 < sorted.length; i++) {
	const sign = Math.sign(sorted[i].localeCompare(sorted[i + 1], 'en'));
	if (sign === 0) ties.push(i);
	else if (sign !== -1) throw Error(`not sorted at ${i}`);
}

const table = {node: process.versions.node, icu: process.versions.icu, ties};
// One key per line, so a regenerated table diffs by key.
const head = JSON.stringify({node: table.node, icu: table.icu, ties: table.ties}).slice(0, -1);
writeFileSync(out, `${head},"sorted":[\n${sorted.map((k) => JSON.stringify(k)).join(',\n')}\n]}\n`);
console.log(`${sorted.length} keys, ${ties.length} ties → ${out}`);
