// The gate's metadata snapshot, as the node side reads it.
//
// A snapshot directory holds two stores:
//
// - `fuzi-cache/` — fuzi's own metadata cache (`--cache` of the `resolve`
//   example), filled by fuzi's online runs: one header line, a newline,
//   and the document exactly as the registry served it
//   (`crates/fuz_npm/src/registry/cache.rs`).
// - `npm/` — what only npm asked for, recorded by `serve.mjs --record`:
//   `abbrev/<stem>.json` (an abbreviated document, bare) and
//   `tarballs/<stem>/<file>.tgz` (the tarball of a version with
//   `bundleDependencies`, which `npm install --package-lock-only`
//   extracts).
//
// A name's document is fuzi's when fuzi's cache holds it, else npm's, so
// both resolvers read one document per name.

import {existsSync, mkdirSync, readFileSync, writeFileSync, renameSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {dirname, join} from 'node:path';

export const REGISTRY = 'https://registry.npmjs.org';
export const REGISTRY_HOST = 'registry.npmjs.org';

// npm's name grammar, loosely: enough to keep a request off the file
// system's and the URL's special characters. Old packages carry capitals.
const NAME_RE = /^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*\/)?[A-Za-z0-9._~-][A-Za-z0-9._~!-]*$/;

/** Whether `name` may name a package here (and so a file and a URL). */
export const name_ok = (name) =>
	typeof name === 'string' && name.length <= 214 && NAME_RE.test(name) && !name.includes('..');

// fuzi's cache stem (`PackageName::cache_stem`): `/` as `%2f`, `!` as `!!`,
// a capital as `!` and its lower case. A stem over 200 bytes is fuzi's
// blake3 form, which this side doesn't compute: such a name reads as
// absent from fuzi's cache.
export const fuzi_stem = (name) => {
	let out = '';
	for (const c of name) {
		if (c === '/') out += '%2f';
		else if (c === '!') out += '!!';
		else if (c >= 'A' && c <= 'Z') out += '!' + c.toLowerCase();
		else out += c;
	}
	return out.length > 200 ? null : out;
};

// The npm store's stem: fuzi's, or a sha256 for an over-long one.
const npm_stem = (name) =>
	fuzi_stem(name) ?? '#' + createHash('sha256').update(name).digest('hex');

/** The URL path segment of `name` (`@scope%2fname`). */
export const name_path = (name) => name.replace('/', '%2f');

export const fuzi_cache_dir = (snapshot) => join(snapshot, 'fuzi-cache');

/**
 * Read one entry of fuzi's cache: its header and body, or null. The body
 * length is checked against the header's (blake3, the cache's own check,
 * isn't available to node).
 */
export const read_fuzi_entry = (snapshot, file) => {
	const path = join(fuzi_cache_dir(snapshot), REGISTRY_HOST, file);
	if (!existsSync(path)) return null;
	const bytes = readFileSync(path);
	const nl = bytes.indexOf(0x0a);
	if (nl < 0) return null;
	let header;
	try {
		header = JSON.parse(bytes.subarray(0, nl).toString('utf8'));
	} catch {
		return null;
	}
	const body = bytes.subarray(nl + 1);
	if (body.length !== header.body_len) return null;
	return {header, body};
};

/** `name`'s abbreviated document from fuzi's cache: `{body, source}` or null. */
export const read_fuzi_abbrev = (snapshot, name) => {
	const stem = fuzi_stem(name);
	if (stem === null) return null;
	const entry = read_fuzi_entry(snapshot, `${stem}.abbrev.json`);
	return entry && {body: entry.body, source: 'fuzi'};
};

const npm_abbrev_path = (snapshot, name) => join(snapshot, 'npm', 'abbrev', `${npm_stem(name)}.json`);

/** `name`'s abbreviated document: fuzi's, else npm's recorded one, else null. */
export const read_abbrev = (snapshot, name) => {
	const fuzi = read_fuzi_abbrev(snapshot, name);
	if (fuzi) return fuzi;
	const path = npm_abbrev_path(snapshot, name);
	return existsSync(path) ? {body: readFileSync(path), source: 'npm'} : null;
};

/** `name`'s abbreviated document parsed, or null. */
export const read_abbrev_json = (snapshot, name) => {
	const doc = read_abbrev(snapshot, name);
	return doc && JSON.parse(doc.body.toString('utf8'));
};

const write_atomic = (path, bytes) => {
	mkdirSync(dirname(path), {recursive: true});
	const tmp = `${path}.tmp.${process.pid}`;
	writeFileSync(tmp, bytes);
	renameSync(tmp, path);
};

export const record_abbrev = (snapshot, name, body) => write_atomic(npm_abbrev_path(snapshot, name), body);

const tarball_path = (snapshot, name, file) => join(snapshot, 'npm', 'tarballs', npm_stem(name), file);

export const read_tarball = (snapshot, name, file) => {
	const path = tarball_path(snapshot, name, file);
	return existsSync(path) ? readFileSync(path) : null;
};

export const record_tarball = (snapshot, name, file, bytes) =>
	write_atomic(tarball_path(snapshot, name, file), bytes);

/** sha512 SRI of `bytes`. */
export const sri_sha512 = (bytes) => 'sha512-' + createHash('sha512').update(bytes).digest('base64');
