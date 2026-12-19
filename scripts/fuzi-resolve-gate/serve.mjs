// A loopback npm registry over the gate's snapshot (`snapshot.mjs`), for
// `npm install --package-lock-only`.
//
// - A packument GET (`/<name>`, `/@scope%2fname`) answers the name's
//   abbreviated document whatever `Accept` asks: npm resolves from it
//   cleanly, and its lock then lacks only `license` and `libc`, which the
//   compare leaves out. With `Content-Length`, so npm can memoize it.
// - A tarball GET (`/<name>/-/<file>.tgz`) answers a recorded tarball.
// - Anything else is a 404.
//
// `--record` is the fill's pass-through: a packument the snapshot lacks is
// fetched abbreviated from registry.npmjs.org, recorded into the npm store,
// then served; a tarball is fetched only for a version whose entry has
// `bundleDependencies`, checked against its sha512 integrity, recorded, and
// served. Nothing else goes upstream.
//
// Usage: node serve.mjs --snapshot <dir> [--port <n>] [--record] [--log <file>]
// Prints the port it listens on (127.0.0.1) as its first stdout line.

import http from 'node:http';
import {createWriteStream} from 'node:fs';
import {parseArgs} from 'node:util';

import {
	REGISTRY,
	name_ok,
	name_path,
	read_abbrev,
	read_tarball,
	record_abbrev,
	record_tarball,
	sri_sha512,
} from './snapshot.mjs';

const {values: args} = parseArgs({
	options: {
		snapshot: {type: 'string'},
		port: {type: 'string', default: '0'},
		record: {type: 'boolean', default: false},
		log: {type: 'string'},
	},
});
if (!args.snapshot) {
	console.error('usage: node serve.mjs --snapshot <dir> [--port <n>] [--record] [--log <file>]');
	process.exit(64);
}
const snapshot = args.snapshot;
const log = args.log ? createWriteStream(args.log, {flags: 'a'}) : null;

const ACCEPT_ABBREVIATED = 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*';

// One upstream fetch per name at a time.
const inflight = new Map();
const once = (key, work) => {
	let p = inflight.get(key);
	if (!p) {
		p = work().finally(() => inflight.delete(key));
		inflight.set(key, p);
	}
	return p;
};

const upstream_packument = (name) =>
	once('p:' + name, async () => {
		const res = await fetch(`${REGISTRY}/${name_path(name)}`, {
			headers: {accept: ACCEPT_ABBREVIATED},
			redirect: 'error',
		});
		if (res.status !== 200) return {status: res.status};
		const body = Buffer.from(await res.arrayBuffer());
		JSON.parse(body.toString('utf8')); // refuse to record a body that isn't JSON
		record_abbrev(snapshot, name, body);
		return {status: 200, body};
	});

// The version of `name` whose `dist.tarball` ends in `/-/<file>`, if it
// bundles anything.
const bundling_version = (name, file) => {
	const doc = read_abbrev(snapshot, name);
	if (!doc) return null;
	const packument = JSON.parse(doc.body.toString('utf8'));
	for (const meta of Object.values(packument.versions ?? {})) {
		const tarball = meta?.dist?.tarball;
		if (typeof tarball !== 'string' || !tarball.endsWith(`/-/${file}`)) continue;
		const bundled = meta.bundleDependencies ?? meta.bundledDependencies;
		const bundles = Array.isArray(bundled) ? bundled.length > 0 : !!bundled;
		return bundles ? meta : null;
	}
	return null;
};

const upstream_tarball = (name, file, meta) =>
	once('t:' + name + '/' + file, async () => {
		const url = meta.dist.tarball;
		if (!url.startsWith(`${REGISTRY}/`)) return {status: 403};
		const res = await fetch(url, {redirect: 'error'});
		if (res.status !== 200) return {status: res.status};
		const body = Buffer.from(await res.arrayBuffer());
		if (sri_sha512(body) !== meta.dist.integrity) return {status: 502};
		record_tarball(snapshot, name, file, body);
		return {status: 200, body};
	});

// `/<name>` or `/<name>/-/<file>.tgz`, the name decoded; null for anything else.
const route = (url) => {
	const path = url.split('?')[0];
	let decoded;
	try {
		decoded = decodeURIComponent(path).replace(/^\/+/, '');
	} catch {
		return null;
	}
	const tgz = decoded.match(/^(.+?)\/-\/([^/]+\.tgz)$/);
	if (tgz) return name_ok(tgz[1]) ? {kind: 'tarball', name: tgz[1], file: tgz[2]} : null;
	return name_ok(decoded) ? {kind: 'packument', name: decoded} : null;
};

const serve = async (req) => {
	const r = req.method === 'GET' ? route(req.url) : null;
	if (!r) return {status: 404, kind: 'other'};
	if (r.kind === 'packument') {
		const doc = read_abbrev(snapshot, r.name);
		if (doc) return {status: 200, body: doc.body, kind: r.kind, source: doc.source};
		if (!args.record) return {status: 404, kind: r.kind, source: 'missing'};
		const got = await upstream_packument(r.name);
		return {...got, kind: r.kind, source: 'upstream'};
	}
	const recorded = read_tarball(snapshot, r.name, r.file);
	if (recorded) return {status: 200, body: recorded, kind: r.kind, source: 'npm', binary: true};
	if (!args.record) return {status: 404, kind: r.kind, source: 'missing'};
	const meta = bundling_version(r.name, r.file);
	if (!meta) return {status: 404, kind: r.kind, source: 'not_bundling'};
	const got = await upstream_tarball(r.name, r.file, meta);
	return {...got, kind: r.kind, source: 'upstream', binary: true};
};

const server = http.createServer((req, res) => {
	serve(req)
		.catch((e) => ({status: 502, kind: 'error', error: String(e)}))
		.then((out) => {
			const body = out.body ?? Buffer.from('{"error":"not found"}');
			log?.write(
				JSON.stringify({
					method: req.method,
					url: req.url,
					kind: out.kind,
					source: out.source,
					status: out.status,
					bytes: out.body?.length ?? 0,
					...(out.error && {error: out.error}),
				}) + '\n',
			);
			res.writeHead(out.status, {
				'content-type': out.binary ? 'application/octet-stream' : 'application/json',
				'content-length': body.length,
			});
			res.end(body);
		});
});

server.listen(Number(args.port), '127.0.0.1', () => console.log(server.address().port));
for (const signal of ['SIGTERM', 'SIGINT']) {
	process.on(signal, () => {
		server.close();
		log?.end();
		process.exit(0);
	});
}
