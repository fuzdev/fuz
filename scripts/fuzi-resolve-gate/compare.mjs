// Compares npm's resolution of a project (a `package-lock.json`) with
// fuzi's (the `resolve` example's JSON) and classifies every difference
// into a named kind. An unclassified difference fails (exit 1).
//
// Both sides are normalized into one instance graph: instances keyed
// `name@version`, each with its edges by dependency name. npm's edges are
// Node's resolution walk from each placement (the nearest `node_modules`
// up the path), so a name npm places twice reads as two instances, with
// each requirer's edge to the copy it reaches; a version placed at two
// paths is one instance whose edge may reach several targets. fuzi's are
// its graph's edges. `license` and `libc` are not compared: the snapshot
// serves npm abbreviated documents, which carry neither (`libc` changes
// no npm resolution: arborist reads it only to mark an optional package
// inert).
//
// Kinds (anything else is unclassified):
//
// - `one_version` — npm nests a second version; fuzi's one (or its allowed
//   slots), a version npm holds too, serves the requirer, at or above npm's
//   copy.
// - `unification_narrowed` — the same, where fuzi's one is below the copy
//   npm gave the requirer: one version satisfying every range.
// - `deprecated_below_latest` — the candidate order: fuzi keeps to
//   `dist-tags.latest` and below, non-deprecated first in each tier;
//   npm-pick-manifest sorts non-deprecated first with no ceiling once
//   `latest` itself is out.
// - `engines_ranking` — npm prefers a version whose `engines` this node
//   satisfies; fuzi has no engines ranking.
// - `star_prerelease` — a `*` edge npm satisfies with a prerelease.
// - `cooldown` / `cooldown_time_missing` — fuzi held npm's pick back (too
//   young at the fill's `now`, its `qualifies_at` still ahead / no publish
//   time), and fuzi's pick is its own candidate order's over the document
//   without the held versions, for the ranges fuzi's graph asks of that
//   instance; a cooldown refusal too, on the same timing.
// - `optional_peer_absent` — an optional peer fuzi never resolves (nothing
//   else requires it), which npm's walk reaches. npm's entry must mark the
//   peer optional too (`peerDependenciesMeta`).
// - `optional_peer_unsatisfied` — an optional peer fuzi marks absent (its
//   one instance misses the range), which npm serves with a copy; npm's
//   entry marks it optional too.
// - `optional_dropped` — an optional dependency fuzi dropped.
// - `slot_assignment` — both sides hold the same versions of a name, fuzi
//   gives the range the slot of its own preferred pick, and npm reuses the
//   root copy another slot holds (fuzi's allowed slots answer each range on
//   its own; npm dedupes onto what it placed first).
// - `required_peer_two_slots` — a `peer_needs_context` refusal of a
//   required peer to a name with allowed slots, where npm resolves the peer:
//   a peer reaches one instance, so fuzi refuses (the owner's rule).
// - `loose_only` — a refusal of a range only npm's loose parse reads (the
//   refusal's reason says so).
// - `bundled` — a package's bundled children (`inBundle`), which fuzi
//   doesn't model yet.
//
// An instance on one side only is explained by the edge difference that
// reaches it; one no classified edge reaches is unclassified.
//
// Beyond the graph, a shared edge's class (prod, optional, peer, optional
// peer, dev) must match, and so must a shared instance's integrity (where
// npm's lock has one), `os`, and `cpu`. The rest turns on `mode`:
//
// - `fresh` (npm's lock from the same snapshot): `resolved`, `deprecated`,
//   `has_install_script`, and `bin` (a `./` prefix on a target is a
//   spelling, not a difference) must match too, one side null or not.
// - `lock` (the committed lock, which may omit fields): `resolved` and
//   `deprecated` must match where both sides have one, and `libc` where the
//   lock has it (a `null` anywhere reads as fuzi's `?`, as fuzi reads it).
//
// A mismatch of a gated field is unclassified; every mismatch is reported.
//
// A refused tree has no graph to compare: its refusals are classified, and
// the runner reports it as refused, not compared.
//
// Usage: node compare.mjs --lock <package-lock.json> --fuzi <resolve.json>
//          --snapshot <dir> --mode fresh|lock --now <time> [--out <report.json>]

import {readFileSync, writeFileSync} from 'node:fs';
import {parseArgs} from 'node:util';

import {npm_install} from './npm.mjs';
import {read_abbrev_json} from './snapshot.mjs';

const npm_require = npm_install().require;
const semver = npm_require('semver');
const pick_manifest = npm_require('npm-pick-manifest');

export const KINDS = [
	'one_version',
	'unification_narrowed',
	'deprecated_below_latest',
	'engines_ranking',
	'star_prerelease',
	'cooldown',
	'cooldown_time_missing',
	'optional_peer_absent',
	'optional_peer_unsatisfied',
	'optional_dropped',
	'slot_assignment',
	'required_peer_two_slots',
	'loose_only',
	'bundled',
];

// --- npm's side --------------------------------------------------------------

// `node_modules/a/node_modules/@s/b` → ['a', '@s/b'].
const path_names = (key) => {
	const names = [];
	const re = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)/g;
	let m;
	while ((m = re.exec(key))) names.push(m[1]);
	return names;
};
const names_path = (names) => names.map((n) => 'node_modules/' + n).join('/');

const DEP_FIELDS = ['dependencies', 'optionalDependencies', 'peerDependencies'];

/** npm's lock as an instance graph. */
export const npm_graph = (lock) => {
	const packages = lock.packages ?? {};
	const placements = new Map(); // key → {id, names, entry}
	const instances = new Map(); // id → {name, version, keys, entries, edges: Map<dep, Set<target>>}
	const bundled = [];
	const aliases = [];
	const links = [];
	for (const [key, entry] of Object.entries(packages)) {
		if (key === '') continue;
		if (entry.link) {
			links.push(key);
			continue;
		}
		const names = path_names(key);
		const placed_as = names.at(-1);
		const name = entry.name ?? placed_as;
		if (name !== placed_as) aliases.push({key, name, placed_as, version: entry.version});
		const id = `${name}@${entry.version}`;
		if (entry.inBundle) {
			bundled.push({key, id});
			placements.set(key, {id: `bundled:${id}`, names, entry});
			continue;
		}
		placements.set(key, {id, names, entry});
		let inst = instances.get(id);
		if (!inst) {
			inst = {name, version: entry.version, keys: [], entries: [], edges: new Map()};
			instances.set(id, inst);
		}
		inst.keys.push(key);
		inst.entries.push(entry);
	}
	const walk = (names, dep) => {
		for (let k = names.length; k >= 0; k--) {
			const key = names_path([...names.slice(0, k), dep]);
			const p = placements.get(key);
			if (p) return p.id;
			if (packages[key]?.link) return `link:${key}`;
		}
		return null;
	};
	const deps_of = (entry, root) => {
		const out = new Set();
		for (const f of [...DEP_FIELDS, ...(root ? ['devDependencies'] : [])]) {
			for (const d of Object.keys(entry[f] ?? {})) out.add(d);
		}
		return out;
	};
	const root_entry = packages[''] ?? {};
	const root = new Map();
	for (const d of deps_of(root_entry, true)) root.set(d, new Set([walk([], d)]));
	for (const [, p] of placements) {
		if (p.id.startsWith('bundled:')) continue;
		const inst = instances.get(p.id);
		for (const d of deps_of(p.entry, false)) {
			let set = inst.edges.get(d);
			if (!set) inst.edges.set(d, (set = new Set()));
			set.add(walk(p.names, d));
		}
	}
	// The copy each name has at the root, the one a walk reaches last.
	const hoisted = new Map();
	for (const p of placements.values()) {
		if (p.names.length === 1 && !p.id.startsWith('bundled:')) hoisted.set(p.names[0], p.id);
	}
	return {root, instances, bundled, aliases, links, hoisted};
};

// --- fuzi's side -------------------------------------------------------------

const edge_map = (by_class) => {
	const out = new Map();
	for (const [cls, by_name] of Object.entries(by_class ?? {})) {
		for (const [name, edge] of Object.entries(by_name)) {
			if (!out.has(name)) out.set(name, {...edge, class: cls});
		}
	}
	return out;
};

/** fuzi's resolution as an instance graph. */
export const fuzi_graph = (doc) => {
	const instances = new Map();
	for (const [id, inst] of Object.entries(doc.instances ?? {})) {
		instances.set(id, {...inst, edges: edge_map(inst.edges)});
	}
	const held = new Map(); // instance id → [{version, published}]
	for (const note of doc.notes ?? []) {
		if (note.kind === 'cooldown_held_back') held.set(note.instance, note.held);
	}
	return {root: edge_map(doc.root), instances, held, notes: doc.notes ?? []};
};

// --- classification ----------------------------------------------------------

const id_name = (id) => id.slice(0, id.lastIndexOf('@'));
const id_version = (id) => id.slice(id.lastIndexOf('@') + 1);

const versions_by_name = (instances) => {
	const out = new Map();
	for (const inst of instances.values()) {
		let set = out.get(inst.name);
		if (!set) out.set(inst.name, (set = new Set()));
		set.add(inst.version);
	}
	return out;
};

// fuzi's candidate order over versions satisfying every range in `ranges`.
const fuzi_tier_pick = (packument, ranges) => {
	const latest = packument['dist-tags']?.latest;
	const has_latest = latest && packument.versions?.[latest];
	const candidates = Object.entries(packument.versions ?? {}).filter(([v]) =>
		ranges.every((r) => semver.satisfies(v, r)),
	);
	const tier = ([v, m]) =>
		(has_latest && semver.gt(v, latest) ? 2 : 0) + (m.deprecated ? 1 : 0);
	candidates.sort((a, b) => tier(a) - tier(b) || semver.rcompare(a[0], b[0]));
	return candidates[0]?.[0] ?? null;
};

const npm_pick = (packument, range) => {
	try {
		return pick_manifest(packument, range, {nodeVersion: process.version})?.version ?? null;
	} catch {
		return null;
	}
};

const engines_ok = (packument, version) => {
	const node = packument.versions?.[version]?.engines?.node;
	if (typeof node !== 'string') return true;
	try {
		return semver.satisfies(process.version, node, {loose: true});
	} catch {
		return true;
	}
};

export const compare = ({lock, fuzi, snapshot, mode, now}) => {
	if (mode !== 'fresh' && mode !== 'lock') throw Error(`compare: mode is fresh or lock, not ${mode}`);
	const now_ms = Date.parse(now);
	if (Number.isNaN(now_ms)) throw Error(`compare: now is the fill's time, not ${now}`);
	// Held back means young at the fill's `now`, or no publish time at all.
	const young = (h) => h.published === null || (h.qualifies_at != null && Date.parse(h.qualifies_at) > now_ms);
	const report = {
		status: fuzi.status,
		counts: {},
		differences: [],
		unclassified: [],
		fields: [],
		aliases: [],
		summary: {},
	};
	const add = (kind, detail) => {
		if (kind) {
			report.counts[kind] = (report.counts[kind] ?? 0) + 1;
			report.differences.push({kind, ...detail});
		} else {
			report.unclassified.push(detail);
		}
	};
	const npm = npm_graph(lock);
	report.aliases = npm.aliases;
	if (npm.links.length) report.summary.npm_links = npm.links;

	if (fuzi.status !== 'resolved') {
		// Nothing to compare: each refusal is a difference.
		for (const r of fuzi.refusals ?? []) {
			let kind = null;
			if (r.kind === 'range_invalid' && r.detail?.stricter && LOOSE_REASON.test(r.detail?.reason ?? '')) kind = 'loose_only';
			else if (r.kind === 'cooldown' && (r.detail?.held ?? []).every(young)) {
				kind = (r.detail?.held ?? []).some((h) => h.published === null) ? 'cooldown_time_missing' : 'cooldown';
			} else if (r.kind === 'peer_needs_context' && r.detail?.class === 'peer' && npm_resolves_peer(npm, r)) {
				kind = 'required_peer_two_slots';
			}
			add(kind, {what: 'refusal', refusal: r.kind, package: r.package, message: r.message});
		}
		if (fuzi.status !== 'unresolvable') add(null, {what: 'fuzi_failed', fuzi});
		return report;
	}

	const f = fuzi_graph(fuzi);
	const npm_versions = versions_by_name(npm.instances);
	const fuzi_versions = versions_by_name(f.instances);
	const packuments = new Map();
	const packument = (name) => {
		if (!packuments.has(name)) packuments.set(name, read_abbrev_json(snapshot, name));
		return packuments.get(name);
	};
	// Every range fuzi's graph asks of one instance, for the cooldown's
	// check of fuzi's own pick.
	const target_ranges = new Map();
	for (const edges of [f.root, ...[...f.instances.values()].map((i) => i.edges)]) {
		for (const e of edges.values()) {
			if (!e.target || e.spec_kind) continue;
			let list = target_ranges.get(e.target);
			if (!list) target_ranges.set(e.target, (list = []));
			list.push(e.spec);
		}
	}
	// Every range fuzi's graph asks of a name, for the tier pick.
	const fuzi_ranges = new Map();
	for (const edges of [f.root, ...[...f.instances.values()].map((i) => i.edges)]) {
		for (const e of edges.values()) {
			if (!e.target || e.spec_kind) continue;
			const target = id_name(e.target);
			let list = fuzi_ranges.get(target);
			if (!list) fuzi_ranges.set(target, (list = []));
			list.push(e.spec);
		}
	}

	const npm_entry_of = (requirer) => (requirer === 'package.json' ? lock.packages?.[''] : npm.instances.get(requirer)?.entries[0]);
	const npm_optional_peer = (requirer, dep) => {
		const e = npm_entry_of(requirer);
		return !!e?.peerDependencies?.[dep] && e?.peerDependenciesMeta?.[dep]?.optional === true;
	};

	const classify_edge = (requirer, dep, t_npm, fe) => {
		if (t_npm?.startsWith('bundled:')) return 'bundled';
		if (!fe.target && (fe.absent === 'unsatisfied' || fe.absent === 'not_required') && !npm_optional_peer(requirer, dep)) {
			return null;
		}
		if (!fe.target) {
			if (fe.absent === 'unsatisfied') return 'optional_peer_unsatisfied';
			if (fe.absent === 'not_required') return 'optional_peer_absent';
			if (fe.absent === 'dropped') return 'optional_dropped';
			return null;
		}
		if (!t_npm || t_npm.startsWith('link:')) return null;
		const name = id_name(fe.target);
		if (id_name(t_npm) !== name) return null; // an alias: npm's copy is another package
		const v_npm = id_version(t_npm);
		const v_fuzi = id_version(fe.target);
		const held = f.held.get(fe.target)?.find((h) => h.version === v_npm);
		if (held) {
			if (!young(held)) return null;
			// fuzi's pick must be its own rule's: the first-tier pick once the
			// held versions are out.
			const doc = packument(name);
			const out = new Set((f.held.get(fe.target) ?? []).map((h) => h.version));
			const rest = doc && {...doc, versions: Object.fromEntries(Object.entries(doc.versions ?? {}).filter(([v]) => !out.has(v)))};
			if (!rest || fuzi_tier_pick(rest, target_ranges.get(fe.target) ?? [fe.spec]) !== v_fuzi) return null;
			return held.published === null ? 'cooldown_time_missing' : 'cooldown';
		}
		if ((fe.spec === '*' || fe.spec === '') && semver.prerelease(v_npm)) return 'star_prerelease';
		const n_npm = npm_versions.get(name)?.size ?? 0;
		const n_fuzi = fuzi_versions.get(name)?.size ?? 0;
		if (n_npm > n_fuzi) {
			if (!npm_versions.get(name)?.has(v_fuzi)) return null;
			return semver.lt(v_fuzi, v_npm) ? 'unification_narrowed' : 'one_version';
		}
		const doc = packument(name);
		if (!doc) return null;
		if (
			same_set(npm_versions.get(name), fuzi_versions.get(name)) &&
			npm.hoisted.get(name) === t_npm &&
			fuzi_tier_pick(doc, [fe.spec]) === v_fuzi
		) {
			return 'slot_assignment';
		}
		if (!engines_ok(doc, v_fuzi) && engines_ok(doc, v_npm)) return 'engines_ranking';
		const picked = npm_pick(doc, fe.spec);
		const tier_alone = fuzi_tier_pick(doc, [fe.spec]);
		const tier_all = fuzi_tier_pick(doc, fuzi_ranges.get(name) ?? [fe.spec]);
		if (picked === v_npm && tier_all === v_fuzi && tier_alone !== picked) return 'deprecated_below_latest';
		return null;
	};

	const seeds_npm = []; // [id, kind]
	const seeds_fuzi = [];
	const compare_edges = (requirer, npm_edges, fuzi_edges) => {
		const names = new Set([...npm_edges.keys(), ...fuzi_edges.keys()]);
		for (const dep of [...names].sort()) {
			const tn = npm_edges.get(dep);
			const fe = fuzi_edges.get(dep);
			if (!fe) {
				const all_bundled = tn && [...tn].every((t) => t?.startsWith('bundled:'));
				add(all_bundled ? 'bundled' : null, {what: 'edge_only_in_npm', requirer, dep, npm: [...(tn ?? [])]});
				continue;
			}
			if (!tn) {
				add(null, {what: 'edge_only_in_fuzi', requirer, dep, fuzi: fe});
				continue;
			}
			const ft = fe.target ?? null;
			if (tn.size === 1 && tn.has(ft)) continue;
			for (const t of tn) {
				if (t === ft) continue;
				const kind = classify_edge(requirer, dep, t, fe);
				add(kind, {
					what: 'edge',
					requirer,
					dep,
					npm: t,
					fuzi: ft ?? `absent:${fe.absent}`,
					spec: fe.spec,
				});
				if (kind && t && !t.startsWith('bundled:') && !t.startsWith('link:')) seeds_npm.push([t, kind]);
				if (kind && ft) seeds_fuzi.push([ft, kind]);
			}
		}
	};

	compare_edges('package.json', npm.root, f.root);
	for (const [id, inst] of npm.instances) {
		const fi = f.instances.get(id);
		if (fi) compare_edges(id, inst.edges, fi.edges);
	}

	// The class of every edge both sides hold, as npm's entry declares it.
	const npm_class = (entry, dep, root) => {
		if (root && entry.devDependencies?.[dep] && !entry.dependencies?.[dep] && !entry.optionalDependencies?.[dep]) return 'dev';
		if (entry.optionalDependencies?.[dep]) return 'optional';
		if (entry.dependencies?.[dep]) return 'prod';
		if (entry.peerDependencies?.[dep]) return entry.peerDependenciesMeta?.[dep]?.optional ? 'optional_peer' : 'peer';
		return null;
	};
	const class_check = (requirer, entry, edges, root) => {
		for (const [dep, fe] of edges) {
			const c = npm_class(entry, dep, root);
			if (c && c !== fe.class) add(null, {what: 'edge_class', requirer, dep, npm: c, fuzi: fe.class});
		}
	};
	class_check('package.json', lock.packages?.[''] ?? {}, f.root, true);
	for (const [id, inst] of npm.instances) {
		const fi = f.instances.get(id);
		if (fi) class_check(id, inst.entries[0], fi.edges, false);
	}

	// Instances on one side only, explained by the differences reaching them.
	const explain = (only, seeds, next) => {
		const kind_of = new Map();
		const queue = seeds.filter(([id]) => only.has(id));
		for (const [id, kind] of queue) if (!kind_of.has(id)) kind_of.set(id, kind);
		for (let i = 0; i < queue.length; i++) {
			const [id, kind] = queue[i];
			for (const t of next(id)) {
				if (only.has(t) && !kind_of.has(t)) {
					kind_of.set(t, kind);
					queue.push([t, kind]);
				}
			}
		}
		return kind_of;
	};
	const npm_only = new Set([...npm.instances.keys()].filter((id) => !f.instances.has(id)));
	const fuzi_only = new Set([...f.instances.keys()].filter((id) => !npm.instances.has(id)));
	const npm_kinds = explain(npm_only, seeds_npm, (id) =>
		[...npm.instances.get(id).edges.values()].flatMap((s) => [...s]).filter(Boolean),
	);
	const fuzi_kinds = explain(fuzi_only, seeds_fuzi, (id) =>
		[...f.instances.get(id).edges.values()].map((e) => e.target).filter(Boolean),
	);
	for (const id of [...npm_only].sort()) add(npm_kinds.get(id) ?? null, {what: 'instance_only_in_npm', id});
	for (const id of [...fuzi_only].sort()) add(fuzi_kinds.get(id) ?? null, {what: 'instance_only_in_fuzi', id});
	for (const b of npm.bundled) add('bundled', {what: 'bundled_child', key: b.key, id: b.id.replace(/^bundled:/, '')});

	// What both hold of a shared instance. Every mismatch is reported; the
	// gating ones (module doc) are unclassified too.
	for (const [id, inst] of npm.instances) {
		const fi = f.instances.get(id);
		if (!fi) continue;
		const entry = inst.entries[0];
		const fields = {
			integrity: [entry.integrity ?? null, fi.integrity],
			has_install_script: [!!entry.hasInstallScript, fi.has_install_script],
			os: [JSON.stringify(axis(entry.os)), JSON.stringify(fi.os)],
			cpu: [JSON.stringify(axis(entry.cpu)), JSON.stringify(fi.cpu)],
			bin: [JSON.stringify(bins(entry.bin)), JSON.stringify(bins(fi.bin))],
			resolved: [entry.resolved ?? null, fi.resolved ?? null],
			deprecated: [deprecation(entry.deprecated), fi.deprecated ?? null],
		};
		if (mode === 'lock' && entry.libc !== undefined) {
			fields.libc = [JSON.stringify(npm_libc(entry.libc)), JSON.stringify(fi.libc ?? [])];
		}
		for (const [field, [a, b]] of Object.entries(fields)) {
			if (a === b) continue;
			report.fields.push({id, field, npm: a, fuzi: b});
			const gating =
				(field === 'integrity' && a !== null) ||
				field === 'os' ||
				field === 'cpu' ||
				field === 'libc' ||
				(mode === 'fresh' && ['resolved', 'deprecated', 'has_install_script', 'bin'].includes(field)) ||
				((field === 'resolved' || field === 'deprecated') && a !== null && b !== null);
			if (gating) add(null, {what: 'field', id, field, npm: a, fuzi: b});
		}
	}

	report.summary.instances = {npm: npm.instances.size, fuzi: f.instances.size, npm_only: npm_only.size, fuzi_only: fuzi_only.size, bundled_children: npm.bundled.length};
	report.summary.names_differing = [...new Set([...npm_versions.keys(), ...fuzi_versions.keys()])]
		.filter((n) => [...(npm_versions.get(n) ?? [])].sort().join() !== [...(fuzi_versions.get(n) ?? [])].sort().join())
		.sort()
		.map((n) => ({name: n, npm: [...(npm_versions.get(n) ?? [])].sort(semver.compare), fuzi: [...(fuzi_versions.get(n) ?? [])].sort(semver.compare)}));
	return report;
};

// A refusal reason only npm's loose parse reads (`fuz_npm`'s semver text).
const LOOSE_REASON = /^it needs npm's loose parsing \(npm reads it as /;

// A lock's platform axis as a list (npm writes a bare string for one token).
const axis = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

// A lock's `libc` as fuzi spells it: `?` for a token fuzi reads as no libc
// (an unknown name, or a `null` anywhere, which makes the list that alone).
const LIBCS = new Set(['glibc', 'musl']);
const npm_libc = (v) => {
	const list = axis(v);
	if (list.some((t) => t === null)) return ['?'];
	return list.map((t) => (t.startsWith('!') ? '!' + (LIBCS.has(t.slice(1)) ? t.slice(1) : '?') : LIBCS.has(t) ? t : '?'));
};

// Bins with a target's `./` prefix dropped, sorted by name.
const bins = (map) => sorted(Object.fromEntries(Object.entries(map ?? {}).map(([k, v]) => [k, String(v).replace(/^\.\//, '')])));

// `deprecated` as npm's truthiness reads it, the way fuzi reports it.
const deprecation = (v) => (typeof v === 'string' && v !== '' ? v : v === true ? '' : null);

const same_set = (a, b) => !!a && !!b && a.size === b.size && [...a].every((x) => b.has(x));

// Whether npm's graph gives a refused peer's requirer an instance of it.
const npm_resolves_peer = (npm, refusal) => {
	const requirer = refusal.detail?.requirer;
	const targets = requirer ? npm.instances.get(requirer)?.edges.get(refusal.package) : npm.root.get(refusal.package);
	return !!targets && [...targets].some((t) => t && !t.startsWith('bundled:') && !t.startsWith('link:'));
};

const sorted = (obj) => Object.fromEntries(Object.entries(obj).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));

if (import.meta.url === `file://${process.argv[1]}`) {
	const {values: args} = parseArgs({
		options: {
			lock: {type: 'string'},
			fuzi: {type: 'string'},
			snapshot: {type: 'string'},
			mode: {type: 'string'},
			now: {type: 'string'},
			out: {type: 'string'},
		},
	});
	if (!args.lock || !args.fuzi || !args.snapshot || !['fresh', 'lock'].includes(args.mode) || !args.now) {
		console.error('usage: node compare.mjs --lock <package-lock.json> --fuzi <resolve.json> --snapshot <dir> --mode fresh|lock --now <time> [--out <file>]');
		process.exit(64);
	}
	const report = compare({
		lock: JSON.parse(readFileSync(args.lock, 'utf8')),
		fuzi: JSON.parse(readFileSync(args.fuzi, 'utf8')),
		snapshot: args.snapshot,
		mode: args.mode,
		now: args.now,
	});
	const text = JSON.stringify(report, null, '\t') + '\n';
	if (args.out) writeFileSync(args.out, text);
	else process.stdout.write(text);
	process.exit(report.unclassified.length ? 1 : 0);
}
