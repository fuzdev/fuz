// The resolution gate's runner: per project, fuzi's resolution against
// npm's over one frozen metadata snapshot (README.md).
//
//   node run.mjs fill   --gate <dir> <project-dir>...   # online: fills <gate>/snapshot
//   node run.mjs replay --gate <dir> <project-dir>...   # offline: classifies
//
// `fill --label <name> --offline` re-runs the fuzi steps against the
// snapshot as filled, at its `now`, with no request and no npm run: for a
// changed fuzi over an unchanged snapshot (a step that misses the cache
// shows it needs a refill).
//
// `fill` pins `now`, copies each project's `package.json` and
// `package-lock.json` into the fill (every later step reads the copies),
// runs fuzi online for every project (fresh, then `--prefer-lock`, which
// starts from fresh's settled policy), feeding each refusal's printed
// allowance block back as `--policy` until the run settles, then runs npm
// through `serve.mjs --record`, so the snapshot holds what both resolvers
// read, captured minutes apart. `replay` re-runs every fuzi step offline
// inside a namespace with no network and the snapshot read-only (its
// stdout must be byte-identical to the online run's, with no request), npm
// inside a loopback-only namespace, and `compare.mjs` twice: fuzi fresh
// against npm fresh, and fuzi `--prefer-lock` against the committed lock.
// It writes `report.json` and `report.md` and exits 1 when anything is
// unclassified, a replay differs, or a run left a log under
// `~/.npm/_logs`. A refused tree is reported as refused, not compared; its
// refusals are classified like any difference.

import {execFileSync, spawn} from 'node:child_process';
import {copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync} from 'node:fs';
import {homedir} from 'node:os';
import {basename, dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {parseArgs} from 'node:util';

import {compare, KINDS} from './compare.mjs';
import {npm_install} from './npm.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repo_root = resolve(here, '../..');

const {values: args, positionals} = parseArgs({
	allowPositionals: true,
	options: {
		gate: {type: 'string'},
		jobs: {type: 'string', default: '4'},
		'max-policy-rounds': {type: 'string', default: '6'},
		label: {type: 'string'},
		resolve: {type: 'string'},
		offline: {type: 'boolean', default: false},
	},
});
const [command, ...project_args] = positionals;
if (!['fill', 'replay'].includes(command) || !args.gate || project_args.length === 0) {
	console.error('usage: node run.mjs fill|replay --gate <dir> <project-dir>...');
	process.exit(64);
}
const gate = resolve(args.gate);
const snapshot = join(gate, 'snapshot');
const fuzi_cache = join(snapshot, 'fuzi-cache');
// A labelled fill (another `resolve` binary, `--resolve`) shares the
// snapshot and keeps its own steps.
const fill_dir = join(gate, args.label ? `fill-${args.label}` : 'fill');
const projects = project_args
	.map((d) => resolve(d))
	.filter((d) => existsSync(join(d, 'package.json')) && existsSync(join(d, 'package-lock.json')));
const id_of = (dir) => basename(dir);

const read_json = (path) => JSON.parse(readFileSync(path, 'utf8'));
const write_json = (path, value) => {
	mkdirSync(dirname(path), {recursive: true});
	writeFileSync(path, JSON.stringify(value, null, '\t') + '\n');
};

// Build the example once and return its path.
const build_resolve = () => {
	if (args.resolve) return resolve(args.resolve);
	const out = execFileSync(
		'cargo',
		['build', '-p', 'fuz_npm', '--example', 'resolve', '--message-format=json-render-diagnostics'],
		{cwd: repo_root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit']},
	);
	for (const line of out.split('\n').reverse()) {
		if (!line.startsWith('{')) continue;
		const msg = JSON.parse(line);
		if (msg.reason === 'compiler-artifact' && msg.target?.name === 'resolve' && msg.executable) return msg.executable;
	}
	throw new Error('cargo built no resolve example');
};

const run = (bin, argv) =>
	new Promise((ok) => {
		const child = spawn(bin, argv, {stdio: ['ignore', 'pipe', 'pipe']});
		const out = [];
		const err = [];
		child.stdout.on('data', (d) => out.push(d));
		child.stderr.on('data', (d) => err.push(d));
		child.on('close', (code) => ok({code, stdout: Buffer.concat(out), stderr: Buffer.concat(err).toString('utf8')}));
	});

const pool = async (items, jobs, work) => {
	const results = new Array(items.length);
	let next = 0;
	await Promise.all(
		Array.from({length: Math.min(jobs, items.length)}, async () => {
			while (next < items.length) {
				const i = next++;
				results[i] = await work(items[i], i);
			}
		}),
	);
	return results;
};

const fetches_of = (stderr) => {
	const last = stderr.trim().split('\n').at(-1) ?? '';
	try {
		return JSON.parse(last).fetches ?? null;
	} catch {
		return null;
	}
};

// An offline step, inside a namespace with no network (not even loopback)
// and the snapshot mounted read-only: nothing it reads can come from
// elsewhere, and nothing it does can change the snapshot.
const ISOLATED = 'mount --bind "$0" "$0" && mount -o remount,bind,ro "$0" && exec "$@"';
const run_offline = (bin, argv) => run('unshare', ['-rnm', 'bash', '-c', ISOLATED, snapshot, bin, ...argv]);

// The project's inputs as the fill copied them.
const project_copy = (id) => join(fill_dir, id, 'project');
const copy_project = (dir, id) => {
	const out = project_copy(id);
	mkdirSync(out, {recursive: true});
	for (const file of ['package.json', 'package-lock.json']) copyFileSync(join(dir, file), join(out, file));
	return out;
};

// npm's log directory under the real HOME, which no gate run may write.
const npm_logs_dir = join(homedir(), '.npm', '_logs');
const npm_logs = () => (existsSync(npm_logs_dir) ? readdirSync(npm_logs_dir).sort() : []);

// The allowance entries and exemptions `to` holds that `from` doesn't.
const policy_added = (from, to) => {
	const added = {};
	for (const [key, field] of [
		['allow_versions', (p) => p?.allow_versions],
		['exempt', (p) => p?.cooldown?.exempt],
	]) {
		const a = field(from) ?? {};
		const entries = Object.entries(field(to) ?? {}).filter(([k, v]) => JSON.stringify(a[k]) !== JSON.stringify(v));
		if (entries.length) added[key] = Object.fromEntries(entries);
	}
	return Object.keys(added).length ? added : null;
};

const resolve_args = (dir, step, offline) => [
	dir,
	'--cache',
	fuzi_cache,
	'--now',
	step.now,
	...(offline ? ['--offline'] : []),
	...(step.policy ? ['--policy', JSON.stringify(step.policy)] : []),
	...(step.mode === 'lock' ? ['--prefer-lock'] : []),
	'--json',
];

// The policy the next round runs with: the printed allowance entries in
// place of the policy's own for those names, and each name a cooldown
// refusal holds back exempted by name.
const next_policy = (policy, doc) => {
	const allow = {...(policy?.allow_versions ?? {})};
	let changed = false;
	for (const [name, slots] of Object.entries(doc.allowance ?? {})) {
		if (JSON.stringify(allow[name]) !== JSON.stringify(slots)) {
			allow[name] = slots;
			changed = true;
		}
	}
	const exempt = {...(policy?.cooldown?.exempt ?? {})};
	for (const r of doc.refusals ?? []) {
		if (r.kind === 'cooldown' && r.package && !exempt[r.package]) {
			exempt[r.package] = 'name';
			changed = true;
		}
	}
	if (!changed) return null;
	const out = {};
	if (Object.keys(allow).length) out.allow_versions = allow;
	if (Object.keys(exempt).length) out.cooldown = {exempt};
	return out;
};

// --- fill ----------------------------------------------------------------------

const fill = async () => {
	if (existsSync(fill_dir)) {
		console.error(`${fill_dir} exists: a fill runs once; use a fresh --gate or --label`);
		process.exit(64);
	}
	if (args.offline && !args.label) {
		console.error('fill --offline needs --label: it keeps the snapshot\'s own fill');
		process.exit(64);
	}
	mkdirSync(fuzi_cache, {recursive: true});
	const bin = build_resolve();
	const now = args.offline
		? read_json(join(gate, 'fill', 'fill.json')).now
		: new Date().toISOString().replace(/\.\d+Z$/, 'Z');
	const started = new Date().toISOString();
	console.log(`fill at ${now}: ${projects.length} projects`);
	const rounds = Number(args['max-policy-rounds']);
	const fuzi_steps = await pool(projects, Number(args.jobs), async (source_dir) => {
		const id = id_of(source_dir);
		const dir = copy_project(source_dir, id);
		const steps = [];
		let policy = null;
		for (const mode of ['fresh', 'lock']) {
			for (let round = 0; round < rounds; round++) {
				const step = {mode, round, now, policy};
				const argv = resolve_args(dir, step, args.offline);
				const r = args.offline ? await run_offline(bin, argv) : await run(bin, argv);
				const file = join(fill_dir, id, 'fuzi', `${mode}-${round}`);
				mkdirSync(dirname(file), {recursive: true});
				writeFileSync(file + '.json', r.stdout);
				writeFileSync(file + '.err', r.stderr);
				let doc = null;
				try {
					doc = JSON.parse(r.stdout.toString('utf8'));
				} catch {}
				steps.push({...step, exit: r.code, status: doc?.status ?? 'no_output', fetches: fetches_of(r.stderr)});
				const next = doc?.status === 'unresolvable' ? next_policy(policy, doc) : null;
				if (!next) break;
				policy = next;
			}
		}
		write_json(join(fill_dir, id, 'steps.json'), steps);
		const last = (mode) => steps.filter((s) => s.mode === mode).at(-1);
		console.log(`  fuzi ${id}: fresh ${last('fresh').status}, lock ${last('lock').status}`);
		return steps;
	});
	const fuzi_done = new Date().toISOString();
	const npm_results = [];
	for (const source_dir of args.offline ? [] : projects) {
		const id = id_of(source_dir);
		const out = join(fill_dir, id, 'npm-record');
		const code = await new Promise((ok) =>
			spawn(join(here, 'npm-lock.sh'), ['--record', project_copy(id), out, snapshot], {stdio: 'inherit'}).on('close', ok),
		);
		npm_results.push({id, exit: code});
		console.log(`  npm ${id}: exit ${code}`);
	}
	write_json(join(fill_dir, 'fill.json'), {
		now,
		offline: args.offline,
		started,
		fuzi_done,
		finished: new Date().toISOString(),
		node: process.version,
		npm: npm_install().version,
		projects: projects.map(id_of),
		npm_runs: npm_results,
		fuzi: Object.fromEntries(projects.map((d, i) => [id_of(d), fuzi_steps[i]])),
	});
};

// --- replay --------------------------------------------------------------------

const replay = async () => {
	const fill_info = read_json(join(fill_dir, 'fill.json'));
	const label = new Date().toISOString().replace(/[:.]/g, '-');
	const out_dir = join(gate, `replay-${args.label ? args.label + '-' : ''}${label}`);
	mkdirSync(out_dir, {recursive: true});
	const bin = build_resolve();
	const logs_before = npm_logs();
	const results = await pool(projects, Number(args.jobs), async (source_dir) => {
		const id = id_of(source_dir);
		const dir = project_copy(id);
		if (!existsSync(join(dir, 'package-lock.json'))) {
			console.error(`${dir}: the fill holds no copy of the project; refill`);
			process.exit(64);
		}
		const steps = read_json(join(fill_dir, id, 'steps.json'));
		const result = {id, replays: [], npm: null, fresh: null, lock: null, policy: {}, policy_added: {}};
		for (const step of steps) {
			const r = await run_offline(bin, resolve_args(dir, step, true));
			const online = readFileSync(join(fill_dir, id, 'fuzi', `${step.mode}-${step.round}.json`));
			const file = join(out_dir, id, 'fuzi', `${step.mode}-${step.round}`);
			mkdirSync(dirname(file), {recursive: true});
			writeFileSync(file + '.json', r.stdout);
			writeFileSync(file + '.err', r.stderr);
			const fetches = fetches_of(r.stderr);
			// No counts: the run failed before any source was built.
			const requests = fetches
				? Object.values(fetches.documents ?? {}).reduce((n, d) => n + d.requests, 0) + fetches.version_documents.requests
				: 0;
			result.replays.push({
				mode: step.mode,
				round: step.round,
				identical: online.equals(r.stdout),
				exit: r.code,
				online_exit: step.exit,
				requests,
				mode_seen: fetches?.mode ?? null,
			});
			result.policy[step.mode] = step.policy;
		}
		// Each mode's own entries: lock starts from fresh's settled policy.
		const first = (mode) => steps.find((s) => s.mode === mode)?.policy ?? null;
		for (const mode of ['fresh', 'lock']) result.policy_added[mode] = policy_added(first(mode), result.policy[mode] ?? null);
		const npm_out = join(out_dir, id, 'npm-replay');
		const code = await new Promise((ok) =>
			spawn(join(here, 'npm-lock.sh'), [dir, npm_out, snapshot], {stdio: 'ignore'}).on('close', ok),
		);
		const lock_path = join(npm_out, 'proj', 'package-lock.json');
		// An offline fill ran no npm: the snapshot's own fill holds its lock.
		const own_lock = join(fill_dir, id, 'npm-record', 'proj', 'package-lock.json');
		const record_lock = existsSync(own_lock) ? own_lock : join(gate, 'fill', id, 'npm-record', 'proj', 'package-lock.json');
		result.npm = {
			exit: code,
			same_as_record: existsSync(lock_path) && existsSync(record_lock) && readFileSync(lock_path).equals(readFileSync(record_lock)),
		};
		const last = (mode) => steps.filter((s) => s.mode === mode).at(-1);
		const fuzi_doc = (mode) => read_json(join(out_dir, id, 'fuzi', `${mode}-${last(mode).round}.json`));
		if (code === 0) {
			result.fresh = compare({lock: read_json(lock_path), fuzi: fuzi_doc('fresh'), snapshot, mode: 'fresh', now: fill_info.now});
			write_json(join(out_dir, id, 'compare-fresh.json'), result.fresh);
		} else {
			result.fresh = {error: `npm exited ${code}`, tail: readFileSync(join(npm_out, 'npm.log'), 'utf8').split('\n').slice(-15)};
		}
		result.lock = compare({lock: read_json(join(dir, 'package-lock.json')), fuzi: fuzi_doc('lock'), snapshot, mode: 'lock', now: fill_info.now});
		write_json(join(out_dir, id, 'compare-lock.json'), result.lock);
		console.log(`  ${id}: fresh ${summary_line(result.fresh)} · lock ${summary_line(result.lock)}`);
		return result;
	});
	const npm_logs_new = npm_logs().filter((f) => !logs_before.includes(f));
	const report = {fill: {now: fill_info.now, started: fill_info.started, finished: fill_info.finished}, npm_logs_new, results};
	write_json(join(out_dir, 'report.json'), report);
	writeFileSync(join(out_dir, 'report.md'), render(report));
	const bad = results.some(
		(r) =>
			r.replays.some((x) => !x.identical || x.requests !== 0) ||
			r.fresh?.error ||
			r.fresh?.unclassified?.length ||
			r.lock?.unclassified?.length,
	);
	console.log(`npm logs under ${npm_logs_dir}: ${npm_logs_new.length ? 'NEW ' + npm_logs_new.join(', ') : 'none new'}`);
	console.log(`report: ${join(out_dir, 'report.md')}`);
	process.exit(bad || npm_logs_new.length ? 1 : 0);
};

// A refused tree has no graph to compare: only its refusals are classified.
const refused = (c) => c.status !== 'resolved';
const status_text = (c) => (refused(c) ? `refused, not compared (${c.status})` : c.status);

const summary_line = (c) => {
	if (!c) return '-';
	if (c.error) return c.error;
	const kinds = Object.entries(c.counts)
		.map(([k, n]) => `${k} ${n}`)
		.join(', ');
	return `${status_text(c)}${kinds ? ' [' + kinds + ']' : ''}${c.unclassified.length ? ` UNCLASSIFIED ${c.unclassified.length}` : ''}`;
};

const render = (report) => {
	const lines = [`# Resolution gate`, '', `Snapshot at ${report.fill.now} (filled ${report.fill.started} – ${report.fill.finished}).`, ''];
	lines.push(`npm logs under \`~/.npm/_logs\` this replay added: ${report.npm_logs_new.length ? report.npm_logs_new.join(', ') : 'none'}.`, '');
	const refused_trees = report.results.flatMap((r) =>
		[['fresh', r.fresh], ['lock', r.lock]].filter(([, c]) => c && !c.error && refused(c)).map(([side]) => `${r.id} ${side}`),
	);
	lines.push(`Refused, not compared: ${refused_trees.length ? refused_trees.join(', ') : 'none'}.`, '');
	const cols = ['project', 'side', 'status', ...KINDS, 'unclassified', 'fields'];
	lines.push(`| ${cols.join(' | ')} |`, `| ${cols.map(() => '---').join(' | ')} |`);
	for (const r of report.results) {
		for (const [side, c] of [
			['fresh', r.fresh],
			['lock', r.lock],
		]) {
			if (!c || c.error) {
				lines.push(`| ${r.id} | ${side} | ${c?.error ?? '-'} |${' |'.repeat(KINDS.length + 2)}`);
				continue;
			}
			lines.push(`| ${r.id} | ${side} | ${status_text(c)} | ${KINDS.map((k) => c.counts[k] ?? '').join(' | ')} | ${c.unclassified.length || ''} | ${c.fields.length || ''} |`);
		}
	}
	lines.push('', '## Replays', '');
	for (const r of report.results) {
		const bad = r.replays.filter((x) => !x.identical || x.requests !== 0);
		lines.push(`- ${r.id}: ${r.replays.length} offline replays, ${bad.length ? `${bad.length} differ: ${JSON.stringify(bad)}` : 'all identical, no request'}; npm replay exit ${r.npm.exit}, ${r.npm.same_as_record ? 'same lock as the fill' : 'lock differs from the fill'}`);
	}
	lines.push('', '## Policies fed back', '', 'Lock mode starts from fresh mode\'s settled policy; "added" is what each mode\'s own rounds added.', '');
	for (const r of report.results) {
		lines.push(
			`- ${r.id}: fresh \`${JSON.stringify(r.policy.fresh)}\` (added \`${JSON.stringify(r.policy_added?.fresh ?? null)}\`); lock \`${JSON.stringify(r.policy.lock)}\` (added \`${JSON.stringify(r.policy_added?.lock ?? null)}\`)`,
		);
	}
	lines.push('', '## Unclassified', '');
	for (const r of report.results) {
		for (const [side, c] of [
			['fresh', r.fresh],
			['lock', r.lock],
		]) {
			for (const u of c?.unclassified ?? []) lines.push(`- ${r.id} ${side}: \`${JSON.stringify(u)}\``);
		}
	}
	lines.push('', '## Manifest fields', '', 'Every mismatch on a shared instance; the gating ones are under Unclassified too.', '');
	for (const r of report.results) {
		for (const [side, c] of [
			['fresh', r.fresh],
			['lock', r.lock],
		]) {
			for (const x of c?.fields ?? []) lines.push(`- ${r.id} ${side}: \`${JSON.stringify(x)}\``);
		}
	}
	lines.push('', '## Refusals and aliases', '');
	for (const r of report.results) {
		for (const [side, c] of [
			['fresh', r.fresh],
			['lock', r.lock],
		]) {
			for (const d of (c?.differences ?? []).filter((d) => d.what === 'refusal')) {
				lines.push(`- ${r.id} ${side}: ${d.kind} ${d.package}: ${d.message.split('\n')[0]}`);
			}
			for (const a of c?.aliases ?? []) lines.push(`- ${r.id} ${side}: alias ${a.key} → ${a.name}@${a.version}`);
		}
	}
	return lines.join('\n') + '\n';
};

if (command === 'fill') await fill();
else await replay();
