// The npm the gate compares against, found without running it: the `npm`
// on PATH, through its links, to the package directory that holds it.
// Running `npm root -g` or `npm --version` would read the real HOME's
// config and write a log under `~/.npm/_logs`, which the gate never does.

import {accessSync, constants, readFileSync, realpathSync, statSync} from 'node:fs';
import {createRequire} from 'node:module';
import {dirname, join, delimiter} from 'node:path';

/** The `npm` executable file on PATH (a directory named `npm` is not one), or null. */
const npm_on_path = () => {
	for (const dir of (process.env.PATH ?? '').split(delimiter)) {
		if (!dir) continue;
		const file = join(dir, 'npm');
		try {
			if (!statSync(file).isFile()) continue;
			accessSync(file, constants.X_OK);
			return file;
		} catch {}
	}
	return null;
};

let found;

/** npm's package directory and version (its own `package.json`). */
export const npm_install = () => {
	if (found) return found;
	const bin = npm_on_path();
	if (!bin) throw Error('no npm on PATH');
	let dir = dirname(realpathSync(bin));
	for (;;) {
		try {
			const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
			if (pkg.name === 'npm') {
				found = {dir, version: pkg.version, require: createRequire(join(dir, 'package.json'))};
				return found;
			}
		} catch {}
		const up = dirname(dir);
		if (up === dir) throw Error(`no npm package above ${realpathSync(bin)}`);
		dir = up;
	}
};
