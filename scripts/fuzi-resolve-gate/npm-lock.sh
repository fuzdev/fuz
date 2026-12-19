#!/bin/bash
# npm's resolution of one project against the gate's snapshot: a temp copy
# of its package.json, `npm install --package-lock-only` against
# `serve.mjs` on loopback, a fresh npm cache, and empty user and global
# configs (so neither ~/.npmrc nor ~/.npm is read).
#
# Replay (the default) runs the registry and npm inside `unshare -rn`: a
# network namespace with loopback alone, so nothing can leave the machine.
# `--record` is the fill: the registry passes misses through to
# registry.npmjs.org and records them, so it runs on the host network.
#
# Usage: npm-lock.sh [--record] <project-dir> <out-dir> <snapshot-dir>
# Writes <out-dir>/proj/package-lock.json, npm.log, requests.jsonl, exit; the
# run's npm cache is removed after it.
set -u

record=0
if [ "${1:-}" = "--record" ]; then
	record=1
	shift
fi
if [ $# -ne 3 ]; then
	echo "usage: npm-lock.sh [--record] <project-dir> <out-dir> <snapshot-dir>" >&2
	exit 64
fi
project=$(realpath -- "$1")
out=$(realpath -m -- "$2")
snapshot=$(realpath -- "$3")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ -e "$out" ]; then
	echo "npm-lock.sh: $out exists; give a fresh directory" >&2
	exit 64
fi
mkdir -p "$out/proj" "$out/npm-cache" "$out/home"
cp -- "$project/package.json" "$out/proj/package.json"
: > "$out/npmrc"
: > "$out/gnpmrc"

node_bin=$(command -v node)
npm_bin=$(command -v npm)
path_dirs="$(dirname -- "$node_bin"):$(dirname -- "$npm_bin"):/usr/bin:/bin"

# The body run inside (replay) or outside (record) the namespace. The port
# is fixed inside the namespace; on the host network it is the kernel's.
inner() {
	local port_arg=$1 serve_flags=$2
	"$node_bin" "$here/serve.mjs" --snapshot "$snapshot" --port "$port_arg" $serve_flags \
		--log "$out/requests.jsonl" > "$out/serve.out" 2> "$out/serve.err" &
	local serve_pid=$!
	local port=
	for _ in $(seq 100); do
		port=$(head -n 1 "$out/serve.out" 2>/dev/null)
		[ -n "$port" ] && break
		sleep 0.1
	done
	if [ -z "$port" ]; then
		echo "serve.mjs did not start" > "$out/npm.log"
		echo 70 > "$out/exit"
		kill "$serve_pid" 2>/dev/null
		return
	fi
	(
		cd "$out/proj" && env -i PATH="$path_dirs" HOME="$out/home" \
			"$npm_bin" install --package-lock-only --ignore-scripts --allow-remote=all \
			--no-audit --no-fund --no-update-notifier \
			--registry="http://127.0.0.1:$port/" --cache="$out/npm-cache" \
			--userconfig="$out/npmrc" --globalconfig="$out/gnpmrc" > "$out/npm.log" 2>&1
	)
	echo $? > "$out/exit"
	kill "$serve_pid" 2>/dev/null
	wait "$serve_pid" 2>/dev/null
}

if [ "$record" -eq 1 ]; then
	inner 0 --record
else
	export -f inner
	export out snapshot here node_bin npm_bin path_dirs
	unshare -rn bash -c 'ip link set lo up && inner 4873 ""'
fi
# npm's cache holds a copy of every document it read (hundreds of MB per
# run) and each run starts from an empty one, so it is not kept.
rm -rf -- "$out/npm-cache"
exit "$(cat "$out/exit" 2>/dev/null || echo 70)"
