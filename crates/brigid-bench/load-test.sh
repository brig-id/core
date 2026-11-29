#!/usr/bin/env bash
# The load test of one edition, on this machine (spec `editions.md` §2,
# "Sizes"): a server of its own in a temporary directory, filled, then held
# at its peak. The server and the bench run on the same machine: what is
# measured is the server, with the bench beside it.
#
#   load-test.sh SERVER [brigid-bench options]
#
# SERVER is the edition's executable (`seedling`, `grove`), built for release.
# Everything after it goes to brigid-bench (`--accounts`, `--identities`,
# `--rate`, `--duration`, `--limits`…; `brigid-bench --help`). The report,
# JSON, is written on standard output.
#
#   # seedling at its tested maximum: 100 accounts, 1,000 identities, 0.3/s
#   load-test.sh ./seedling --accounts 100 --identities 10 --rate 0.3 --duration 3600 --limits
#   # grove: 10,000 accounts, 100,000 identities, 30/s
#   load-test.sh ./grove --accounts 10000 --identities 10 --rate 30 --duration 3600 --limits
#
# SERVER_CPUS (`taskset -c` list, e.g. `0` or `0-1`) holds the server to
# those processors, to stand for a smaller machine than this one;
# BENCH_CPUS does the same for the bench, so that it does not take them.
# Memory is not held: the report states the machine's.
set -euo pipefail

server=${1:?usage: load-test.sh SERVER [brigid-bench options]}
shift
server=$(realpath "$server")
bench=${BRIGID_BENCH:-$(command -v brigid-bench || true)}
[ -x "$bench" ] || {
	echo "brigid-bench not found: build it (cargo build --release -p brigid-bench) and set BRIGID_BENCH" >&2
	exit 1
}
port=${PORT:-18080}
on() { # on CPUS COMMAND…: COMMAND held to CPUS, when given.
	local cpus=$1
	shift
	if [ -n "$cpus" ]; then taskset -c "$cpus" "$@"; else "$@"; fi
}

dir=$(mktemp -d)
# SERVER_LOG names a file that keeps the server's log once it stops.
cleanup() {
	if [ -n "${pid:-}" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	[ -n "${SERVER_LOG:-}" ] && cp "$dir/server.log" "$SERVER_LOG"
	rm -rf "$dir"
}
trap cleanup EXIT

export BRIGID_SERVER__DOMAIN=localhost
export BRIGID_SERVER__HOST=127.0.0.1
export BRIGID_SERVER__PORT=$port
export BRIGID_SERVER__PUBLIC_URL=http://localhost:$port
export BRIGID_DATABASE__PATH=$dir/brigid.db
export BRIGID_SECURITY__TRUST_FORWARDED_FOR=true
BRIGID_MASTER_KEY=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
export BRIGID_MASTER_KEY
export RUST_LOG=${RUST_LOG:-warn}

# Started without a function or a subshell around it, so that $! is the
# server's own process, which the cleanup stops.
if [ -n "${SERVER_CPUS:-}" ]; then
	taskset -c "$SERVER_CPUS" "$server" >"$dir/server.log" 2>&1 &
else
	"$server" >"$dir/server.log" 2>&1 &
fi
pid=$!
for _ in $(seq 300); do
	curl -fsS "http://127.0.0.1:$port/ready" >/dev/null 2>&1 && break
	kill -0 "$pid" 2>/dev/null || {
		cat "$dir/server.log" >&2
		exit 1
	}
	sleep 0.1
done
curl -fsS "http://127.0.0.1:$port/ready" >/dev/null

# What an operator sets on the machine: open sign-up, the limits at their
# maxima (so that the bench can take one account to them), and the site.
"$server" signup open >&2
"$server" limits set identities_per_account 200 >&2
"$server" limits set passkeys_per_account 50 >&2
client=$("$server" client add --name "Load test" --redirect-uri http://localhost/callback)
client_id=$(sed -n 's/^client_id=//p' <<<"$client")
client_secret=$(sed -n 's/^client_secret=//p' <<<"$client")

echo "server: $("$server" --version) on $(uname -srm), $(nproc) threads, server on CPUs ${SERVER_CPUS:-all}" >&2
on "${BENCH_CPUS:-}" "$bench" --url "http://127.0.0.1:$port" --origin "http://localhost:$port" \
	--client-id "$client_id" --client-secret "$client_secret" \
	--redirect-uri http://localhost/callback --server-cpus "${SERVER_CPUS:-all}" "$@"
