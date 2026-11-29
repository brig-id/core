# brigid-bench

The load test of a running brig·id server: `editions.md` §2 ("Sizes") of the
specification asks that each edition be filled to ten times the top of its
intended range, then hold its peak for an hour with a sign-in under 300 ms at
the 95th percentile, on a stated machine.

It speaks to the server over HTTP, as browsers and a site do, with passkeys
in software (`webauthn-authenticator-rs`, as the integration tests of
`brigid-api`). It therefore measures any edition the same way, and is in none
of their executables.

1. **Fill**: `--accounts` sign-ups, each with its recovery code and
   `--identities` identities, `--fill-concurrency` at once.
2. **Limits** (`--limits`): one account taken to `--max-identities`
   identities and `--max-passkeys` passkeys, then signed in
   `--heavy-sign-ins` times; and `--burst` sign-ups from one address.
3. **Peak**: `--rate` operations started per second for `--duration`
   seconds, each a person signing in to a site: `/authorize`, the passkey
   sign-in, the linking page, the approval, `/token`.

Latencies are the server's, measured from the bench: the time of each
request, never the time the software passkey takes to sign. `sign_in` is the
two requests of the passkey ceremony.

## Run it

[`load-test.sh`](load-test.sh) starts a server of its own in a temporary
directory, sets what an operator would (sign-up open, the limits at their
maxima, a site registered with `client add`), runs the bench and stops the
server:

```bash
cargo build --release -p brigid-bench
export BRIGID_BENCH=$CARGO_TARGET_DIR/release/brigid-bench

# seedling at its tested maximum: 100 accounts, 1,000 identities, 0.3/s for an hour,
# the server held to one processor
SERVER_CPUS=0 BENCH_CPUS=2-11 crates/brigid-bench/load-test.sh ./seedling \
  --accounts 100 --identities 10 --rate 0.3 --duration 3600 --limits > seedling.json

# grove: 10,000 accounts, 100,000 identities, 30/s, two processors
SERVER_CPUS=0-1 BENCH_CPUS=2-11 crates/brigid-bench/load-test.sh ./grove \
  --accounts 10000 --identities 10 --rate 30 --duration 3600 --limits > grove.json
```

The server must trust `X-Forwarded-For`: every request of the bench comes
from an address of its own, so that the limits per address stay out of the
measure, except in the burst that measures them. `SERVER_LOG=<file>` keeps the
server's log.

The report is one JSON document on standard output; progress is on standard
error. The results are in [`docs/load-test.md`](../../docs/load-test.md).
