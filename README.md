# brig·id — core

What every brig·id server is made of: the store, the identities, passkeys, the OpenID
Connect provider, the HTTP API and the server itself. One Cargo workspace, used by the three
editions ([seedling](https://github.com/brig-id/server-seedling),
[grove](https://github.com/brig-id/server-grove),
[forest](https://github.com/brig-id/server-forest)), which add only what differs in how they
are run.

To **run** a server, start from one of the editions, not from here. To **connect an
application** to a server, it is standard OpenID Connect: see
[`protocol.md`](https://github.com/brig-id/spec/blob/main/protocol.md) in the specification.

## The crates

| Crate | What it holds |
| --- | --- |
| [`brigid-store`](crates/brigid-store) | The database, on SQLite or PostgreSQL. Every field that describes a person is encrypted before it is written (`brigid-crypto`) |
| [`brigid-identity`](crates/brigid-identity) | Accounts and identities: the identifier an application receives, recovery codes, attributes |
| [`brigid-webauthn`](crates/brigid-webauthn) | Passkey registration and sign-in |
| [`brigid-oidc`](crates/brigid-oidc) | ID tokens (EdDSA), PKCE, the key set and the discovery document |
| [`brigid-api`](crates/brigid-api) | The HTTP routes: sign-in, account, administration, `/authorize`, `/token` |
| [`brigid-server`](crates/brigid-server) | What an edition calls: configuration, operator commands, startup (one node, or one of several), the embedded interface, metrics |
| [`brigid-ui-embed`](crates/brigid-ui-embed) | Build-time helper that puts the built [interface](https://github.com/brig-id/app) in an edition's executable |
| [`brigid-bench`](crates/brigid-bench) | The load test of a running server, any edition: fill it, then hold a rate of sign-ins to a site. In no executable |

Who calls whom; every cryptographic operation is
[`brigid-crypto`](https://github.com/brig-id/crypto)'s:

```text
edition (seedling, grove, forest) ── brigid-ui-embed (at build time)
  └─ brigid-server
       └─ brigid-api
            ├─ brigid-oidc
            ├─ brigid-webauthn
            ├─ brigid-identity
            └─ brigid-store ── brigid-crypto
```

## Where things are written down

| Question | Where |
| --- | --- |
| What the server promises, and to whom | [`spec`](https://github.com/brig-id/spec): `model.md`, `protocol.md`, `security-model.md` |
| Backups, limits, several nodes on one database | [`docs/operations.md`](docs/operations.md) |
| What the server is made of, dependency by dependency | [`docs/dependencies.md`](docs/dependencies.md) |
| Rules for a change in this repository | [`AGENTS.md`](AGENTS.md) |
| Reporting a vulnerability | [`SECURITY.md`](SECURITY.md) |

## Working on it

Rust stable (the version in `Cargo.toml`, `rust-version`).

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features          # on SQLite
```

The same tests run on PostgreSQL when a database is named:

```bash
BRIGID_TEST_POSTGRES=postgres://user:password@host:5432/database \
  cargo nextest run --workspace --all-features
```

A pull request is also tested with the editions, the interface and the
[demonstration site](https://github.com/brig-id/demo), in a real browser, before it is merged.

The core has no version and no release of its own: an edition follows a commit of `main`, and
a release of an edition says which.

## Licence

[AGPL-3.0-or-later](LICENSE).
