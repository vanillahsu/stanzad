# stanzad

`stanzad` is a single-binary, hardened XMPP server written in Rust (Edition 2024) targeting Linux, FreeBSD, and macOS. It pairs embedded Raft/SQLite persistence (`hiqlite`) with in-memory session, presence, and Stream Management routing, explicit `aws-lc-rs` cryptography (TLS, SCRAM-SHA-256-PLUS, SigV4, TURN), and zero-panic engineering (`#![deny(clippy::unwrap_used, clippy::expect_used)]`).

## Architecture Overview

```text
                       Clients (Monal, Conversations, Web)
                                        │
        ┌───────────────────────────────┼───────────────────────────────┐
        ▼                               ▼                               ▼
  DNS SRV / Port 443              Direct TLS :5223                WebSocket :5280
  ALPN "xmpp-client"              STARTTLS   :5222                /xmpp-websocket
  (L4 passthrough +                     │                         (RFC 7395)
   PROXY protocol v2)                   │                               │
        └───────────────────────────────┴───────────────────────────────┘
                                        │
                                        ▼
                            ┌───────────────────────┐
                            │   stanzad node (bin)  │
                            │                       │
                            │  In-Memory Hot Path   │
                            │  • Router & Presence  │◄──── mTLS RPC :8300 ────► Peer stanzad
                            │  • XEP-0198 SM Queue  │      (bounded frames,       nodes
                            │  • XEP-0352 CSI       │       offline fallback)
                            │  • MUC Live Occupants │
                            │  • Optional Luau VM   │
                            │                       │
                            │  Durable Cold Path    │
                            │  • hiqlite (Raft +    │──── S3 / SeaweedFS ────► XEP-0363 Presigned
                            │    SQLite, deterministic)   (SigV4 URLs only)       PUT/GET URLs
                            │  • Accounts / Roster  │
                            │  • Offline / MAM / PEP│
                            └───────────────────────┘
                                        │
                         Observability HTTP/1.1 :9100
                        /healthz  /livez  /readyz  /metrics
```

- **State separation**: Live sessions, presence maps, XEP-0198 unacked queues, and MUC occupant lists stay strictly in local memory. Only durable data (accounts, roster, offline messages, MAM, FAST token hashes, MUC metadata/history, PEP/OMEMO bundles) goes through `hiqlite`.
- **Fail-closed defaults**: Strict `#[serde(deny_unknown_fields)]` TOML config, mandatory non-default `hiqlite` secrets (unless `allow_insecure_dev_secrets = true`), trusted CIDR enforcement for PROXY protocol v2, DTD/entity rejection with 64 KiB stanza & depth-32 limits, and single-root XML validation before embedding PEP/MAM/Carbons payloads.

## Implemented XEP / RFC Matrix

| Area | Standards |
| --- | --- |
| Core & Addressing | RFC 6120 (C2S XML streams, STARTTLS, Direct TLS), RFC 6121 (Roster & Presence), RFC 7622 (JID prep), XEP-0030 (`disco#info`), XEP-0199 (`ping`), XEP-0368 (ALPN `xmpp-client`) |
| Auth & Crypto | SCRAM-SHA-256 / SCRAM-SHA-256-PLUS (`tls-exporter`), XEP-0388 (SASL2 inline structs), XEP-0484 (FAST short-lived hashed tokens) |
| Mobile & History | XEP-0198 (Stream Management), XEP-0352 (CSI), XEP-0280 (Message Carbons), XEP-0313 (MAM + RSM pagination) |
| Media, Push & Edge | XEP-0363 (HTTP File Upload via SigV4 presigned URLs), XEP-0357 (privacy-preserving Push wake-ups), RFC 7395 (XMPP over WebSocket), PROXY protocol v2 |
| Groupchat, E2EE & Federation | XEP-0045 (MUC), XEP-0384 / PEP (OMEMO device lists & pre-key bundles), modern SRV + strict-TLS S2S with SASL `EXTERNAL` (no legacy dialback XEP-0220), XEP-0215 (STUN/TURN `extdisco`) |
| Extensibility & Ops | Optional sandboxed Luau plugin engine (`--features luau`, SSRF-safe HTTP helper), optional `rradius` auth & `emfor` health adapters, Prometheus `/metrics`, `/healthz`, `/livez`, `/readyz` (drain + DB health check), structured JSON logging (`logging.json = true`) |

## CLI Quick Reference

```sh
# Start the daemon (two-phase graceful shutdown on SIGTERM/SIGINT, reload on SIGHUP;
# `server` is kept as a backwards-compatible alias for `serve`)
stanzad serve --config /etc/stanzad/stanzad.toml

# Validate configuration strictly (exit code 0 valid, 2 usage/config error)
stanzad check --config /etc/stanzad/stanzad.toml

# Provision or rotate SCRAM-SHA-256 account credentials
stanzad user add alice@example.com --config /etc/stanzad/stanzad.toml
stanzad user passwd alice@example.com --config /etc/stanzad/stanzad.toml

# Inspect OS tuning recommendations (nofile, somaxconn, TCP buffers)
stanzad tuning
stanzad tuning --json

# Export redacted JSON Schema or edit TOML atomically (preserves comments, mode 0640)
stanzad config schema
stanzad config set server.max_connections 8192 --config /etc/stanzad/stanzad.toml
stanzad config edit --config /etc/stanzad/stanzad.toml

# Query live observability endpoints (plain summary or interactive ratatui dashboard)
stanzad status --url http://127.0.0.1:9100
stanzad status --url http://127.0.0.1:9100 --tui --interval-ms 1000

# Print version
stanzad version
```

See [`examples/stanzad.toml`](examples/stanzad.toml) for a commented configuration template.

## Building & Platform Notes

### Build Commands

```sh
# Default build & verification
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked

# Enable optional sandboxed Luau plugin runtime
cargo clippy --all-targets --features luau --locked -- -D warnings
cargo test --features luau --locked --lib -- plugins:: auth:: ops::
```

### ARM64 64 KiB Page Size

When building for `aarch64` Linux or FreeBSD hosts, export:

```sh
export JEMALLOC_SYS_WITH_LG_PAGE=16
```

(Configured in `.github/workflows/ci.yml` and documented under `packages/{freebsd,deb,rpm}/`.)

### FreeBSD Guards & `rc.d`

- `.cargo/config.toml` sets `LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"`, `ac_cv_func__malloc_thread_cleanup="no"`, and `ac_cv_func__pthread_mutex_init_calloc_cb="no"` to prevent SQLite JOIN regressions and jemalloc libc-hook crashes.
- On FreeBSD, `stanzad` performs a startup `dlsym`/`dladdr` self-check ensuring malloc fork/cleanup hooks are not provided by the main binary.
- `packages/freebsd/stanzad.in` drops privileges via `su -m` in `rc.subr`, avoids passing `-u` to `daemon(8)`, and uses paired `-P` / `-p` PID files.
- `packages/systemd/stanzad.service` runs `stanzad serve`, sets `RuntimeDirectoryMode=0700` for the admin Unix socket, and uses `TimeoutStopSec=30s` (exceeding default `drain_timeout_ms = 15000`). `packages/rpm/stanzad.spec` marks `stanzad.toml` as `%config(noreplace)` with matching directory permissions (`0750` config/state, `0700` `/run/stanzad`).
- Note: `systemd-analyze verify` and `rpmbuild -ba` require a Linux host; `cargo fmt`, `clippy`, `test`, `deny`, and `sh -n` run locally on macOS.

### 3-Node `hiqlite` HA Notes

- Configure each node with a distinct `storage.data_dir`, reachable `storage.raft_addr` / `storage.api_addr`, and shared unique non-default `storage.secret_raft` / `storage.secret_api`.
- Enable `[cluster]` with mTLS (`ca_path`, `cert_path`, `key_path`) and peer RPC addresses so messages addressed to users connected on another node forward over persistent bounded mTLS streams (falling back to offline storage on timeout).
- Put an L4 proxy (e.g., HAProxy / Nginx stream) on port `443` passing ALPN `xmpp-client` traffic through with PROXY protocol v2, and list only proxy CIDRs in `server.proxy_protocol.trusted_proxies`.
- Use S3-compatible object storage (e.g., SeaweedFS or MinIO) for `[http_upload]`; `stanzad` signs short-lived SigV4 URLs without proxying media payloads.

## License

Licensed under the BSD 2-Clause License. See [LICENSE](LICENSE).
