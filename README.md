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

# Create and list local SQLite backups (online via admin socket, or offline when stopped)
stanzad backup create --config /etc/stanzad/stanzad.toml --output /var/backups/stanzad/latest.sqlite
stanzad backup list --config /etc/stanzad/stanzad.toml

# Validate (dry-run) or restore a local backup while stanzad is stopped
stanzad restore /var/backups/stanzad/latest.sqlite --config /etc/stanzad/stanzad.toml
stanzad restore /var/backups/stanzad/latest.sqlite --config /etc/stanzad/stanzad.toml --yes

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

### Single-Node Deployment, Backup, Restore & Host Migration

> **Deployment scope:** `stanzad` currently supports **single-node** deployments only. Multi-node clustering and S3 backup upload are not supported in this release.

#### Automatic & On-Demand Backups

`stanzad serve` schedules periodic local SQLite backups under `<storage.data_dir>/state_machine/backups/` (`backup_node_1_<unix_secs>.sqlite`) according to `[backup]` (`enabled`, `interval_hours`, `keep_days`). Expired backups are pruned only after a new backup succeeds, always keeping at least the newest backup and never deleting unrecognized files.

- **Important:** Local backups live on the **same disk** as `storage.data_dir`. Copy backups off-host regularly (for example via `--output` + `rsync`/off-site storage).
- **What is NOT in the SQLite backup:** `stanzad.toml` (which contains secrets such as `storage.secret_raft`, `storage.secret_api`, and `auth.dummy_salt_secret`), TLS certificates & private keys, and external S3/object-storage HTTP Upload files. Back these up separately with restricted permissions.
- **Do NOT copy `data_dir` while `stanzad` is running:** Copying a live `data_dir` is not a consistent backup and may produce a corrupted SQLite/Raft state.
- **Upgrading from an earlier version without `backup` commands:** Stop `stanzad` cleanly first, then copy the entire `data_dir` before starting the upgraded binary.
- **Post-restore offline message redelivery:** Any offline messages that were still queued at the time of the backup (even if delivered later before the outage) may be delivered again after restoring. All FAST tokens are revoked on restore so users must sign in again with their passwords.
- **Never set `HQL_*` environment variables (including in `.env`):** `stanzad` rejects any `HQL_*` variable in the process environment or in `.env` files in the working directory or its ancestors (such as `HQL_BACKUP_RESTORE`, `HQL_BACKUP_SKIP_VALIDATION`, `HQL_BACKUP_CRON`, `HQL_SECRETS_FILE`); always configure `stanzad` via `stanzad.toml` and use `stanzad restore`.

#### Running Backup & Restore as the Service Account

Always run backup and restore commands as the `stanzad` service account so files and directories keep the expected owner and `0600`/`0700` permissions:

**Linux (`systemd`):**

```sh
# Online backup (copies atomically with mode 0600 without overwriting existing files)
sudo -u stanzad stanzad backup create \
  --config /etc/stanzad/stanzad.toml \
  --output /var/backups/stanzad/stanzad-2026-01-01.sqlite

# List local backups (newest first)
sudo -u stanzad stanzad backup list --config /etc/stanzad/stanzad.toml

# Offline restore (stop service -> dry-run validate -> apply -> start service)
sudo systemctl stop stanzad
sudo -u stanzad stanzad restore /var/backups/stanzad/stanzad-2026-01-01.sqlite \
  --config /etc/stanzad/stanzad.toml
sudo -u stanzad stanzad restore /var/backups/stanzad/stanzad-2026-01-01.sqlite \
  --config /etc/stanzad/stanzad.toml --yes
sudo systemctl start stanzad
```

**FreeBSD (`rc.d`):**

```sh
# Online backup
su -m stanzad -c 'stanzad backup create --config /usr/local/etc/stanzad/stanzad.toml --output /var/backups/stanzad/stanzad-2026-01-01.sqlite'

# List local backups
su -m stanzad -c 'stanzad backup list --config /usr/local/etc/stanzad/stanzad.toml'

# Offline restore
service stanzad stop
su -m stanzad -c 'stanzad restore /var/backups/stanzad/stanzad-2026-01-01.sqlite --config /usr/local/etc/stanzad/stanzad.toml'
su -m stanzad -c 'stanzad restore /var/backups/stanzad/stanzad-2026-01-01.sqlite --config /usr/local/etc/stanzad/stanzad.toml --yes'
service stanzad start
```

Before replacing existing data, `stanzad restore --yes` performs the restore inside an isolated staging directory under `data_dir`, durably `fsync`s all staged files and directories, then atomically moves the previous `logs`, `state_machine/db`, `state_machine/snapshots`, and (if present from an unclean shutdown) `state_machine/lock` into `<data_dir>/pre_restore_<UTC>/` (`0700`) while preserving `state_machine/backups/`. `stanzad` never auto-deletes `pre_restore_*`.

#### Rolling Back to Pre-Restore State (`pre_restore_*`)

If you need to undo a restore and return to the exact state from before `stanzad restore --yes`:

1. Stop `stanzad` (`sudo systemctl stop stanzad` or `service stanzad stop`).
2. **Do NOT copy only `stanzad.db`:** hiqlite keeps SQLite (`state_machine/db`), Raft snapshots (`state_machine/snapshots`), and Raft WAL logs (`logs`) coupled together. Copying only `stanzad.db` without its matching `logs/` and `state_machine/snapshots/` will cause Raft log/snapshot mismatch or data loss on startup.
3. Replace **all** archived state (`logs`, `state_machine/db`, `state_machine/snapshots`, and `state_machine/lock` if present) from `<data_dir>/pre_restore_<UTC>/`, while keeping `<data_dir>/state_machine/backups/` intact (and ensuring any stale `state_machine/lock` is removed when `pre_restore_*` does not contain one; run as the `stanzad` service account):

```sh
# Example (Linux): replace DATA_DIR and PRE_DIR with your actual paths
DATA_DIR=/var/lib/stanzad
PRE_DIR="$DATA_DIR/pre_restore_20260101T120000Z"

sudo systemctl stop stanzad
sudo -u stanzad sh -c '
  rm -rf "$1/logs" "$1/state_machine/db" "$1/state_machine/snapshots" "$1/state_machine/lock" &&
  mv "$2/logs" "$1/logs" &&
  mv "$2/state_machine/db" "$1/state_machine/db" &&
  if [ -d "$2/state_machine/snapshots" ]; then mv "$2/state_machine/snapshots" "$1/state_machine/snapshots"; fi &&
  if [ -f "$2/state_machine/lock" ]; then mv "$2/state_machine/lock" "$1/state_machine/lock"; fi
' _ "$DATA_DIR" "$PRE_DIR"
sudo systemctl start stanzad
```

4. Once verified, you may remove the now-empty `$PRE_DIR`.

#### Migrating to a New Host

1. Install `stanzad` on the new host and copy `/etc/stanzad/stanzad.toml` (mode `0640`), TLS certificates/keys, and the SQLite backup file (plus any separate object-storage data).
2. Ensure the parent directory of `storage.data_dir` (or `storage.data_dir` itself) is owned by the `stanzad` service account.
3. Run `stanzad restore <backup-file> --config <path> --yes` as the `stanzad` service account into the empty `data_dir` (no `--init-db` required).
4. Start `stanzad serve` (`systemctl start stanzad` / `service stanzad start`).

## License

Licensed under the BSD 2-Clause License. See [LICENSE](LICENSE).
