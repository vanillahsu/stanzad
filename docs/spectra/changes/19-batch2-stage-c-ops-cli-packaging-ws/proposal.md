## Why

Completing Batch 2 Stage C hardens day-2 operations, CLI ergonomics, Kubernetes/systemd liveness vs readiness probing, lossless config editing, Linux packaging, and WebSocket RFC 7395 / RFC 6455 compliance before production deployment.

## What Changes

- **B.1 (`serve` CLI)**: Make `stanzad serve [--config <path>]` the canonical daemon subcommand; retain `server` as a backwards-compatible alias with identical behavior. Bare `stanzad` prints usage and exits non-zero.
- **B.2 (`/healthz` & `/readyz` DB check)**: Expose `/healthz` (always `200 OK` while alive, independent of DB; `/livez` retained). Upgrade `/readyz` to return `503 Service Unavailable` during shutdown drain or when a timeout-bounded, TTL-cached DB health check fails/times out.
- **B.3 (Lossless `config set`)**: Preserve trailing inline comments, CRLF/LF line endings, UTF-8 BOM, file UID/GID ownership, and file permissions (`mode`). Unchanged read/write is byte-for-byte identical. Detect concurrent external modification before atomic replace and abort without changing ownership if `chown` fails.
- **B.4 (Packaging & docs)**: Update `packages/systemd/stanzad.service` (`stanzad serve`, `RuntimeDirectoryMode=0700`, `TimeoutStopSec` > `drain_timeout_ms`), `packages/rpm/stanzad.spec` (`%config(noreplace)`, matching dir ownership/perms, keeping user `BSD-2-Clause` license), and `README.md` (keeping user `BSD-2-Clause` license).
- **B.5 (WebSocket RFC 7395 & RFC 6455 compliance)**: Comprehensive integration tests and fixes covering fragmented frames (incl. split UTF-8), interleaved control frames, unmasked client frames (must reject), oversized frames, invalid UTF-8, close handshake, wrong path (404), and missing/wrong `Sec-WebSocket-Protocol: xmpp` (400/reject).

## Capabilities

### New Capabilities

- `stage-c-ops-cli-packaging-ws`: Canonical `serve` CLI, DB-aware `/readyz` & `/healthz` probes, lossless ownership-preserving `config set`, hardened systemd/RPM packaging, and RFC 7395/6455 WebSocket compliance.

### Modified Capabilities

None.

## Impact

- Modified files: `crates/stanzad/src/cli.rs`, `crates/stanzad/src/metrics.rs`, `crates/stanzad/src/config_edit.rs`, `crates/stanzad/src/ws.rs` (if gaps found), `packages/systemd/stanzad.service`, `packages/rpm/stanzad.spec`, `README.md`.
- New test files: `crates/stanzad/tests/ws_rfc_integration.rs` (and config_edit / probe tests).
