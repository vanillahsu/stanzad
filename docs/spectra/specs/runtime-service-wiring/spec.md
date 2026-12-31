# runtime-service-wiring Specification

## Purpose

Wire all implemented Phase 2 and Phase 3 protocol modules, dispatchers, and optional listeners into the live `stanzad server` runtime path through a unified `RuntimeServices` context.

## Requirements

### Requirement: Unified RuntimeServices dispatch context
The server SHALL hold active optional subsystems (`SmRegistry`, `MamBatcher`, `PushDispatcher`, `ClusterForwarder`, `HttpUpload`, `MucManager`, `TurnConfig`, `AuthProvider`, `EmforHealthReader`) in a shared `RuntimeServices` context passed to session and stanza handlers without mutable global state.

#### Scenario: Disabled optional subsystems impose no side effects
- **WHEN** optional subsystems are disabled in configuration
- **THEN** core C2S login, roster, presence, and 1-on-1 message flows operate identically without invoking disabled modules


<!-- @trace
source: 10-runtime-wiring-full
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/muc.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/presence.rs
  - crates/stanzad/src/handlers/push.rs
  - crates/stanzad/src/config.rs
  - README.md
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/message.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->

---
### Requirement: Live SM and CSI session integration
The C2S session engine SHALL handle XEP-0198 `<enable>`, `<r>`, `<a>`, `<resume>` and XEP-0352 `<active>`, `<inactive>` directly inside the live session loop when enabled.

#### Scenario: Live session enables stream management and acknowledges stanzas
- **WHEN** a bound client sends `<enable xmlns='urn:xmpp:sm:3' resume='true'/>` followed by `<r xmlns='urn:xmpp:sm:3'/>`
- **THEN** the server responds with `<enabled .../>` and an `<a h='...'/>` acknowledgment


<!-- @trace
source: 10-runtime-wiring-full
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/muc.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/presence.rs
  - crates/stanzad/src/handlers/push.rs
  - crates/stanzad/src/config.rs
  - README.md
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/message.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->

---
### Requirement: Full IQ and Message stanza dispatch
The IQ and message handlers SHALL dispatch `carbons` (XEP-0280), `mam` (XEP-0313), `http_upload` (XEP-0363), `push` (XEP-0357), `muc` (XEP-0045), `pep` (XEP-0384), and `extdisco` (XEP-0215) to their respective handlers when enabled.

#### Scenario: End-to-end IQ dispatch reaches module handlers
- **WHEN** an active client sends `extdisco` services, `carbons` enable, `mam` query, or `http_upload` slot IQ requests against a server with those features enabled
- **THEN** each request returns the corresponding protocol result stanza


<!-- @trace
source: 10-runtime-wiring-full
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/muc.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/presence.rs
  - crates/stanzad/src/handlers/push.rs
  - crates/stanzad/src/config.rs
  - README.md
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/message.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->

---
### Requirement: Cluster forwarding fallback on local miss
When routing a message with no local recipient session and `ClusterForwarder` is configured, the router SHALL attempt inter-node forwarding before falling back to offline storage and push notification dispatch.

#### Scenario: Unreachable remote peer falls back to offline queue
- **WHEN** no local session exists for a recipient and cluster forwarding returns `0`
- **THEN** the message is persisted to offline storage for catch-up


<!-- @trace
source: 10-runtime-wiring-full
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/muc.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/presence.rs
  - crates/stanzad/src/handlers/push.rs
  - crates/stanzad/src/config.rs
  - README.md
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/message.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->

---
### Requirement: Optional listener lifecycle in server subcommand
The `server` subcommand SHALL conditionally bind configured WebSocket, Cluster mTLS RPC, and S2S listeners, and drain all optional listeners and background batchers before closing `HiqliteStore`.

#### Scenario: Server drains optional dispatchers cleanly on shutdown
- **WHEN** shutdown is triggered while WebSocket and `MamBatcher` are active
- **THEN** background tasks terminate cleanly before `HiqliteStore` shuts down

<!-- @trace
source: 10-runtime-wiring-full
updated: 2026-12-31
code:
  - crates/stanzad/src/handlers/muc.rs
  - .github/workflows/ci.yml
  - crates/stanzad/src/handlers/presence.rs
  - crates/stanzad/src/handlers/push.rs
  - crates/stanzad/src/config.rs
  - README.md
  - crates/stanzad/src/cli.rs
  - crates/stanzad/src/handlers/message.rs
tests:
  - crates/stanzad/tests/runtime_wiring_integration.rs
-->