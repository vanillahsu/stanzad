## Purpose

Resolve all six Batch 1 critical security, data-loss, XML correctness, routing/eviction, and release panic-handling bugs identified by end-to-end review probes.

## ADDED Requirements

### Requirement: Loopback-only hiqlite listeners and secret validation
The `HiqliteStore` node configuration SHALL bind `listen_addr_raft` and `listen_addr_api` to loopback by default rather than `0.0.0.0`, requiring explicit opt-in for non-loopback exposure. `Config::validate()` SHALL reject placeholder secrets (such as `REPLACE_WITH_...`) and short secrets without echoing secret values in error messages.

#### Scenario: Placeholder and short secrets rejected safely
- **WHEN** `Config::validate()` checks `examples/stanzad.toml` or a config containing a short or placeholder secret
- **THEN** validation returns an error that omits the secret value

### Requirement: Offline message flush-before-delete and bulk backpressure
Offline messages SHALL be deleted from storage only after the server has written and flushed their batch to the client socket, and bulk reply queues (offline catch-up, MAM, MUC history) SHALL use a dedicated channel separate from live messages so healthy clients are never evicted during catch-up. Bytes already flushed into the OS TCP send buffer before an unacknowledged disconnect require XEP-0198 (`<a h="..."/>`) for guaranteed delivery.

#### Scenario: 600 offline messages delivered without loss
- **WHEN** 600 offline messages are stored for a user and the user connects and sends initial presence
- **THEN** all 600 messages are delivered in order with XEP-0203 `<delay>` stamps (XEP-0082 UTC) and removed only after flush acknowledgment

#### Scenario: Unflushed batches remain persisted on disconnect
- **WHEN** a client disconnects while offline catch-up is stalled on socket backpressure
- **THEN** unflushed offline batches remain persisted in FIFO order in the database

### Requirement: Sender-verified MUC leave
`MucManager::leave_room` SHALL remove a nickname only when the requesting `BareJid` owns that nickname.

#### Scenario: Unauthorized unavailable cannot evict another occupant
- **WHEN** `bob` sends `<presence type="unavailable"/>` addressed to `room/alice`
- **THEN** `alice` remains an occupant of the room

### Requirement: Namespace-preserving XML attribute serialization
Stream and standalone XML parsers (`session.rs`, `ws.rs`) and XML serializers SHALL preserve attribute namespaces (including `xml:lang` and prefixed custom namespaces) so forwarded stanzas remain well-formed XML without duplicate local attribute names.

#### Scenario: Prefixed and unprefixed attributes remain distinct
- **WHEN** a client sends `<foo xmlns='urn:t' xmlns:p='urn:p' p:x='1' x='2'/>`
- **THEN** the forwarded XML keeps distinct attributes with valid namespace prefixes

### Requirement: Collision-free routing, sticky eviction, and bounded writes
`Router` SHALL evict the previous session when registering a duplicate `FullJid`, use `Notify::notify_one()` so eviction signals are retained when a session is busy, and bound socket write duration in both `session.rs` and `ws.rs` so a stalled peer whose kernel buffer is full is released promptly.

#### Scenario: Eviction while busy and duplicate full JID reconnect
- **WHEN** a session is evicted while handling another task or a client reconnects with the same full JID
- **THEN** the old session exits and new messages route to the new session

### Requirement: Release-safe consensus panic detection
The panic hook in `shutdown.rs` SHALL detect panics originating in `hiqlite` or `openraft` using `PanicHookInfo::location().file()` (in addition to backtrace fallback) so release builds without debug symbols still flush logs and exit with status `1`.

#### Scenario: Release build detects consensus crate panic location
- **WHEN** a panic occurs in a file path belonging to `hiqlite` or `openraft` in a release build
- **THEN** `is_fatal_consensus_panic_info` returns `true`
