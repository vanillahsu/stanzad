# Batch 2 Stage B Specification

## ADDED Requirements

### Requirement: Fair interactive query priority during offline backlog catch-up
During SM offline backlog catch-up, synchronous replies to the client's own stanzas SHALL interleave with `backlog_queue` strictly after `<enabled/>`, `<resumed/>`, and startup replay, SHALL count toward SM `unacked` count and byte limits, and SHALL enforce a bounded interleaving ratio (at most 4 interactive replies per 1 backlog item when both are ready) so heavy query bursts cannot starve offline delivery.

#### Scenario: Roster IQ answered promptly without starving offline backlog
- **WHEN** a client sends roster or MAM queries while draining a large offline backlog
- **THEN** IQ results arrive well before the first 1024-message page finishes, respect SM limits, and do not starve offline messages

### Requirement: Non-SM paged offline catch-up with flush-before-delete and SM handoff
When SM is not enabled, initial `<presence/>` offline catch-up SHALL page via `list_offline_page`, SHALL delete each batch only after socket write+flush succeeds (preserving unsent messages on mid-catch-up disconnect), SHALL defer live messages strictly after offline backlog, and SHALL hand off the remaining cursor cleanly if `<enable/>` arrives mid-catch-up.

#### Scenario: Non-SM disconnect midway and mid-catch-up SM enable
- **WHEN** a non-SM client disconnects mid-catch-up or sends `<enable/>` mid-catch-up
- **THEN** unsent messages remain in the database on disconnect, and mid-catch-up `<enable/>` continues draining remaining pages without loss or duplication

### Requirement: Enumeration-resistant SCRAM and atomic bounded two-tier login rate limiting
Nonexistent accounts SHALL receive a full SCRAM challenge using a persistent HMAC-derived dummy salt and matching iteration count; database read errors SHALL return `temporary-auth-failure` without incrementing failure counters. Both TCP (PROXY v2 trusted_proxies only) and WebSocket (real peer IP, never `0.0.0.0:0`) SHALL atomically reserve/increment per-IP (`/64` for IPv6) and per-`(IP, account)` buckets before verifying credentials, resetting only `(IP, account)` on success, never locking accounts globally, never evicting active rate-limited records when the table is full, returning `temporary-auth-failure` and closing on limit, and logging/counting without secrets.

#### Scenario: Concurrent brute-force cannot exceed cap or evict blocked IP
- **WHEN** concurrent failed logins exceed the limit or an attacker floods random IPs
- **THEN** concurrent requests never bypass the limit, blocked records are never evicted, another IP can still log in, and DB errors do not consume quota

### Requirement: XEP-0363 compliant HTTP Upload signing, SVG exclusion, and A+B GET URLs
HTTP Upload PUT URLs SHALL sign `content-length` and `content-type` (defaulting omitted `content-type` to `application/octet-stream`) WITHOUT emitting `<header name="Content-Type">` in `<put>`. `image/svg+xml` SHALL be rejected by default even when `image/` is allowed. Configuration SHALL support `put_url_ttl_secs` (default 300), `get_url_ttl_secs` (default 604800, max 604800), optional `public_get_base_url`, and backwards compatibility for `url_ttl_secs`.

#### Scenario: Upload slot omits Content-Type header element, rejects SVG by default, and supports A+B GET URLs
- **WHEN** a client requests upload slots for PNG, SVG, or omitted content-type
- **THEN** PUT omits `<header name="Content-Type">`, signs size and MIME, rejects SVG by default, and emits signed 7-day or public GET URLs per config

### Requirement: Offline recipient validation, quotas, MAM ordering, and leader-only batched cleanup
Before enqueuing a new inbound offline message: non-local domains without S2S SHALL return `remote-server-not-found` (`type="cancel"`); nonexistent local accounts and full offline queues (default 2000) SHALL both return `service-unavailable` (`type="cancel"`, original `id`, `from=target`) without storing, without writing recipient MAM, and without pushing (receipts, markers, and errors skip error replies). Already-accepted SM/drain/abort_failed_bind persists SHALL bypass quota. MAM defaults to unlimited; MUC history defaults to 500 (evicting oldest); TTLs default to disabled. Cleanup runs only on the Raft leader in 256-row batches with yields and Rust-computed cutoff parameters.

#### Scenario: Nonexistent local user, remote domain, and full offline queue
- **WHEN** messages are sent to a remote domain without S2S, a nonexistent local user, or a user at the 2000-message offline quota
- **THEN** remote returns `remote-server-not-found`, nonexistent and full-queue both return `service-unavailable` (`type="cancel"`) with no offline row, no recipient MAM entry, and no push, while SM hibernation persistence still succeeds above quota
