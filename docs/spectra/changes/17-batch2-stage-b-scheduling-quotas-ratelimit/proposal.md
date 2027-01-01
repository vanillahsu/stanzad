# Proposal: Batch 2 Stage B — Scheduling, Quotas, HTTP Upload & Auth Rate Limiting

## Why

With Stage A interoperability and secret-safety complete, Stage B addresses operational resilience, fairness during backlog catch-up, storage growth bounds, HTTP Upload usability/security, and authentication brute-force protection:

1. Client `<iq>` queries during large offline backlog catch-up currently wait behind an entire 1024-message page.
2. Non-SM offline catch-up still loads all offline messages at once instead of paging via `list_offline_page`.
3. Account enumeration (missing account vs wrong password flow) and missing login failure rate limiting expose authentication to brute-force attacks; WebSocket passes `0.0.0.0:0` instead of real peer IP.
4. HTTP Upload signs neither file size nor MIME type, and its 300s GET URL TTL breaks downloads after 5 minutes.
5. Offline messages, MAM, and MUC history have no quotas or batched cleanup.

## What Changes

- Interleave client-initiated IQ/control replies ahead of or between small chunks of offline backlog in `session.rs`.
- Switch non-SM offline catch-up to bounded `list_offline_page` batching.
- Unify missing-account vs wrong-password SCRAM flows (dummy credential challenge + constant-time verification) and add bounded two-tier login failure rate limiting (per-IP `/64` for IPv6 + per-`(IP, account)`, never global account lock) with real peer IP propagation for both TCP (with `trusted_proxies` PROXY v2) and WebSocket.
- Bind `Content-Length` and `Content-Type` into HTTP Upload SigV4 PUT signatures; support both `put_url_ttl_secs` (default 300) / `get_url_ttl_secs` (default 604800, max 604800) and optional `public_get_base_url` with backwards compatibility for legacy `url_ttl_secs`.
- Add configurable storage quotas and batched deterministic cleanup (256 rows/batch with yield, Rust-computed `cutoff_ms` parameters, never `datetime('now')`): offline default cap 2000 (reject new inbound with `service-unavailable` for regular messages, never drop already-accepted SM/drain persists), MAM unlimited by default, MUC history default 500 (evict oldest), all TTLs disabled by default.

## Impact

- Affected files: `crates/stanzad/src/{config,session,ws,sasl,router,cli}.rs`, `crates/stanzad/src/handlers/{presence,message,http_upload,muc,mam}.rs`, `crates/stanzad/src/store/{mod,memory,hiqlite}.rs`, `examples/stanzad.toml`, and integration tests.
