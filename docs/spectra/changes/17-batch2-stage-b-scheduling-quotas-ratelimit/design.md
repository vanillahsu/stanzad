# Design: Batch 2 Stage B — Scheduling, Quotas, HTTP Upload & Auth Rate Limiting

## 1. Interactive Query Priority & Fair Interleaving (`session.rs`)
- In `writer_task`, allow synchronous client-initiated replies from `sm_out_rx` (such as `<iq>` results/errors, `<a/>`, `<r/>`) to interleave with `backlog_queue`, **strictly after** `<enabled/>`, `<resumed/>`, and startup replay have been written (`!enable_pending` and Phase 1 complete).
- Every stanza emitted from `sm_out_rx` goes through the exact same SM `unacked` count and byte-limit checks (`max_unacked`, `max_unacked_bytes`) — priority never bypasses SM window limits.
- **Fair interleaving ratio (anti-starvation)**: Track `consecutive_interactive: usize` in `writer_task`. When both `sm_out_rx` and `backlog_queue` have ready items, emit at most `4` interactive replies before forcing `1` item from `backlog_queue` (resetting the counter whenever a backlog item is emitted), guaranteeing continuous MAM/IQ bursts cannot starve offline delivery.

## 2. Non-SM Paged Offline Catch-Up (`handlers/presence.rs`, `session.rs`)
- Replace unbounded `store.list_offline(&bare_jid)` in non-SM initial `<presence/>` catch-up with cursor-based `store.list_offline_page(&bare_jid, after_id, page_count, page_bytes)` driven by `session.rs`.
- Each batch is flushed and confirmed written to the socket (`FlushAck`) **before** calling `store.delete_offline_ids`; if the connection drops mid-catch-up, all unsent messages remain in the database.
- Live messages arriving on `rx` while non-SM catch-up is still active are drained into `deferred_live_queue` (bounded by `max_unacked_bytes`, disconnecting to persist on overflow) and delivered strictly **after** the offline cursor reaches EOF.
- **Fair 4:1 query interleaving & shutdown responsiveness**: Non-SM catch-up applies the same `4:1` fair interleaving (`MAX_INTERACTIVE_BURST = 4`) for interactive query replies (`bulk_rx`/`active_bulk`), while also servicing `close_rx` and WebSocket `pong_rx` immediately so queries and shutdown never wait behind large offline backlogs.
- **Mid-catch-up `<enable/>` handoff**: If the client sends `<enable xmlns="urn:xmpp:sm:3"/>` while non-SM catch-up is still in progress, the shared `offline_cursor_shared` (holding the last deleted/flushed `after_id`) is seamlessly handed off to SM lazy paging (deduplicated against already-sent IDs), ensuring zero loss and zero duplicates.

## 3. Account Enumeration Defense & Two-Tier Login Rate Limiting (`sasl.rs`, `session.rs`, `ws.rs`, `cli.rs`, `config.rs`)
- **Persistent dummy salt & enumeration resistance**:
  - Derive a deterministic dummy salt for nonexistent accounts using `HMAC-SHA256(dummy_salt_key, bare_jid)` where `dummy_salt_key` is derived from a persistent server secret (`storage.secret_api` / configured key so restarts preserve the exact same salt per JID).
  - Use the exact same PBKDF2 iteration count (`DEFAULT_SCRAM_ITERATIONS = 600_000`, matching `cli.rs` account creation) and run the full SCRAM challenge/response exchange before returning `not-authorized`.
  - If `store.get_account` returns a database `Err(_)`, reply `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><temporary-auth-failure/></failure>` and **do NOT** count it toward login failure limits.
- **Real peer IP & PROXY protocol**:
  - Pass the real TCP `SocketAddr` into `handle_ws_connection` (replacing `0.0.0.0:0`).
  - For both TCP and WebSocket, honor PROXY protocol v2 client IP **only** when the TCP peer is in `trusted_proxies`.
  - **Reverse proxy note**: `stanzad` only accepts client IP forwarding via PROXY protocol v2 from `trusted_proxies` (not `X-Forwarded-For`); deployments behind an HTTP reverse proxy without PROXY protocol will see all WebSocket users share the proxy's IP quota (documented in `examples/stanzad.toml`).
- **Two-tier `AuthRateLimiter`** (`[auth.rate_limit]` config, all limits configurable):
  - Key normalization: call `IpAddr::to_canonical()` first (so IPv4-mapped IPv6 `::ffff:a.b.c.d` uses distinct IPv4 `/32` buckets instead of colliding on `/64`), then IPv4 `/32` and native IPv6 `/64`. `TrustedProxies::is_trusted` also checks `ip.to_canonical()`.
  - Tier 1: per-IP window (`ip_max_failures = 20`, `ip_window_secs = 60`).
  - Tier 2: per-`(IP, bare_jid)` window (`pair_max_failures = 5`, `pair_window_secs = 300`).
  - **Separate `failures` vs `in_flight` & RAII `RateLimitGuard`**:
    - Each bucket tracks `failures: u32` and `in_flight: u32` separately.
    - When `failures >= max`, reject immediately with `temporary-auth-failure`.
    - When `failures < max` but `failures + in_flight >= max`, wait (outside the mutex, bounded by `MAX_WAITERS_PER_IP = 256` and `DEFAULT_WAIT_TIMEOUT = 10s`) until an in-flight handshake settles and notifies waiters; only return `temporary-auth-failure` if the wait times out or `failures` reaches `max`.
    - `RateLimitGuard` uses RAII `Drop` to guarantee every reservation settles **exactly once**:
      - `record_success()`: decrements `in_flight` on both buckets, resets `(IP, account)` `failures = 0` (removing the entry only when `in_flight == 0` so concurrent logins on the same account stay tracked), and wakes waiters.
      - `refund_transient_error()`: decrements `in_flight` only (no failure added) and wakes waiters.
      - `record_failure()` / `Drop` (wrong password, disconnect after `<challenge>`, timeout, task cancellation, panic): decrements `in_flight`, increments `failures` (rolling over expired windows if needed), and wakes waiters.
  - **Anti-eviction bounded table** (`max_entries = 65_536`): when full, first prune expired entries where `in_flight == 0`; if still full, evict ONLY entries with `in_flight == 0 && failures < max` (oldest first) and **never evict an actively rate-limited or in-flight entry**; if all entries are protected, reject new unknown IPs (`TableFull`). An attacker flooding random IPs cannot evict their own blocked record.
  - **Rate-limited response & metrics**: reply `<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><temporary-auth-failure/></failure>` and close the stream cleanly. Log rate-limit events (`peer_ip`, `jid`, `tier`, **never** passwords/credentials) and increment `stanzad_auth_rate_limited_total` exported on `/metrics`.
  - **WebSocket PROXY protocol v2**: `ws::spawn_ws_listener` resolves PROXY protocol v2 via `proxy_proto::resolve_client_addr` (using the same `enabled`, `trusted_proxies`, and `header_timeout_ms` as TCP C2S) before the HTTP/1.1 WebSocket upgrade.

## 4. HTTP Upload Signing, SVG Exclusion & Download URLs (`handlers/http_upload.rs`, `config.rs`)
- **Signed size & MIME without extra `<header>`**:
  - Sign `content-length` and `content-type` in SigV4 `SignedHeaders` and `CanonicalHeaders` of the PUT URL.
  - **Do NOT emit `<header name="Content-Type">` inside `<put>`** (per XEP-0363 §4, only `Authorization`, `Cookie`, and `Expires` are permitted in `<put>` headers; clients send `Content-Length` and `Content-Type` directly).
  - When a client omits `<content-type>` in the upload `<request>`, default to `"application/octet-stream"`, validate it against `allowed_mime_prefixes`, and sign `"application/octet-stream"`.
  - **SVG protection**: Even when `image/` is in `allowed_mime_prefixes`, reject `image/svg+xml` by default (XSS/script execution risk when served from public URLs) unless `"image/svg+xml"` is explicitly listed in `allowed_mime_prefixes`.
- **A + B Download URLs**:
  - `put_url_ttl_secs` (default `300`, max `604_800`), `get_url_ttl_secs` (default `604_800`, max `604_800` per SigV4 7-day limit).
  - Optional `public_get_base_url: Option<String>`: when set, `<get url="..."/>` uses `{public_get_base_url}/{object_key}` (unsigned; security relies on the 128-bit random capability prefix in `object_key`); `<put>` remains SigV4-signed with `put_url_ttl_secs`.
  - Legacy `url_ttl_secs: Option<u64>`: accepted for backwards compatibility; when set and `put_url_ttl_secs` is not explicitly overridden, maps to `put_url_ttl_secs` with a deprecation warning.
- **Documented trade-offs**: Signed GET URLs expire after at most 7 days; public GET URLs can be downloaded by anyone holding the link (object keys must remain unguessable, and bucket lifecycle rules should manage long-term retention).

## 5. Offline Recipient Verification, Quotas & Multi-Node Batched Cleanup (`handlers/message.rs`, `store/{mod,memory,hiqlite}.rs`, `config.rs`, `cli.rs`)
- **Offline recipient verification & MAM ordering**:
  - Fast path for online recipients is untouched (no extra DB query when delivered live or buffered in hibernated SM).
  - Only when `delivered == 0` and the message is about to be stored offline:
    1. If `target_bare.domain() != ctx.domain` (and no S2S/cluster delivery): do **not** store, do **not** archive recipient MAM, do **not** push; return `<message type="error" id="..." from="{target}" to="{sender}"><error type="cancel"><remote-server-not-found xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>` (skipping error reply for receipts/markers/`type="error"`).
    2. If `target_bare` is local, check `store.get_account(&target_bare)`: if `None`, do **not** store, do **not** archive recipient MAM, do **not** push; return `service-unavailable` (`type="cancel"`, original `id`, `from=target`) — identical to quota-full so account existence is not leaked.
    3. If `offline_max_per_user > 0` and `store.count_offline(&target_bare) >= offline_max_per_user`: do **not** store, do **not** archive recipient MAM, do **not** push; return `service-unavailable` (`type="cancel"`, original `id`, `from=target`), skipping error reply for XEP-0184 receipts, XEP-0333 markers, and `type="error"`.
    4. If `store.get_account`, `store.count_offline`, or `store.enqueue_offline` returns a backend `Err(_)`: log the error, do **not** treat as nonexistent/full, do **not** archive recipient MAM, and return `<message type="error" id="..." from="{target}" to="{sender}"><error type="wait"><internal-server-error xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></message>` (when error bounce is allowed).
  - **MAM write ordering**: Archive the sender's `"out"` copy as usual, and archive the recipient's `"in"` copy **only after** delivery succeeds (live, hibernated, or offline enqueue accepted) so rejected messages never appear in the recipient's MAM archive.
  - **Already-accepted messages bypass quota**: SM hibernation persistence, `persist_unsent_frames`, and `abort_failed_bind` always write even if the account is at or above `offline_max_per_user`.
- **Quotas & defaults (`[storage.retention]`)**:
  - `offline_max_per_user = 2000` (`0` = unlimited), `offline_ttl_days = 0` (disabled).
  - `mam_max_per_user = 0` (unlimited by default; when `> 0`, `trim_mam_excess_all` trims oldest rows per user in bounded batches via `run_retention_cleanup_pass`), `mam_ttl_days = 0` (disabled).
  - `muc_history_max_per_room = 500` (`0` = no config cap; effective room cap is `min(room.max_history, muc_history_max_per_room)` when both are nonzero), `muc_history_ttl_days = 0` (disabled).
- **Batched deterministic cleanup & multi-node leader election**:
  - `store::spawn_retention_cleanup` runs periodically in `cli.rs` at `cleanup_interval_secs`, stops cleanly on shutdown, logs single-pass errors and retries on the next tick.
  - Background task runs only on the **Raft leader** (or node 1 in single-node mode; checked via `store.is_leader()`) so multi-node clusters never duplicate cleanup writes.
  - Deletes at most `256` rows per batch (`SELECT id ... LIMIT 256` then `DELETE WHERE id IN (...)`), calling `tokio::task::yield_now().await` between batches.
  - Cutoff timestamps are computed in Rust (`now_epoch_ms() - ttl_days * 86_400_000`) and passed as SQL parameters (`$1`); never uses `datetime('now')`.
  - Concurrent inbound sends may overshoot `offline_max_per_user` by at most the number of simultaneously in-flight sends to the same offline account (accepted bounded overshoot to avoid global serialization).
