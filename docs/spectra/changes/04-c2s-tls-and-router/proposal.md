## Why

前三項變更已完成骨架、安全協定核心與持久化層。本變更將它們串接成可實際運作的 **Phase 1 MVP**：讓 **Monal（iOS）** 或 **Conversations（Android）** 能透過 Direct TLS（5223）或 STARTTLS（5222）登入 `stanzad`、完成 SCRAM-SHA-256 與 Resource Bind、加好友、互看上下線、即時互傳文字訊息與離線補收，並在 `SIGTERM` 時收到 `</stream:stream>` 優雅離線。

## What Changes

- 實作 `tls.rs`：統一 `aws-lc-rs` + `rustls`（`prefer-post-quantum`、`tls12`），顯式 `builder_with_provider(...)`，支援 Direct TLS（5223，ALPN `xmpp-client`）與 STARTTLS（5222），並預留 `Live<ServerConfig>` 熱重載介面。
- 實作 `proxy_proto.rs`：選配解析 `PROXY protocol v2` header（可設定可信代理來源 IP 白名單），供 HAProxy / NGINX `stream` / Caddy L4 在 Port 443 依 ALPN 透傳並保留真實客戶端 IP。
- 實作 `session.rs`：型別安全 C2S 狀態機（`Open → TLS → SASL → Bind → Active`），未完成前置階段在型別層面無法取得 `Router` 寫入權限。
- 實作 `router.rs`：記憶體內 `BareJid → SmallVec<[SessionHandle; 4]>` 路由表，每連線持有獨立有界 `mpsc::Sender`（256 筆，滿載斷開慢連線防 OOM），查詢時短鎖 clone 後立即釋放，絕不跨 `.await` 持鎖。
- 實作 `handlers/`：`iq.rs`（`disco#info` XEP-0030、`ping` XEP-0199、`roster` RFC 6121）、`presence.rs`（基本上下線廣播與訂閱狀態機）、`message.rs`（1-on-1 路由與離線訊息落盤／補收）。
- 串接 `server` 子命令與兩階段優雅關機：廣播 `</stream:stream>` → drain → 關閉 `HiqliteStore` → `logging::flush()`。

## Capabilities

### New Capabilities

- `c2s-session-and-routing`: TLS/STARTTLS transport with optional PROXY protocol v2, typestate C2S session lifecycle, bounded in-memory stanza router, core IQ/Presence/Message handlers with offline queueing, and graceful stream shutdown.

### Modified Capabilities

None.

## Impact

- 依賴：`01-bootstrap-workspace`、`02-xml-jid-and-sasl`、`03-store-and-hiqlite`。
- 新增檔案：`crates/stanzad/src/tls.rs`、`crates/stanzad/src/proxy_proto.rs`、`crates/stanzad/src/session.rs`、`crates/stanzad/src/router.rs`、`crates/stanzad/src/handlers/mod.rs`、`crates/stanzad/src/handlers/iq.rs`、`crates/stanzad/src/handlers/presence.rs`、`crates/stanzad/src/handlers/message.rs`、以及端到端 C2S 整合測試。
- 修改檔案：`crates/stanzad/src/cli.rs`、`crates/stanzad/src/config.rs`（新增 TLS / listener / proxy whitelist 設定欄位）。
- 新增依賴：`rustls`、`tokio-rustls`、`smallvec`、`parking_lot`。
