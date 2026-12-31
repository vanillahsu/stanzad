## 1. TLS 與 PROXY Protocol v2

- [x] 1.1 實作 `crates/stanzad/src/tls.rs`（統一 `aws-lc-rs` + `rustls`、`prefer-post-quantum`、`tls12`、Direct TLS 5223 ALPN `xmpp-client`、STARTTLS 5222），落實 **Unified aws-lc-rs TLS and Optional PROXY Protocol v2**；驗證：單元/整合測試驗證 TLS 握手與 ALPN `xmpp-client` 協商。
- [x] 1.2 [after: 1.1] 實作 `crates/stanzad/src/proxy_proto.rs`（含可信代理 CIDR 白名單）並整合進 `tls.rs` 與 `config.rs`，落實 **TLS listeners with ALPN and optional PROXY protocol v2**；驗證：測試涵蓋可信來源解析真實 IP 與未授權來源拒絕。

## 2. Router 與 Core Handlers

- [x] 2.1 實作 `crates/stanzad/src/router.rs`（`BareJid -> SmallVec<[SessionHandle; 4]>`、有界 `mpsc` 容量 256、絕不跨 `.await` 持鎖、慢連線斷線），落實 **Bounded In-Memory Router Without Locks Across Await** 與 **Bounded in-memory stanza router**；驗證：測試驗證多裝置廣播與 queue 滿載時斷開慢連線而不阻塞發送端。
- [x] 2.2 [after: 2.1] 實作 `crates/stanzad/src/handlers/`（`iq.rs`：`disco#info`、`ping`、`roster`；`presence.rs`：上下線廣播與訂閱；`message.rs`：1-on-1 路由與離線補收），落實 **Core IQ, Presence, and Offline Message Handlers** 與 **Core IQ, Presence, and 1-on-1 Message handlers**；驗證：整合測試驗證 `ping`/`disco#info`、加好友上下線、即時互傳與離線補收。

## 3. C2S 狀態機、關機與 MVP 驗收

- [x] 3.1 [after: 1.2, 2.2] 實作 `crates/stanzad/src/session.rs`（`Open -> TlsEstablished -> Authenticated -> Bound` 型別狀態機、XML `PolicyViolation` 回送 `<policy-violation/>`），落實 **Typestate C2S Session State Machine** 與 **Typestate C2S session lifecycle**；驗證：測試驗證未升級 TLS 送 `<auth>` 被拒及超限 stanza 收到 `<policy-violation/>`。
- [x] 3.2 [after: 3.1] 串接 `cli.rs` `server` 子命令與 `shutdown.rs` drain hook（廣播 `</stream:stream>` → drain → 關 `HiqliteStore` → flush log），落實 **Graceful Stream Shutdown Broadcast** 與 **Graceful stream shutdown broadcast**；驗證：端到端 C2S 整合測試通過且送 `SIGTERM` 後連線收到 `</stream:stream>` 並以 `0` 結束。
- [x] 3.3 [after: 3.2] 執行完整 Quality Gate（`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test --locked`）；驗證：全部零警告通過。

## 4. 實機驗收

- [ ] 4.1 [after: 3.3] 使用者以 Monal（iOS）或 Conversations（Android）連線至測試環境（5223/5222），建立 `alice` 與 `bob` 帳號並互傳訊息與離線補收；驗證：兩端皆完成登入、好友狀態可見、訊息與離線補收正常。（待 owner 實機驗收）
