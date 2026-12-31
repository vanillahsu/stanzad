## Context

本變更是 Phase 1 MVP 的收斂點。完成後，`stanzad` 即具備單機或單節點 `hiqlite` 模式下完整可用於行動端 XMPP App 的 C2S 服務能力。

## Goals / Non-Goals

**Goals:**

- 支援 Direct TLS（5223，ALPN `xmpp-client`）與 STARTTLS（5222），且支援選配 `PROXY protocol v2` 保留真實客戶端 IP。
- 以型別安全狀態機確保未認證連線絕不可能繞過 TLS/SASL/Bind 存取 `Router`。
- 以有界 channel 與短鎖設計防範慢速連線 OOM 與跨 `.await` 持鎖死結。
- 通過自動化端到端 C2S 整合測試與 Monal / Conversations 實機驗收。

**Non-Goals:**

- 不實作 XEP-0198（Stream Management）、XEP-0352（CSI）、XEP-0280（Carbons）、XEP-0313（MAM）（屬於 `05-mobile-resilience-and-mam`）。
- 不實作跨節點 Stanza 轉發、XEP-0363（S3 上傳）、WebSocket（屬於 `06-cluster-rpc-media-and-ws`）。
- 不實作 MUC、OMEMO PEP、S2S 聯邦（屬於 `07-muc-omemo-and-s2s`）。

## Decisions

### Unified aws-lc-rs TLS and Optional PROXY Protocol v2

所有 TLS listener 皆透過顯式 `rustls::ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())` 建立，開啟 `prefer-post-quantum` 與 `tls12`，Direct TLS 5223 宣告 ALPN `xmpp-client`。`proxy_proto.rs` 僅在設定檔顯式啟用且 peer IP 命中可信代理 CIDR 白名單時解析 v2 header，避免任意客戶端偽造來源 IP。

### Typestate C2S Session State Machine

C2S 連線依序經過 `Open → TlsEstablished → Authenticated → Bound(Active)` 狀態。在 `TlsEstablished` 之前禁止廣告與接受 SASL；在 `Authenticated` 之前禁止 Resource Bind；只有進入 `Active` 才取得 `Router` 註冊與送出 Stanza 的 handle。解析遇到 `XmlError::PolicyViolation` 時回送 `<policy-violation/>` 並關閉串流。

### Bounded In-Memory Router Without Locks Across Await

`Router` 使用 `parking_lot::RwLock<HashMap<BareJid, SmallVec<[SessionHandle; 4]>>>` 管理線上 session，每個 session 綁定容量 `256` 的有界 `mpsc::Sender<OutboundStanza>`。發送前僅持讀鎖 clone 目標 `Sender` 並立刻釋放鎖，隨後非阻塞 `try_send`（滿載則標記斷線防慢客戶端拖垮記憶體）。

### Core IQ, Presence, and Offline Message Handlers

`iq.rs` 實作 `disco#info`（XEP-0030，宣告 server identity 與支援的 namespace）、`ping`（XEP-0199）、`roster`（RFC 6121 get/set/push）。`presence.rs` 實作上線廣播、離線廣播與 `subscribe` / `subscribed` / `unsubscribe` 基礎訂閱流。`message.rs` 優先路由至所有在線目標 session；若對方完全離線則呼叫 `Store::enqueue_offline`，並於對方首次送出 initial presence 時原子取出補收。

### Graceful Stream Shutdown Broadcast

向 `shutdown.rs` 註冊 drain hook：收到 `SIGTERM` 時對所有在線 session 廣播 `</stream:stream>`，等待 drain deadline 讓寫入 task 完成 flush，再關閉 `HiqliteStore`。

## Implementation Contract

- **In scope**：`tls.rs`、`proxy_proto.rs`、`session.rs`、`router.rs`、`handlers/{mod,iq,presence,message}.rs`、CLI `server` 串接、E2E C2S 整合測試。
- **Out of scope**：XEP-0198/0352/0280/0313/0388/0484、跨節點轉發、WebSocket、S3、MUC、OMEMO、S2S、Luau。
- **Observable contract**：
  - 未升級 TLS 的 5222 連線送出 SASL `<auth>` 被拒絕。
  - 合法客戶端可經 5222 STARTTLS 或 5223 Direct TLS 完成 `SCRAM-SHA-256` 與 Resource Bind。
  - `alice` 與 `bob` 加好友後互看上下線、即時互傳文字訊息；`bob` 離線期間的訊息在重連並送出 initial presence 後自動補收。
  - 對 `stanzad server` 送 `SIGTERM`，在線連線收到 `</stream:stream>` 且程序以 exit code `0` 乾淨結束。
  - 未授權來源 IP 送出的 PROXY protocol v2 header 被忽略或拒絕。

## Risks / Trade-offs

- [部分客戶端要求特定 `disco#info` feature 或 `roster` version 屬性才能順利完成登入] → 在 owner 實機驗收（Monal / Conversations）時確認握手流程，必要時於小修補完善 namespace 清單。
- [單一 `BareJid` 同時登入超過 4 台裝置] → `SmallVec<[SessionHandle; 4]>` 自動 spill 至 heap，不限制裝置數量。

## Migration Plan

Phase 1 MVP 首次可執行版本，直接搭配 `stanzad user add` 建立測試帳號即可啟動驗證。

## Open Questions

- 無。
