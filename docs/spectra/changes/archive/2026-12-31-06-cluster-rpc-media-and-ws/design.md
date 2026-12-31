## Context

多節點 `stanzad` 透過 `hiqlite` 共享持久化狀態，但前端 L4（ALPN `xmpp-client`）或 DNS SRV 只會把 TCP 長連線均勻分散至各節點，因此節點間需要極輕量的內部轉發通道；同時檔案傳輸與休眠推播必須將大二進位流與第三方呼叫隔離在 XML 核心之外。

## Goals / Non-Goals

**Goals:**

- 透過節點間 mTLS 通道完成跨節點即時 Stanza 轉發，嚴格維持 Session/Presence 不進 Raft。
- 以預簽章 URL 讓 XEP-0363 大檔直傳 S3 / SeaweedFS。
- 支援 XEP-0357 隱私保護推播喚醒與 RFC 7395 WebSocket C2S 接入。

**Non-Goals:**

- 不讓前端 L7 LB 解析 XML Stanza。
- 不讓 `stanzad` 代理或落地圖片／語音／影片檔案內容。
- 不在 XEP-0357 push payload 中攜帶明文聊天內容。

## Decisions

### Inter-Node mTLS Stanza Forwarding

各節點啟動輕量 mTLS RPC server（統一 `aws-lc-rs` + `rustls`），以記憶體路由表或輕量廣播／位置快取將遠端 `BareJid` 的 Stanza 轉發至目標節點；通道具備有界佇列、逾時與自動重連，確保單一節點失聯不拖垮本地路由。

### Presigned Object Storage Upload for XEP-0363

XEP-0363 IQ 僅驗證帳號配額、MIME 白名單與檔案大小上限，隨即簽發短效期 S3 / SeaweedFS 預簽章 `PUT` 與 `GET` URL。

### Privacy-Preserving Push Notifications (XEP-0357)

客戶端註冊 push service JID / node / options；當目標無活躍連線且收到新訊息（落盤離線／MAM）後，以非同步有界佇列觸發最小化 push 通知（僅含計數／喚醒訊號，不含明文訊息）。

### RFC 7395 WebSocket Transport Adapter

在 `/xmpp-websocket` 以 `xmpp` subprotocol 承載 framing，轉接既有的 `xml::reader` / `xml::writer` 與 C2S `session` 狀態機，並同樣遵守 64 KiB stanza 上限與 `PROXY protocol v2` 來源 IP 傳遞。

## Implementation Contract

- **In scope**：`cluster/rpc.rs`、`handlers/http_upload.rs`、`handlers/push.rs`、`ws.rs`。
- **Out of scope**：S2S 聯邦、MUC 跨節點狀態機、S3 server 本體部署、前端 HAProxy 設定檔。
- **Observable contract**：
  - 雙節點測試中，連在 Node 1 的 `alice` 傳訊息可毫秒級抵達連在 Node 2 的 `bob`。
  - XEP-0363 超過大小上限回 `<not-acceptable/>`，合法請求回傳含 `put`/`get` URL 的 `<slot/>`。
  - 離線訊息落盤後觸發 XEP-0357 通知且不包含訊息本文。
  - WebSocket 客戶端完成 `xmpp` subprotocol 握手後可執行完整 C2S 登入流程。

## Risks / Trade-offs

- [跨節點網路瞬斷可能造成短暫訊息無法直達] → 轉發失敗時退回 `hiqlite` 離線訊息 / MAM，確保不丟訊息。

## Migration Plan

純新增功能模組，預設透過設定檔按需啟用（單機模式可不開啟 `cluster` / `upload` / `push` / `ws`）。

## Open Questions

- 無。
