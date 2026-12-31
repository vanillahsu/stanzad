## 1. 跨節點 mTLS 轉發

- [x] 1.1 實作 `crates/stanzad/src/cluster/rpc.rs`（mTLS 節點通道、有界佇列、逾時退回離線）並串接 `router.rs`，落實 **Inter-Node mTLS Stanza Forwarding** 與 **Inter-node mTLS stanza forwarding**；驗證：雙節點本機整合測試驗證 Node 1 的 `alice` 傳訊息可送達 Node 2 的 `bob`。

## 2. XEP-0363 與 XEP-0357

- [x] 2.1 實作 `crates/stanzad/src/handlers/http_upload.rs`（S3/SeaweedFS 預簽章 PUT/GET URL 與大小限制），落實 **Presigned Object Storage Upload for XEP-0363** 與 **XEP-0363 presigned upload slots**；驗證：單元測試驗證合法請求產出有效簽章 URL、超限回 `<not-acceptable/>`。
- [x] 2.2 實作 `crates/stanzad/src/handlers/push.rs`（非同步有界佇列與不含本文的喚醒通知），落實 **Privacy-Preserving Push Notifications (XEP-0357)** 與 **XEP-0357 privacy-preserving push notifications**；驗證：測試驗證離線訊息觸發 push payload 且不含原文內容。

## 3. WebSocket 傳輸

- [x] 3.1 [after: 1.1] 實作 `crates/stanzad/src/ws.rs`（RFC 7395 `/xmpp-websocket`、`xmpp` subprotocol、複用 `xml` 與 C2S `session`），落實 **RFC 7395 WebSocket Transport Adapter** 與 **RFC 7395 WebSocket C2S transport**；驗證：整合測試驗證 WebSocket 連線完成 SASL + Bind 並可互傳訊息。
