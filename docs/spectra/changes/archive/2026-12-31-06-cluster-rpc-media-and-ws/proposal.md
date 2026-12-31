## Why

當 `stanzad` 以 3 節點 `hiqlite` 叢集部署時，連在 Node 1 的 Alice 必須能即時傳訊息給連在 Node 2 的 Bob（而前端 LB 不做 XML L7 拆包）；同時現代行動端還需要 **XEP-0363（S3/SeaweedFS 預簽章檔案直傳）**、**XEP-0357（Push Notifications 喚醒休眠 App）** 與 **WebSocket（RFC 7395）** 支援穿透嚴格企業防火牆。

## What Changes

- 實作 **跨節點 mTLS Stanza 轉發**（`cluster/rpc.rs`）：3 節點間建立輕量 mTLS 內部轉發通道，維持暫態 Session/Presence 在本機記憶體（不進 Raft），透過節點轉發完成跨機即時訊息與 presence 路由。
- 實作 **XEP-0363（HTTP File Upload）**：向 S3 / SeaweedFS 簽發有時效與大小上限的預簽章 PUT/GET URL，大檔絕不經過 XML 串流。
- 實作 **XEP-0357（Push Notifications）**：當用戶無在線活躍連線時，向客戶端註冊的 App Server 觸發最小化喚醒通知（不含明文訊息內容）。
- 實作 **WebSocket 傳輸（RFC 7395）**：支援 `/xmpp-websocket` 承載相同 C2S 狀態機，配合前端 HAProxy / NGINX `stream` 在 Port 443 依 ALPN 分流。

## Capabilities

### New Capabilities

- `cluster-rpc-and-edge-transport`: Inter-node mTLS stanza forwarding for multi-node deployments, XEP-0363 presigned S3/SeaweedFS upload slots, XEP-0357 privacy-preserving push notifications, and RFC 7395 WebSocket C2S transport.

### Modified Capabilities

None.

## Impact

- 依賴：`05-mobile-resilience-and-mam`。
- 新增檔案：`crates/stanzad/src/cluster/mod.rs`、`crates/stanzad/src/cluster/rpc.rs`、`crates/stanzad/src/handlers/http_upload.rs`、`crates/stanzad/src/handlers/push.rs`、`crates/stanzad/src/ws.rs`。
- 修改檔案：`crates/stanzad/src/router.rs`、`config.rs`、`tls.rs`、`session.rs`。
