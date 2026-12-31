## 1. Stream Management、CSI 與 Carbons

- [x] 1.1 實作 `crates/stanzad/src/handlers/sm.rs`（純記憶體有界佇列、`<enable>`/`<r>`/`<a>`/`<resume>`、TTL），落實 **In-Memory Bounded Stream Management Queue** 與 **In-memory Stream Management with resumption**；驗證：整合測試驗證斷線重連後僅重播未確認訊息且超時回 `<failed/>`。
- [x] 1.2 [after: 1.1] 實作 `crates/stanzad/src/handlers/csi.rs` 與 `carbons.rs`，落實 **CSI Coalescing and Message Carbons Fan-Out**、**Client State Indication throttling** 與 **Message Carbons multi-device sync**；驗證：測試驗證 `inactive` 暫緩 presence、`active` 恢復，以及雙裝置收到 `<sent>`/`<received>` carbon。

## 2. MAM 歸檔與 RSM 分頁

- [x] 2.1 新增 `migrations/2_mam.sql`（複合索引、無 SQL 時間函式）並擴充 `store/`（`MemoryStore` + `HiqliteStore` 批次寫入）與 `handlers/mam.rs`，落實 **Batched MAM Archive with Composite Indexes** 與 **Message Archive Management with RSM pagination**；驗證：測試涵蓋 `with`、`start`、`end` 與 `max=2` RSM 翻頁完整性。

## 3. SASL2 與 FAST

- [x] 3.1 [after: 1.1] 實作 `crates/stanzad/src/sasl2.rs`（XEP-0388 inline bind/resume + XEP-0484 雜湊 token + constant-time 驗證），落實 **SASL2 and FAST Reconnection Tokens** 與 **SASL2 and FAST rapid reconnection**；驗證：測試涵蓋有效 token 認證成功、過期與撤銷 token 拒絕。
