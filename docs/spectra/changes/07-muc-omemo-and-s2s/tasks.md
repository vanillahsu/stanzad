## 1. MUC 與 PEP/OMEMO

- [x] 1.1 新增 `migrations/3_muc_pep.sql` 並實作 `crates/stanzad/src/handlers/muc.rs`，落實 **MUC Rooms Persisted in Hiqlite with In-Memory Occupants** 與 **Multi-User Chat room lifecycle and permissions**；驗證：測試涵蓋建立房間、廣播、歷史重播與 outcast 回 `<forbidden/>`。
- [x] 1.2 [after: 1.1] 實作 `crates/stanzad/src/handlers/pep.rs`，落實 **PEP Storage for OMEMO Key Bundles** 與 **PEP storage for OMEMO key bundles**；驗證：測試涵蓋發布與讀取 OMEMO device list / bundle 及更新通知。

## 2. S2S 聯邦與 XEP-0215

- [x] 2.1 實作 `crates/stanzad/src/s2s.rs`（`hickory-resolver` SRV、嚴格 TLS 驗證、SASL `EXTERNAL`、拒舊版 dialback），落實 **Strict TLS S2S Federation Without Legacy Dialback** 與 **Strict-TLS S2S federation without dialback**；驗證：測試驗證合法憑證通過、錯誤網域憑證遭拒且無 dialback fallback。
- [x] 2.2 實作 `crates/stanzad/src/handlers/extdisco.rs`（XEP-0215 短效期 HMAC TURN 憑證、`Zeroizing` secret），落實 **XEP-0215 Time-Limited TURN Credentials** 與 **XEP-0215 external service discovery**；驗證：單元測試驗證回傳 username 含到期時間且 HMAC 可驗證。
