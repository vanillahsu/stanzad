## Why

完成行動韌性與多節點叢集後，要成為完整替代 `Prosody` / `ejabberd` 的現代 XMPP Server，還需要 **XEP-0045（MUC 多人聊天室）**、**XEP-0384（OMEMO 端對端加密所需的 PEP 金鑰包儲存）**、**現代 S2S 聯邦**（只走 SRV + 嚴格 TLS，不背舊版 dialback 包袱）以及 **XEP-0215（External Service Discovery 下發 STUN/TURN 憑證）**。

## What Changes

- 新增 `migrations/3_muc_pep.sql`（MUC 房間設定／成員／角色權限與 PEP/OMEMO 金鑰包表，無 SQL 非決定性時間函式）。
- 實作 **XEP-0045（MUC）**：房間建立、進出、角色／affiliation 權限、訊息廣播與房間歷史重播。
- 實作 **XEP-0384 / PEP（XEP-0060 / XEP-0163）**：伺服器僅儲存並分發端對端加密的 OMEMO device list 與 pre-key bundle，絕不接觸明文金鑰。
- 實作 **S2S 聯邦**（`s2s.rs`）：使用 `hickory-resolver` 查詢 `_xmpps-server._tcp` / `_xmpp-server._tcp` SRV 記錄，並強制嚴格 TLS 憑證驗證與 SASL EXTERNAL（不實作舊版無驗證 dialback）。
- 實作 **XEP-0215**：下發短效期 HMAC TURN / STUN 外部服務憑證，預留未來與 `vstreamer` / WebRTC SFU 對接。

## Capabilities

### New Capabilities

- `muc-omemo-and-s2s`: Multi-User Chat rooms (XEP-0045), PEP storage for OMEMO key bundles (XEP-0384), modern SRV+strict-TLS S2S federation without legacy dialback, and STUN/TURN credential discovery (XEP-0215).

### Modified Capabilities

None.

## Impact

- 依賴：`06-cluster-rpc-media-and-ws`。
- 新增檔案：`migrations/3_muc_pep.sql`、`crates/stanzad/src/handlers/muc.rs`、`crates/stanzad/src/handlers/pep.rs`、`crates/stanzad/src/handlers/extdisco.rs`、`crates/stanzad/src/s2s.rs`。
- 新增依賴：`hickory-resolver`。
