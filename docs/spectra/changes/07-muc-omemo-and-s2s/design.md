## Context

本變更補齊 Phase 3 的完整 XMPP 生態能力。為遵守現代化與安全原則，S2S 明確拒絕舊版不安全 dialback，並沿用 `aws-lc-rs` + `rustls` 的嚴格憑證驗證。

## Goals / Non-Goals

**Goals:**

- 提供符合 XEP-0045 核心語意的 MUC 群組聊天室（含權限與歷史重播）。
- 提供 PEP 儲存與訂閱分發，完整支援客戶端進行 OMEMO（XEP-0384）端對端加密。
- 透過 `hickory-resolver` SRV + 嚴格 TLS 建立現代 S2S 聯邦。
- 提供 XEP-0215 下發 STUN/TURN 短效期憑證。

**Non-Goals:**

- 不實作舊版 DNS Dialback（XEP-0220）或無加密 S2S。
- 伺服器端不解密任何 OMEMO 訊息。
- 不在本變更內建 STUN/TURN server 本體。

## Decisions

### MUC Rooms Persisted in Hiqlite with In-Memory Occupants

房間設定、owner/admin/member/outcast affiliation 與近期訊息歷史存入 `migrations/3_muc_pep.sql`（`hiqlite`）；即時 occupant 列表與存在狀態維持於記憶體（並透過既有 `cluster/rpc` 跨節點廣播）。

### PEP Storage for OMEMO Key Bundles

以極簡 PEP（XEP-0163 子集）支援 `omemo` device list 與 bundle node 的 publish/retrieve/notify，確保僅通過授權與 access model 檢查的聯絡人能讀取金鑰包。

### Strict TLS S2S Federation Without Legacy Dialback

`s2s.rs` 以 `hickory-resolver` 優先查 `_xmpps-server._tcp`（Direct TLS 5270），退回 `_xmpp-server._tcp`（STARTTLS 5269），嚴格驗證對方憑證涵蓋目標網域，並以 SASL `EXTERNAL` 完成雙向驗證；憑證不符一律拒絕。

### XEP-0215 Time-Limited TURN Credentials

`extdisco.rs` 使用 `aws-lc-rs` HMAC-SHA1（相容 RFC 5766 / coturn TURN REST API 格式）簽發短效期暫時帳密，並以 `Zeroizing` 處理共享 secret。

## Implementation Contract

- **In scope**：`migrations/3_muc_pep.sql`、`handlers/muc.rs`、`handlers/pep.rs`、`handlers/extdisco.rs`、`s2s.rs`。
- **Out of scope**：XEP-0220 Dialback、內建 TURN server、S2S 明文連線。
- **Observable contract**：
  - MUC 房間支援建立、加入、發訊息廣播、權限拒絕（outcast 無法加入）與歷史重播。
  - 客戶端可發布並讀取 OMEMO device list / bundle，且聯絡人收到 PEP 變更通知。
  - 憑證無效或網域不符的 S2S 連線被拒絕，不降級為 dialback。
  - XEP-0215 回傳有效的 `host`、`port`、`username`（含到期時間戳）、`password`（HMAC 簽章）。

## Risks / Trade-offs

- [部分老舊 XMPP 網域仍只支援 dialback] → 本專案明確定位現代 XMPP，不為舊網域犧牲安全性，必要時於文件清楚列出限制。

## Migration Plan

新增 `migrations/3_muc_pep.sql`，與 Phase 1/2 schema 向前相容。

## Open Questions

- 無。
