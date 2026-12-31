## Context

Phase 1–3 的個別模組皆已完成並通過 `spectra-verify` 與 `spectra-review`，但 `server` 啟動流程目前僅掛載 Phase 1 C2S 核心。本變更透過統一的 `RuntimeServices` 結構以零全域可變狀態的方式，將所有已實作能力完整接進 `stanzad server` 與整合測試。

## Goals / Non-Goals

**Goals:**

- 在 `RuntimeServices` 中集中管理可選的 `SmRegistry`、`MamBatcher`、`PushDispatcher`、`ClusterForwarder`、`HttpUpload`、`MucManager`、`TurnConfig`、`AuthProvider`、`EmforHealthReader` 與 `Luau` hook。
- 讓 `session.rs` 與 `handlers/` 實際處理並宣告所有已啟用的 XEP 功能。
- 讓 `cli.rs` `server` 子命令依設定啟動 WS、Cluster RPC、S2S listener，並納入關機 drain 與 cleanup。

**Non-Goals:**

- 不重寫已完成模組的內部演算法（僅補齊接線所需的最小公開 helper）。
- 不強制預設開啟 `cluster`、`ws`、`s2s`、`http_upload`、`push` 或 `luau`（維持按設定啟用、預設安全最小集合）。

## Decisions

### Unified RuntimeServices Context

在 `handlers/mod.rs` 新增 `RuntimeServices`（以 `Arc` 持有 `Store`、`Router`、以及各選配 Phase 2/3 子系統），取代在每個 handler 簽章不斷新增參數的做法；未啟用子系統保持 `None`，零額外開銷。

### Stream Features and Bound-Session SM/CSI Wiring

`session.rs` 在 `StreamFeatures` 動態廣告已啟用的功能（`starttls`、`sm`、`csi`、`sasl2`、`fast`），並在 `Bound` 迴圈直接攔截 `<enable>`/`<r>`/`<a>`/`<resume>`（呼叫 `SmRegistry`）與 `<active>`/`<inactive>`（切換 `CsiState`）。

### Stanza Dispatch and Cluster Forwarding Fallback

`handlers/iq.rs` 依 namespace 實際分派 `carbons`、`mam`、`http_upload`、`push`、`pep`、`extdisco`；`handlers/message.rs` 串接 `Carbons` fan-out、`MamBatcher` 背景批次歸檔、選配 `Luau` 訊息攔截、以及 `ClusterForwarder` 跨節點轉發（無命中或失敗時落入離線佇列並觸發 `PushDispatcher`）。

### Optional Listener Lifecycle in Server Subcommand

`cli.rs` 在 `server` 子命令依設定啟動 WebSocket、Cluster mTLS RPC、S2S listener，所有背景 task 皆監聽 shutdown 訊號並於 `drain` 結束、`store.shutdown()` 之前完成 flush（包含 `MamBatcher` 與 `PushDispatcher`）。

## Implementation Contract

- **In scope**：`RuntimeServices`、SM/CSI/SASL2/FAST stream 接線、IQ/Message/Presence full dispatch、`ClusterForwarder` fallback、`cli.rs` optional listeners、全流程整合測試。
- **Out of scope**：`tuning`、`config edit`、`status --tui`、CI workflow（分別屬於 `11`、`12`、`13`）。
- **Observable contract**：
  - `server` 啟動後依設定可接受 WebSocket `/xmpp-websocket` 與 Cluster RPC mTLS 連線。
  - 已認證 session 可透過 `iq` 查詢／操作 `carbons`、`mam`、`http_upload`、`push`、`pep`、`extdisco` 並收到符合規格的回覆。
  - 啟用 `cluster` 時，Node 1 找不到本機 session 的訊息會自動轉發至 Node 2；若對端離線則落盤離線佇列。
  - `SIGTERM` 關機時，背景 `MamBatcher`、`PushDispatcher` 與 optional listeners 皆乾淨退出。

## Risks / Trade-offs

- [同時啟用多個 listener 時測試 port 衝突] → 整合測試一律使用 `127.0.0.1:0` 動態配置 port。

## Migration Plan

所有新 listener 與進階功能預設關閉或相容既有設定檔，無破壞性變更。

## Open Questions

- 無。
