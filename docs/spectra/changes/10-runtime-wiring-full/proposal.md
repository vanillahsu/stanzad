## Why

`05`～`08` 的所有子模組（`sm`、`csi`、`carbons`、`mam`、`sasl2`、`cluster/rpc`、`http_upload`、`push`、`ws`、`muc`、`pep`、`extdisco`、`s2s`、`plugins/luau`、`auth/rradius`、`ops/emfor`）都已實作並通過單元測試，但尚未全部接進 `cli.rs`、`session.rs`、`router.rs` 與 `handlers/{iq,message,presence}.rs` 的真實執行期路徑。本變更將它們完整接線，讓 `stanzad server` 真正成為開機全功能可跑的現代 XMPP Server。

## What Changes

- `session.rs`：依設定與狀態於 `StreamFeatures` 廣告 `STARTTLS`、`SASL2`、`FAST`、`XEP-0198 SM`、`CSI`、`Bind`，並在 `Bound` 階段實際處理 SM（`<enable>`/`<r>`/`<a>`/`<resume>`）、CSI（`<active>`/`<inactive>`）。
- `handlers/{iq,message,presence}.rs`：在 `RuntimeServices` context 中整合並實際 dispatch `carbons`、`mam`（含 `MamBatcher`）、`http_upload`、`push`（`PushDispatcher`）、`muc`（`MucManager`）、`pep`、`extdisco` 與選配 `Luau` / `rradius` / `emfor` hooks。
- `router.rs`：當本機無目標 `BareJid` 在線且啟用 `ClusterForwarder` 時自動轉發至對端節點；轉發失敗則退回離線儲存。
- `cli.rs`：於 `server` 子命令依設定啟動 `WebSocket`（`/xmpp-websocket`）、`Cluster mTLS RPC server`、`S2S` listener、`MamBatcher` 與 `PushDispatcher`，並在優雅關機階段統一排空關閉。
- 新增全流程整合測試覆蓋真實執行期接線（SM 斷線續傳、Carbons、MAM 翻頁、HTTP Upload slot、MUC、PEP、External Disco、WebSocket 登入與雙節點 RPC 轉發）。

## Capabilities

### New Capabilities

- `runtime-service-wiring`: Full runtime wiring of Phase 2 and Phase 3 protocol modules, listeners, dispatchers, cluster forwarding fallback, and end-to-end integration tests in `stanzad server`.

### Modified Capabilities

None.

## Impact

- 修改檔案：`crates/stanzad/src/cli.rs`、`crates/stanzad/src/session.rs`、`crates/stanzad/src/router.rs`、`crates/stanzad/src/handlers/mod.rs`、`crates/stanzad/src/handlers/iq.rs`、`crates/stanzad/src/handlers/message.rs`、`crates/stanzad/src/handlers/presence.rs`。
- 新增測試：`crates/stanzad/tests/runtime_wiring_integration.rs`。
