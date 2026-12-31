## Context

`stanzad` 已內建零依賴 HTTP/1.1 `/livez`、`/readyz`、`/metrics` 端點。`status --tui` 只做唯讀 HTTP 抓取，不需要開特權 socket 也不修改伺服器熱路徑。

## Goals / Non-Goals

**Goals:**

- 以純函式 `parse_prometheus_metrics(&str) -> StatusSnapshot` 與 `render_dashboard(&mut Frame, &StatusSnapshot)` 分離資料與渲染，支援 `ratatui::backend::TestBackend` 測試。
- 透過 RAII `TerminalGuard` 確保正常退出、錯誤或 panic 後終端機皆完整還原。
- 提供純文字 `stanzad status` 與互動式 `stanzad status --tui` 兩種模式。

**Non-Goals:**

- 不在 TUI 中提供寫入或踢人控制操作（維持唯讀觀測）。
- 不新增額外 HTTP 框架依賴（直接用 `std::net::TcpStream` 或 `tokio::net::TcpStream` 極簡 GET）。

## Decisions

### Read-Only Metrics Polling and Pure TestBackend Rendering

使用極簡 HTTP/1.1 client 定期向目標觀測端點抓取 `/livez`、`/readyz`、`/metrics`，解析為 `StatusSnapshot`（liveness、readiness、連線數、核心指標清單、最後更新時間與錯誤訊息），並交由純函式 `render_dashboard` 繪製，確保 CI 能在無 TTY 下透過 `TestBackend` 完整驗證版面。

### RAII TerminalGuard for Safe Restoration

進入 alternate screen 與 raw mode 後立刻由 `TerminalGuard` 擁有，在 `Drop` 中執行 `disable_raw_mode` 與 `LeaveAlternateScreen`（忽略重複失敗，零 `unwrap`/`expect`）。

## Implementation Contract

- **In scope**：`tui.rs`、`cli.rs` `status [--url] [--tui] [--interval-ms]`、`TestBackend` 單元測試。
- **Out of scope**：管理員寫入控制、遠端多節點同時聚合。
- **Observable contract**：
  - `parse_prometheus_metrics` 正確提取指標名稱與數值並忽略註解行（`# ...`）。
  - `render_dashboard` 在 `TestBackend(80, 24)` 上正確顯示 `stanzad` 標題、`LIVE`/`READY` 狀態與關鍵指標數值。
  - 無法連線目標端點時於畫面顯示明確錯誤訊息而不 panic。

## Risks / Trade-offs

- [部分環境沒有真實 TTY] → 所有渲染與解析邏輯皆透過 `TestBackend` 測試；`status --tui` 僅在互動終端啟用 raw mode。

## Migration Plan

純新增子命令，不影響既有功能。

## Open Questions

- 無。
