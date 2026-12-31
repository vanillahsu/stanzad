## Why

營運人員在 SSH 終端機排查連線與叢集狀態時，需要一個輕量、免裝 Grafana 的即時監控介面。沿用 `rradius` Playbook，新增 `stanzad status --tui`（基於 `ratatui` + `crossterm`），直接讀取既有 `/livez`、`/readyz`、`/metrics` 零侵入端點呈現狀態。

## What Changes

- 新增 `crates/stanzad/src/tui.rs`：Prometheus text 指標解析器、狀態快照結構、以及 `ratatui` 繪製函式（可直接在 `TestBackend` 上渲染測試）。
- 實作 RAII `TerminalGuard`（在 `Drop` 與 panic 時自動還原 raw mode 與 alternate screen）。
- 在 `cli.rs` 新增 `stanzad status [--url <addr>] [--tui] [--interval-ms <ms>]` 子命令（無 `--tui` 時輸出精簡文字摘要，有 `--tui` 時進入互動畫面，支援 `r` 刷新與 `q` 退出）。

## Capabilities

### New Capabilities

- `status-tui`: Terminal status summary and interactive `ratatui` dashboard consuming `/livez`, `/readyz`, and `/metrics`, with RAII terminal restoration and `TestBackend` rendering tests.

### Modified Capabilities

None.

## Impact

- 新增檔案：`crates/stanzad/src/tui.rs`。
- 修改檔案：`crates/stanzad/src/cli.rs`、`crates/stanzad/src/lib.rs`、`Cargo.toml`、`Cargo.lock`（新增 `ratatui`、`crossterm`）。
