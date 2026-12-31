## 1. Status Parser 與 TUI 儀表板

- [ ] 1.1 實作 `crates/stanzad/src/tui.rs`（`StatusSnapshot`、`parse_prometheus_metrics`、HTTP 抓取、RAII `TerminalGuard`、`render_dashboard`），落實 **Read-Only Metrics Polling and Pure TestBackend Rendering**、**Pure Prometheus metrics parsing and snapshot model**、**TestBackend-verifiable ratatui dashboard** 與 **RAII TerminalGuard for Safe Restoration** / **RAII terminal restoration**；驗證：`TestBackend(80, 24)` 單元測試通過。
- [ ] 1.2 [after: 1.1] 在 `cli.rs` 新增 `stanzad status [--url] [--tui] [--interval-ms]` 子命令並通過 `cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings`、`cargo test --locked`。
