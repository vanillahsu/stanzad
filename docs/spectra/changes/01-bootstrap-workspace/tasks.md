## 1. Workspace 與編譯紀律

- [x] 1.1 建立根 `Cargo.toml`、`rust-toolchain.toml`、`crates/stanzad/Cargo.toml` 與獨立 `crates/stanzad/fuzz/Cargo.toml`，落實 **Separate Fuzz Workspace and Thin Binary** 與 **Workspace layout and compiler lints**（`#![deny(clippy::unwrap_used, clippy::expect_used)]`、`#![recursion_limit = "256"]`）；驗證：`cargo metadata --locked --format-version 1` 成功且 `workspace.exclude` 包含 `crates/stanzad/fuzz`。
- [x] 1.2 [after: 1.1] 建立 `.cargo/config.toml`、`CacheLineAligned` jemalloc 包裝與 FreeBSD-only `dlsym`/`dladdr` hook 自檢，落實 **FreeBSD Jemalloc and SQLite QPSG Build Guards** 與 **Platform build guards and aligned allocator**；驗證：檢查 `.cargo/config.toml` 含 `LIBSQLITE3_FLAGS` 與兩個 `ac_cv_func_*` 旗標，且 `cargo check --locked` 通過。
- [x] 1.3 [after: 1.1] 實作 `test_support` 內 `#[track_caller]` 的 `Must` / `MustErr` 測試 helper 與 poison-tolerant mutex helper，落實 **Zero-Panic Lints and Test Helpers**；驗證：單元測試以 `Result<(), String>` 回傳並通過 `cargo test --locked`。

## 2. 設定、CLI 與防注入日誌

- [x] 2.1 [after: 1.3] 實作 `config.rs` 的 TOML 設定結構（`#[serde(deny_unknown_fields)]`、`preserve_order`）與驗證邏輯，落實 **Strict TOML configuration loading**；驗證：單元測試涵蓋合法設定通過與未知欄位回傳錯誤。
- [x] 2.2 [after: 2.1] 實作 `cli.rs` 手寫參數解析（`server`、`check`、`version`、exit code `0/1/2`）與 `main.rs` 委派入口，落實 **Hand-Written CLI, Strict TOML, and Injection-Safe Logging** 與 **Hand-written CLI and exit codes**；驗證：整合測試驗證 `stanzad version` 回傳 `0`、`stanzad check --config <invalid>` 與未知子命令回傳 `2`。
- [x] 2.3 [after: 1.3] 實作 `logging.rs` 控制字元與 `\u{2028}`/`\u{2029}` 跳脫、`lossy(true)` appender 與限時 `flush()`，落實 **Injection-safe logging**；驗證：單元測試驗證含 `\r\n` 與 `\u{2028}`/`\u{2029}` 的訊息被正確跳脫。

## 3. 觀測端點、Signal 與優雅關機

- [x] 3.1 [after: 1.3] 實作 `metrics.rs` 零依賴 HTTP/1.1 `/livez`、`/readyz`、`/metrics`（含 `Semaphore` 並發上限與讀寫 timeout），落實 **Zero-Dependency Observability HTTP and Two-Phase Shutdown** 與 **Zero-dependency observability endpoints**；驗證：整合測試驗證 `/livez` 與 `/readyz` 回傳 `200`、切換關機後 `/readyz` 回傳 `503`、`/metrics` 回傳合法 Prometheus text。
- [x] 3.2 [after: 2.2, 2.3, 3.1] 實作 `shutdown.rs`（`Live<T>` 準備、`SIGHUP`/`SIGTERM`/`SIGINT`/`SIGPIPE` 處理、兩階段關機、第二次 `SIGTERM` 跳過 drain、`/hiqlite`/`/openraft` panic hook）並串接 `server` 子命令；落實 **Signal handling and two-phase graceful shutdown**；驗證：單元/整合測試驗證 readiness 切換先於 drain hook 且 drain 後才 flush log，最後執行 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings` 與 `cargo test --locked` 全部通過。
