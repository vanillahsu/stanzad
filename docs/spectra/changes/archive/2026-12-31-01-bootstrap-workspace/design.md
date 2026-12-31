## Context

`stanzad` 是以 Rust Edition 2024 打造的現代 XMPP Server，開發環境為 macOS，主力部署目標為 Linux 與 FreeBSD。參考本機既有 `rradius` 與 `rdhcpd` 的實戰經驗，在 FreeBSD 上整合 `jemalloc` 與新版 SQLite 時有明確的編譯與執行期陷阱；若未在專案起手階段就寫進 `.cargo/config.toml` 與 crate lints，後續重構成本高。

## Goals / Non-Goals

**Goals:**

- 建立可通過 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test --locked` 的 workspace 與獨立 `fuzz/` workspace。
- 在編譯期就封死 `unwrap()`/`expect()` 與過高遞迴深度，並建立 FreeBSD jemalloc / SQLite QPSG / ARM64 64 KiB page 防坑預設。
- 提供可重用的嚴格 TOML 設定、手寫 CLI、防注入日誌、零依賴觀測端點與兩階段優雅關機骨架。

**Non-Goals:**

- 本變更不包含 XMPP XML/JID/SASL 協定實作（屬於 `02-xml-jid-and-sasl`）。
- 本變更不包含 `hiqlite` 或任何資料庫實作（屬於 `03-store-and-hiqlite`）。
- 本變更不包含 TLS listener、C2S 狀態機或 `Router`（屬於 `04-c2s-tls-and-router`）。
- 不引入 `clap`、`axum`、`hyper` 等重型 CLI 或 HTTP 框架。

## Decisions

### Separate Fuzz Workspace and Thin Binary

主 crate `crates/stanzad` 同時暴露 `[lib]` 與極薄 `[[bin]]`（`main.rs` 僅設定 `#[global_allocator]` 並委派 `cli::main()`）；`crates/stanzad/fuzz/` 宣告為獨立 `[workspace]` 擁有自己的 `Cargo.lock`，避免 nightly、sanitizer 與 `libfuzzer-sys` 污染正式 build 的 `--locked` 依賴樹。替代方案為使用 Cargo optional feature，但仍會將 fuzz crate 寫進根 `Cargo.lock`。

### Zero-Panic Lints and Test Helpers

在 `lib.rs` 與 `main.rs` 強制 `#![deny(clippy::unwrap_used, clippy::expect_used)]` 與 `#![recursion_limit = "256"]`（相容 FreeBSD ports 較舊 rustc）。所有 `Mutex::lock()` 統一使用 `.unwrap_or_else(PoisonError::into_inner)`；測試函式回傳 `Result<(), String>`，並提供 `#[track_caller]` 的 `Must` / `MustErr` helper。

### FreeBSD Jemalloc and SQLite QPSG Build Guards

在 `.cargo/config.toml` 的 `[env]` 預設設定 `LIBSQLITE3_FLAGS = "-DSQLITE_ENABLE_QPSG"`、`ac_cv_func__malloc_thread_cleanup = "no"`、`ac_cv_func__pthread_mutex_init_calloc_cb = "no"`，防止 FreeBSD jemalloc 覆寫 libc hook crash 與 SQLite 3.54+ JOIN 回歸；使用 `CacheLineAligned`（64B / macOS arm64 128B）包裝 `tikv_jemallocator::Jemalloc`，並在 FreeBSD 啟動期以 `dlsym`/`dladdr` 自檢 `_malloc_thread_cleanup`、`_malloc_prefork`、`_malloc_postfork` 非主 binary 提供。ARM64 打包設定 `JEMALLOC_SYS_WITH_LG_PAGE=16`。

### Hand-Written CLI, Strict TOML, and Injection-Safe Logging

CLI 以 `match args.as_slice()` 手寫解析（`server`、`check`、`version`），exit code 嚴格為 `0`（成功）、`1`（致命錯誤）、`2`（用法或設定錯誤）。設定檔使用 TOML（`preserve_order`）且所有 struct 掛 `#[serde(deny_unknown_fields)]`。日誌使用 `tracing-subscriber` + `tracing-appender`（`lossy(true)`），輸出前跳脫控制字元與 `\u{2028}`/`\u{2029}` 防 log injection，flush 設逾時避免退出卡死。

### Zero-Dependency Observability HTTP and Two-Phase Shutdown

以純 `tokio::net::TcpListener` 手寫極簡 HTTP/1.1 端點提供 `/livez`、`/readyz`、`/metrics`（Prometheus text format），並以 `Semaphore` 限制並發連線數與讀寫 timeout。`SIGHUP` 最早註冊並丟入 `spawn_blocking` 做 Build-then-Swap `Live<T>` 準備；`SIGTERM`/`SIGINT` 僅在 `server` 子命令註冊；CLI 還原 `SIGPIPE` 為 `SIG_DFL`，`server` 維持 `SIG_IGN`。關機採兩階段：先將 `/readyz` 切 503 並等待 drain callback 完成，再執行 `logging::flush()`。若 panic hook 偵測 backtrace 源自 `/hiqlite` 或 `/openraft`，flush log 後立即 `exit(1)`。

## Implementation Contract

- **In scope**：Cargo workspace、`rust-toolchain.toml`、`.cargo/config.toml`、lints、`CacheLineAligned` allocator、FreeBSD hook 自檢、`Must`/`MustErr` 測試工具、TOML 設定解析與驗證、CLI（`server`/`check`/`version`）、防注入 logging、`/livez`/`/readyz`/`/metrics`、Signal 與兩階段 shutdown coordinator。
- **Out of scope**：XMPP 串流解析、SCRAM、資料庫、TLS listener、C2S session 與 router、systemd/rc.d 打包檔。
- **Observable contract**：
  - `stanzad version` 輸出版本字串並以 exit code `0` 結束。
  - `stanzad check --config <path>` 在合法 TOML 時回傳 `0`，在未知欄位或格式錯誤時輸出明確錯誤訊息並回傳 `2`。
  - 未知 CLI 子命令或缺少必要參數回傳 `2`。
  - `/livez` 在執行期間回傳 `200 OK`；`/readyz` 在就緒時回傳 `200 OK`，進入兩階段關機後立刻回傳 `503 Service Unavailable`；`/metrics` 回傳合法 Prometheus text exposition 格式。
  - 第二次 `SIGTERM` 可跳過 drain deadline 立即結束。

## Risks / Trade-offs

- [macOS 開發環境無法實測 FreeBSD `dlsym` hook 自檢] → 以 `#[cfg(target_os = "freebsd")]` 隔離並維持純編譯與條件單元測試，於 FreeBSD CI 實測驗證。
- [手寫 HTTP/1.1 端點解析邊界漏洞] → 僅接受 `GET`/`HEAD`，強制請求行與 header 總長度上限、讀取 timeout 與連線數 `Semaphore`，不解析 request body。

## Migration Plan

全新專案初始骨架，無既有資料或服務遷移需求。

## Open Questions

- 無。`rust-toolchain.toml` 鎖定本機已安裝的 Rust stable 版本（需支援 Edition 2024）。
