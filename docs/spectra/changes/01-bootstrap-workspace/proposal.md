## Why

`stanzad` 目前是全新空專案，需要一套從第一天就鎖定 Rust Edition 2024、FreeBSD / Linux 雙平台編譯防坑、零 panic 紀律、設定與 CLI 骨架、觀測端點與兩階段優雅關機的基礎骨架，才能讓後續協定與儲存層模組在一致的安全與品質邊界上開發。

## What Changes

- 建立 Cargo workspace 骨架（`crates/stanzad` 含 `[lib]` 與極薄 `[[bin]]`），以及獨立 `crates/stanzad/fuzz/` workspace 隔離 nightly 與 sanitizer 依賴。
- 加入 `rust-toolchain.toml` 與 `.cargo/config.toml`（設定 `LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"` 與 FreeBSD jemalloc hook 停用旗標 `ac_cv_func__malloc_thread_cleanup`、`ac_cv_func__pthread_mutex_init_calloc_cb`）。
- 在 `lib.rs` 與 `main.rs` 啟用 `#![deny(clippy::unwrap_used, clippy::expect_used)]` 與 `#![recursion_limit = "256"]`，包裝 `CacheLineAligned` `tikv_jemallocator::Jemalloc`，並提供 `#[track_caller]` 的 `Must` / `MustErr` 測試工具。
- 建立 `#[serde(deny_unknown_fields)]` TOML 設定載入（`preserve_order`）、手寫 CLI（`server`、`check`、`version`，exit code `0/1/2`）、防注入結構化日誌（跳脫控制字元與 `\u{2028}`/`\u{2029}`、`lossy(true)`、限時 flush）。
- 建立零依賴 HTTP/1.1 `/livez`、`/readyz`、`/metrics` 端點（含連線數 `Semaphore` 與讀寫 timeout）與兩階段優雅關機及 Signal 處理（`SIGHUP`、`SIGTERM`、`SIGINT`、`SIGPIPE`）。

## Capabilities

### New Capabilities

- `daemon-foundation`: Workspace layout, compiler lints, platform build guards, strict TOML configuration loading, hand-written CLI with exit codes, injection-safe logging, observability HTTP endpoints, and two-phase graceful shutdown.

### Modified Capabilities

（無 — 本變更為全新專案初始化。）

## Impact

- 新增檔案：`Cargo.toml`、`rust-toolchain.toml`、`.cargo/config.toml`、`crates/stanzad/Cargo.toml`、`crates/stanzad/fuzz/Cargo.toml`、`crates/stanzad/src/main.rs`、`crates/stanzad/src/lib.rs`、`crates/stanzad/src/cli.rs`、`crates/stanzad/src/config.rs`、`crates/stanzad/src/logging.rs`、`crates/stanzad/src/metrics.rs`、`crates/stanzad/src/shutdown.rs`。
- 影響範圍：後續所有 `stanzad` 變更皆建基於本骨架與 lint/error 契約之上。
