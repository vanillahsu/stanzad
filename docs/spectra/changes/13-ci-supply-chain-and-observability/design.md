## Context

先前 `spectra-review`（Suggestion #9）指出 `LoggingConfig.json` 雖有解析驗證，但因 `tracing-subscriber` 未啟用 `json` feature 而只印出警告。本變更補齊真實 JSON log 輸出，同時建立 `rradius` Playbook 標準的 CI 與授權政策檔。

## Goals / Non-Goals

**Goals:**

- 讓 `logging.json = true` 輸出合法 JSON 行（仍保留控制字元與 `\u{2028}`/`\u{2029}` 跳脫）。
- 建立最小權限、SHA 鎖定的 `.github/workflows/ci.yml`。
- 新增 `deny.toml`、`about.toml` 與開箱即用的 `examples/stanzad.toml`。

**Non-Goals:**

- 不在本變更自動發版至 crates.io 或發布二進位檔。

## Decisions

### Enable tracing-subscriber json Feature

在 `Cargo.toml` 的 `tracing-subscriber` 啟用 `json` feature，並在 `logging::init()` 依 `cfg.json` 切換 JSON 或 text formatter（保留 `lossy(true)` 與有限時間 `flush_global`）。

### SHA-Pinned Least-Privilege CI Workflow

`.github/workflows/ci.yml` 設定 `permissions: { contents: read }`，每個 `uses:` 皆鎖定 40 碼 commit SHA（或附上明確來源註解），涵蓋 `cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings`（default 與 `--features luau`）、`cargo test --locked`、FreeBSD `rc.d` `sh -n`、與 ARM64 `JEMALLOC_SYS_WITH_LG_PAGE=16` env。

### Supply-Chain Policy and Example Config

新增 `deny.toml`（禁止未授權 copyleft、允許 MIT/Apache-2.0/BSD/ISC/MPL-2.0 等）、`about.toml`、以及可通過 `stanzad check --config examples/stanzad.toml` 的註解範例檔（使用明確 `allow_insecure_dev_secrets = false` + 提醒更換 placeholder secret）。

## Implementation Contract

- **In scope**：`logging.rs` JSON 輸出、`.github/workflows/ci.yml`、`deny.toml`、`about.toml`、`examples/stanzad.toml`。
- **Out of scope**：CD 發版與容器 registry 推送。
- **Observable contract**：
  - `format_log_line` / JSON subscriber 在 `logging.json = true` 時輸出可被 `serde_json::from_str` 解析的 JSON 行。
  - `stanzad check --config examples/stanzad.toml` 在替換 secret 後可通過驗證（未替換時應依安全預設提示）。
  - `.github/workflows/ci.yml` 具 `contents: read` 與 `JEMALLOC_SYS_WITH_LG_PAGE=16`。

## Risks / Trade-offs

- [開啟 `tracing-subscriber` `json` feature 需確認本機 cargo cache 支援 `--locked`] → `serde_json` 已在依賴樹中，`tracing-subscriber` 的 `json` feature 通常無需額外 crate。

## Migration Plan

純增強與維運設定，對既有行為零破壞。

## Open Questions

- 無。
