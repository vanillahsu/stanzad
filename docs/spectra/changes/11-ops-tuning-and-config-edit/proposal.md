## Why

參考 `rradius` Playbook，生產環境的 FreeBSD / Linux daemon 必須提供安全的診斷與設定管理子命令，避免維運人員直接手改 TOML 弄壞語法或覆寫權限，並能一鍵檢查系統 fd limit、`somaxconn`、TCP buffer 等關鍵網路參數。

## What Changes

- 新增 **`stanzad tuning [--json]`**：純規則引擎與 OS 讀取分離（Linux `/proc/sys`、FreeBSD `sysctl`、`RLIMIT_NOFILE`、`somaxconn`、`rmem`/`wmem` 建議），支援文字與 JSON 輸出。
- 新增 **`stanzad config schema`**：以 `schemars` 產出單一來源 JSON Schema，並自動遮罩標記 `secret` 的敏感欄位。
- 新增 **`stanzad config set <dotted.key> <value> --config <path>`**（以及 `config edit` 安全編輯輔助）：使用 `toml_edit` **保留註解**，執行「解析 symlink → 暫存檔 `0640` → `sync_all` → `Config::validate()` 完整檢查 → 原子 `rename`」。

## Capabilities

### New Capabilities

- `ops-tuning-and-config-cli`: Pure-rule OS tuning diagnostics (`tuning`), single-source redacted JSON schema generation (`config schema`), and comment-preserving atomic configuration editing (`config set` / `config edit`).

### Modified Capabilities

None.

## Impact

- 新增檔案：`crates/stanzad/src/tuning.rs`、`crates/stanzad/src/config_edit.rs`。
- 修改檔案：`crates/stanzad/src/config.rs`、`crates/stanzad/src/cli.rs`、`Cargo.toml`、`Cargo.lock`（新增 `toml_edit`、`schemars`）。
