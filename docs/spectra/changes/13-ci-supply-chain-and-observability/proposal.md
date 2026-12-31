## Why

為了讓 `stanzad` 達到與 `rradius` 同等級的長期維運與供應鏈安全標準，需要：真正接通 `logging.json = true` 的 JSON 輸出、建立鎖定 SHA 的跨平台 CI（含 `--features luau` 與 ARM64 `JEMALLOC_SYS_WITH_LG_PAGE=16`）、加入 `deny.toml` / `about.toml` 授權白名單、以及提供一份可直接拿來用 Monal / Conversations 試跑的 `examples/stanzad.toml`。

## What Changes

- `Cargo.toml` / `crates/stanzad/Cargo.toml`：開啟 `tracing-subscriber` 的 `json` feature，並在 `logging.rs` 真正接上 `.json()` 輸出（徹底解決 `spectra-review` Suggestion #9）。
- 新增 `.github/workflows/ci.yml`：所有 GitHub Actions 鎖 40 碼 SHA、`permissions: { contents: read }`，執行 `fmt`、`clippy`、`test`（含 `--features luau` 與 ARM64 `JEMALLOC_SYS_WITH_LG_PAGE=16` 檢查）。
- 新增 `deny.toml` 與 `about.toml`（供應鏈與授權白名單）。
- 新增 `examples/stanzad.toml`（附註解範例設定，方便本地啟動與 Monal / Conversations 實機試跑）。
- 補齊 `docs/spectra/changes/` 或 `docs/spectra/specs/` 中先前提示的 `##### Example:` 建議項目（若歸檔後則更新說明）。

## Capabilities

### New Capabilities

- `ci-supply-chain-and-observability`: Structured JSON logging (`logging.json = true`), SHA-pinned CI workflow with Luau and ARM64 checks, supply-chain/license policy files (`deny.toml`, `about.toml`), and commented example config (`examples/stanzad.toml`).

### Modified Capabilities

None.

## Impact

- 修改檔案：`Cargo.toml`、`crates/stanzad/Cargo.toml`、`Cargo.lock`、`crates/stanzad/src/logging.rs`。
- 新增檔案：`.github/workflows/ci.yml`、`deny.toml`、`about.toml`、`examples/stanzad.toml`。
