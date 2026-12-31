## 1. JSON 日誌

- [x] 1.1 在 `Cargo.toml` 開啟 `tracing-subscriber` `json` feature 並於 `crates/stanzad/src/logging.rs` 接上 `.json()`，落實 **Enable tracing-subscriber json Feature** 與 **Structured JSON logging output**；驗證：單元測試驗證輸出可被 `serde_json::from_str` 解析且無原始換行。

## 2. CI、供應鏈政策與範例設定

- [x] 2.1 新增 `.github/workflows/ci.yml`、`deny.toml`、`about.toml` 與 `examples/stanzad.toml`，落實 **SHA-Pinned Least-Privilege CI Workflow**、**Least-privilege CI workflow**、**Supply-Chain Policy and Example Config** 與 **Supply-chain policy and example config**；驗證：確認 `ci.yml` 含 `contents: read` 與 `JEMALLOC_SYS_WITH_LG_PAGE`，並以測試驗證 `examples/stanzad.toml` 可正常解析。
