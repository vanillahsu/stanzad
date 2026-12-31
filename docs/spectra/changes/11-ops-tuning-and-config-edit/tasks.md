## 1. Tuning 診斷

- [ ] 1.1 實作 `crates/stanzad/src/tuning.rs`（`SystemSnapshot`、純規則 `evaluate_tuning`、Linux/FreeBSD/macOS 讀取器），落實 **Pure Tuning Rules Separated from OS Readers** 與 **Pure-rule OS tuning diagnostics**；驗證：單元測試涵蓋 `nofile`、`somaxconn`、TCP buffer 警告與 JSON 輸出。

## 2. Config Schema 與原子編輯

- [ ] 2.1 實作 `config.rs` 的 `schemars::JsonSchema` 輸出與 secret 遮罩，落實 **Single-Source JSON Schema with Secret Redaction** 與 **Single-source JSON schema with secret redaction**；驗證：測試驗證 schema 為合法 JSON 且 `secret_raft`/`secret_api` 無明文 default 並標記敏感。
- [ ] 2.2 [after: 2.1] 實作 `crates/stanzad/src/config_edit.rs`（`toml_edit` 保留註解、解析 symlink、`0640` 暫存檔 + `sync_all` + `validate` + 原子 `rename`）並串接 `cli.rs` 的 `tuning` / `config schema` / `config set` / `config edit`，落實 **Comment-Preserving Atomic Config Editing** 與 **Comment-preserving atomic config editing**；驗證：整合測試驗證合法更新保留註解、非法更新 exit `2` 且原檔未變。
