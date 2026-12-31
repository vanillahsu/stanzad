## 1. RuntimeServices 與 Session 接線

- [ ] 1.1 在 `crates/stanzad/src/handlers/mod.rs` 建立 `RuntimeServices` 並串接 `session.rs` 的 SM / CSI / features 廣告，落實 **Unified RuntimeServices Context**、**Unified RuntimeServices dispatch context**、**Stream Features and Bound-Session SM/CSI Wiring** 與 **Live SM and CSI session integration**；驗證：測試涵蓋 `<enable>`/`<r>`/`<a>` 與 `<active>`/`<inactive>`。
- [ ] 1.2 [after: 1.1] 更新 `handlers/iq.rs`、`handlers/message.rs` 與 `handlers/presence.rs` 實際分派 `carbons`、`mam`（含 `MamBatcher`）、`http_upload`、`push`、`muc`、`pep`、`extdisco`，落實 **Stanza Dispatch and Cluster Forwarding Fallback** 與 **Full IQ and Message stanza dispatch**；驗證：整合測試驗證各 IQ/Message namespace 正確回覆。

## 2. Router 轉發與 Server Listener 生命週期

- [ ] 2.1 [after: 1.2] 更新 `router.rs`（本機無命中時轉發 `ClusterForwarder`，失敗退回離線）與 `cli.rs` `server`（按設定啟動 WS、Cluster RPC、S2S listener 與關機 drain），落實 **Cluster forwarding fallback on local miss**、**Optional Listener Lifecycle in Server Subcommand** 與 **Optional listener lifecycle in server subcommand**；驗證：新增 `crates/stanzad/tests/runtime_wiring_integration.rs` 涵蓋全流程並通過 `cargo fmt --check`、`cargo clippy --all-targets --locked -- -D warnings` 與 `cargo test --locked`。
