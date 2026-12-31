## 1. Luau 沙箱插件引擎

- [x] 1.1 實作 `crates/stanzad/src/plugins/luau.rs`（`deep_clone` bytecode、移除 `require`/`loadstring`/`getfenv`/`setfenv`、`sandbox(true)`、CPU 時間中斷器與高水位 `gc_collect()`），落實 **Sandboxed Luau Runtime with Active GC and SSRF Guard** 與 **Sandboxed Luau plugin runtime**；驗證：單元測試涵蓋無窮迴圈逾時中斷與危險全域函式拒絕。
- [x] 1.2 [after: 1.1] 在 `plugins/luau.rs` 實作受 allowlist、禁 redirect/proxy/dot-segment/framing headers 與獨立 DNS 信號量保護的 HTTP helper，落實 **SSRF-safe plugin HTTP helper**；驗證：測試涵蓋非 allowlist 主機與 dot-segment URL 被阻擋。

## 2. 生態整合與跨平台打包

- [x] 2.1 實作選配 `crates/stanzad/src/auth/rradius.rs` 與 `crates/stanzad/src/ops/emfor.rs`，落實 **Optional rradius Auth and emfor Health Integration** 與 **Optional rradius authentication and emfor health integration**；驗證：預設停用時零額外開銷且本機 SCRAM 正常通過，啟用時 trait adapter 單元測試通過。
- [x] 2.2 新增 `packages/freebsd/`（`rc.d` 雙 PID 檔 `-P`/`-p` 且不含 `daemon -u`）、`packages/systemd/`、`packages/deb/` 與 `packages/rpm/`（ARM64 設 `JEMALLOC_SYS_WITH_LG_PAGE=16`），落實 **FreeBSD rc.d and Cross-Platform Packaging** 與 **FreeBSD and Linux packaging artifacts**；驗證：內容檢查確認 FreeBSD `rc.d` 無 `-u` 且打包腳本含 `JEMALLOC_SYS_WITH_LG_PAGE=16`。
