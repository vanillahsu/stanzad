## 1. JID 與串流 XML 安全層

- [x] 1.1 實作 `crates/stanzad/src/jid.rs`（`BareJid` / `FullJid` 嚴格正規化與 1023-byte 上限），落實 **Strict RFC 7622 JID Normalization** 與 **Strict RFC 7622 JID normalization**；驗證：單元測試涵蓋大小寫正規化、非法字元與超長拒絕。
- [x] 1.2 [after: 1.1] 實作 `crates/stanzad/src/xml/reader.rs`（`rxml` 禁 DTD/XXE、`64 KiB` stanza 上限、`32` 層巢狀上限），落實 **Bounded Streaming XML Parser Using rxml** 與 **Bounded streaming XML reader resistant to XXE**；驗證：單元測試涵蓋 1-byte 分段餵入、DTD 拒絕、65536/65537 邊界與 depth 32/33 邊界。
- [x] 1.3 [after: 1.2] 實作 `crates/stanzad/src/xml/writer.rs` 安全跳脫輸出器，落實 **Safe streaming XML writer**；驗證：單元測試涵蓋特殊字元跳脫並通過 `xml::reader` round-trip。

## 2. SCRAM-SHA-256 認證核心

- [x] 2.1 [after: 1.1] 實作 `crates/stanzad/src/sasl.rs`（`SCRAM-SHA-256`、`SCRAM-SHA-256-PLUS` `tls-exporter`、`Zeroizing`、`constant_time::verify_slices_are_equal`），落實 **Constant-Time SCRAM-SHA-256 with Channel Binding** 與 **Constant-time SCRAM-SHA-256 authentication**；驗證：單元測試涵蓋成功握手、錯誤 proof 與 channel binding 不符拒絕。

## 3. Fuzz Targets

- [x] 3.1 [after: 1.2, 2.1] 在 `crates/stanzad/fuzz/` 建立 `xml_reader` 與 `sasl_scram` 兩個 fuzz targets，落實 **Isolated Fuzz Targets for Parser and Auth State Machine** 與 **Isolated fuzz targets for XML and SCRAM**；驗證：在 `crates/stanzad/fuzz/` 確認兩個 target 結構完整且涵蓋 `xml::reader` 與 `sasl` 入口（若本機已裝 `cargo-fuzz` + nightly 則執行編譯檢查）。
