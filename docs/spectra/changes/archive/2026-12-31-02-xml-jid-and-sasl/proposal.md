## Why

XMPP 的核心攻擊面集中在「長連線串流 XML 解析（XXE / Billion Laughs / 記憶體膨脹）」、「JID 正規化不一致造成的路由劫持」與「SASL SCRAM 認證時序側信道／憑證殘留」。在接觸網路 I/O 與資料庫之前，必須先把這三個純協定核心模組與對應的 fuzz targets 建立並驗證完整。

## What Changes

- 實作 `jid.rs`：封裝 RFC 7622 `BareJid` 與 `FullJid` 嚴格解析與正規化（含長度上限檢查與無效字元拒絕）。
- 實作 `xml/reader.rs` 與 `xml/writer.rs`：基於 `rxml` 的串流 XML 解析器（原生拒絕 DTD / Entity Expansion、強制單一 Stanza ≤ `64 KiB`、巢狀深度 ≤ `32`，超限回傳 `policy-violation`），以及安全跳脫的串流 XML 輸出器。
- 實作 `sasl.rs`：`SCRAM-SHA-256`（含 `tls-exporter` channel binding 支援）狀態機與驗證流程，所有密鑰與密碼資料包 `zeroize::Zeroizing<T>`，所有雜湊與 proof 比對統一使用 `aws_lc_rs::constant_time::verify_slices_are_equal`。
- 在獨立 `crates/stanzad/fuzz/` 建立 `xml_reader` 與 `sasl_scram` 兩個 fuzz targets。

## Capabilities

### New Capabilities

- `xmpp-protocol-core`: Strict RFC 7622 JID normalization, bounded `rxml` streaming XML reader/writer resistant to XXE and resource exhaustion, constant-time SCRAM-SHA-256 authentication with channel binding and secret zeroization, and isolated fuzz targets.

### Modified Capabilities

None.

## Impact

- 依賴：`01-bootstrap-workspace`。
- 新增檔案：`crates/stanzad/src/jid.rs`、`crates/stanzad/src/xml/mod.rs`、`crates/stanzad/src/xml/reader.rs`、`crates/stanzad/src/xml/writer.rs`、`crates/stanzad/src/sasl.rs`、`crates/stanzad/fuzz/fuzz_targets/xml_reader.rs`、`crates/stanzad/fuzz/fuzz_targets/sasl_scram.rs`。
- 新增依賴：`rxml`、`xmpp-parsers`、`jid`、`aws-lc-rs`、`zeroize`、`base64`。
