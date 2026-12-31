## Context

本變更實作 `stanzad` 的純協定與安全邊界核心（不涉及 socket、TLS listener、資料庫或 session 排程），所有模組皆可於單元測試與 `libFuzzer` 中獨立高頻驗證。

## Goals / Non-Goals

**Goals:**

- 以 `rxml` 實作天然防 XXE / Billion Laughs 且有嚴格大小與深度上限的串流 XML reader 與安全跳脫 writer。
- 實作 RFC 7622 `BareJid` / `FullJid` 嚴格正規化，確保後續 `Router` 與 `Store` 鍵值一致。
- 實作 `SCRAM-SHA-256`（含 `tls-exporter` channel binding），全路徑使用 `aws-lc-rs`、`constant_time::verify_slices_are_equal` 與 `zeroize::Zeroizing`。
- 建立獨立 fuzz targets 覆蓋 `xml/reader` 與 `sasl`。

**Non-Goals:**

- 不實作 `PLAIN` / `DIGEST-MD5` 等弱認證機制（僅支援現代 SCRAM-SHA-256）。
- 不實作 XEP-0388（SASL2）與 XEP-0484（FAST）（屬於 `05-mobile-resilience-and-mam`）。
- 不處理 TLS 握手與 TCP socket（屬於 `04-c2s-tls-and-router`）。

## Decisions

### Bounded Streaming XML Parser Using rxml

選用 `rxml` 而非 DOM parser 或自行手寫 lexer，因 `rxml` 為專為 XMPP 設計的串流解析器，原生拒絕 DTD 與 Entity Expansion。`XmlReader` 以內部 byte 計數器與元素堆疊強制兩個硬上限：單一頂層 Stanza ≤ `64 KiB`（65536 bytes）、巢狀深度 ≤ `32`。超過任一上限立刻回傳 `XmlError::PolicyViolation`，讓上層回送 `<policy-violation/>` 並關閉連線。`XmlWriter` 對文字節點與屬性值統一進行 XML 實體跳脫（`&`, `<`, `>`, `"`, `'`）並拒絕無效 XML 字元。

### Strict RFC 7622 JID Normalization

封裝 `jid` crate 的 `BareJid` 與 `FullJid`，確保所有進入 `Router` 與 `Store` 的帳號識別皆經過小寫／PRECIS 正規化與各部分（localpart / domainpart / resourcepart）≤ 1023 bytes 檢查，拒絕含空白或控制字元的輸入。

### Constant-Time SCRAM-SHA-256 with Channel Binding

使用 `aws-lc-rs` 的 HMAC-SHA256 與 PBKDF2-HMAC-SHA256 實作 `SCRAM-SHA-256`（含 `SCRAM-SHA-256-PLUS` `tls-exporter` channel binding 驗證），避免混用多個密碼學 crate。密碼、salted password、client/server key 皆以 `zeroize::Zeroizing<T>` 包裝；client proof 比對一律經由 `aws_lc_rs::constant_time::verify_slices_are_equal`。

### Isolated Fuzz Targets for Parser and Auth State Machine

在 `crates/stanzad/fuzz/` 新增 `xml_reader` 與 `sasl_scram` 兩個 fuzz target，確保任何惡意分段輸入（含跨 chunk UTF-8、未閉合標籤、異常 base64、超長 GS2 header）皆不 panic、不 OOM。

## Implementation Contract

- **In scope**：`jid.rs`、`xml/reader.rs`、`xml/writer.rs`、`sasl.rs`、對應單元測試、`fuzz_targets/xml_reader.rs` 與 `fuzz_targets/sasl_scram.rs`。
- **Out of scope**：網路傳輸層、session 狀態機、資料庫持久化、SASL2/FAST、PLAIN auth。
- **Observable contract**：
  - `XmlReader` 遇到 `<!DOCTYPE ...>` 或 `<!ENTITY ...>` 回傳錯誤而不展開實體。
  - 單一 Stanza 超過 `65536` bytes 或巢狀超過 `32` 層時回傳 `XmlError::PolicyViolation`。
  - `SCRAM-SHA-256` 支援產生與驗證 stored key / server key / salt / iterations，並通過 RFC 7677 風格標準往返測試；錯誤 proof、錯誤 channel binding 資料、迭代次數低於最小門檻皆明確拒絕。
  - `fuzz` workspace 內的兩個 target 皆可獨立編譯通過。

## Risks / Trade-offs

- [部分舊版 XMPP 客戶端不支援 `tls-exporter` channel binding] → 同時支援 `SCRAM-SHA-256` 與 `SCRAM-SHA-256-PLUS`，並在伺服器端記錄客戶端選用的機制。
- [跨 chunk 的 XML 串流邊界 bug] → 在單元測試中強制以 1-byte / 隨機分段餵入 `XmlReader` 驗證狀態一致性。

## Migration Plan

純新增協定模組，無遷移需求。

## Open Questions

- 無。
