# xmpp-protocol-core Specification

## Purpose

Provide safe, strictly bounded XMPP protocol primitives—RFC 7622 JID normalization, `rxml`-based streaming XML parsing and serialization, constant-time SCRAM-SHA-256 authentication with channel binding, and fuzzing harnesses—before binding them to network sockets.

## Requirements

### Requirement: Strict RFC 7622 JID normalization
The system SHALL parse and normalize XMPP `BareJid` and `FullJid` values according to RFC 7622, enforcing per-part byte limits (maximum 1023 bytes per localpart, domainpart, or resourcepart) and rejecting control characters or malformed syntax.

#### Scenario: Case normalization for bare JID
- **WHEN** the input `Alice@Example.COM` is parsed as a `BareJid`
- **THEN** the normalized result equals `alice@example.com`

#### Scenario: Reject oversized or malformed JID
- **WHEN** a JID with an empty domainpart, control character, or a part exceeding 1023 bytes is parsed
- **THEN** parsing returns an error without panicking

---
### Requirement: Bounded streaming XML reader resistant to XXE
The streaming XML reader SHALL use `rxml`, reject DTD and entity expansion declarations (`<!DOCTYPE>`, `<!ENTITY>`), enforce a maximum top-level stanza size of 65536 bytes (64 KiB), and enforce a maximum nesting depth of 32 elements.

#### Scenario: DTD or Billion Laughs rejected
- **WHEN** a client stream contains `<!DOCTYPE foo [<!ENTITY x "a">]>`
- **THEN** the reader rejects the stream immediately with an error without expanding entities

#### Scenario: Stanza size or nesting depth limit exceeded
- **WHEN** a single stanza exceeds 65536 bytes or nests deeper than 32 levels
- **THEN** the reader returns a `PolicyViolation` error

##### Example: XML reader boundary cases
| Input condition | Expected result | Notes |
| --------------- | --------------- | ----- |
| 65536-byte stanza, depth 32 | accepted | exact upper boundary |
| 65537-byte stanza | `PolicyViolation` | exceeds 64 KiB limit |
| depth 33 | `PolicyViolation` | exceeds 32-level limit |
| `<!DOCTYPE stream>` | error | DTD forbidden |

---
### Requirement: Safe streaming XML writer
The XML writer SHALL escape `&`, `<`, `>`, `"`, and `'` in text and attribute outputs and reject invalid XML control characters so emitted stanzas remain well-formed.

#### Scenario: Escaping untrusted text payload
- **WHEN** a message body containing `<script>&"hello"'</script>` is serialized
- **THEN** the emitted XML escapes every reserved character and round-trips through the reader unchanged

---
### Requirement: Constant-time SCRAM-SHA-256 authentication
The authentication module SHALL implement `SCRAM-SHA-256` and `SCRAM-SHA-256-PLUS` (`tls-exporter` channel binding) using `aws-lc-rs`, wrap secret material in `zeroize::Zeroizing`, and compare cryptographic proofs exclusively via `aws_lc_rs::constant_time::verify_slices_are_equal`.

#### Scenario: Valid SCRAM-SHA-256 handshake
- **WHEN** a client completes `client-first-message` and `client-final-message` with the matching password and server nonce
- **THEN** the server verifies the proof in constant time and returns a valid `server-final-message` verifier

#### Scenario: Invalid proof or channel binding mismatch
- **WHEN** a client submits a wrong proof or mismatched `tls-exporter` channel binding data
- **THEN** authentication fails with a generic error without leaking which check failed

---
### Requirement: Isolated fuzz targets for XML and SCRAM
The independent `crates/stanzad/fuzz` workspace SHALL include fuzz targets exercising `xml::reader` and `sasl` against arbitrary byte sequences without panicking.

#### Scenario: Fuzz targets compile in isolated workspace
- **WHEN** the fuzz targets under `crates/stanzad/fuzz/fuzz_targets/` are inspected or built
- **THEN** both `xml_reader` and `sasl_scram` targets exist and exercise the public reader and SCRAM entry points
