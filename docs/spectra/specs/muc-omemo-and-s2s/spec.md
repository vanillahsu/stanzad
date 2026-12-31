# muc-omemo-and-s2s Specification

## Purpose

Complete modern XMPP ecosystem capabilities with Multi-User Chat (XEP-0045), PEP storage for OMEMO end-to-end encryption (XEP-0384), strict-TLS SRV-based S2S federation without legacy dialback, and STUN/TURN credential discovery (XEP-0215).

## Requirements

### Requirement: Multi-User Chat room lifecycle and permissions
The server SHALL implement XEP-0045 rooms persisting room metadata and affiliations in `hiqlite` (`migrations/3_muc_pep.sql`) while keeping live occupants in memory, enforcing affiliation permissions and replaying recent room history on join.

#### Scenario: Outcast rejected and member receives broadcast
- **WHEN** a member joins a room and sends a groupchat message while an outcast attempts to join
- **THEN** the outcast receives a `<forbidden/>` error and all joined occupants receive the member's broadcast message

---
### Requirement: PEP storage for OMEMO key bundles
The server SHALL support PEP publish, retrieve, and notification semantics sufficient for XEP-0384 OMEMO device lists and pre-key bundles without ever accessing message plaintext.

#### Scenario: Contact retrieves published OMEMO bundle
- **WHEN** `alice` publishes an OMEMO device list and bundle and an authorized contact requests it
- **THEN** the server returns the stored bundle verbatim and notifies subscribed contacts on updates

---
### Requirement: Strict-TLS S2S federation without dialback
The S2S engine SHALL resolve remote domains via `_xmpps-server._tcp` and `_xmpp-server._tcp` SRV records using `hickory-resolver`, enforce strict TLS certificate validation against the remote domain, and authenticate via SASL `EXTERNAL` without supporting legacy dialback.

#### Scenario: Invalid S2S certificate rejected
- **WHEN** a remote domain presents a TLS certificate that fails domain or trust validation
- **THEN** the server aborts the S2S session without falling back to dialback

---
### Requirement: XEP-0215 external service discovery
The server SHALL reply to XEP-0215 IQ requests with configured STUN/TURN endpoints and time-limited HMAC credentials derived from a zeroized shared secret.

#### Scenario: TURN credentials include expiry timestamp
- **WHEN** an active client sends an XEP-0215 `<services>` request
- **THEN** the server returns configured TURN entries with time-bounded `username` and HMAC-derived `password`
