# mobile-resilience-and-mam Specification

## Purpose

Add modern mobile XMPP resilience and synchronization capabilities—Stream Management (XEP-0198), Client State Indication (XEP-0352), Message Carbons (XEP-0280), Message Archive Management with RSM pagination (XEP-0313), and SASL2/FAST rapid reconnection (XEP-0388, XEP-0484).

## Requirements

### Requirement: In-memory Stream Management with resumption
The server SHALL implement XEP-0198 using bounded in-memory unacknowledged queues (never persisted in Raft), supporting `<enable resume="true"/>`, `<r/>`, `<a/>`, and `<resume h="..." previd="..."/>` with TTL expiration.

#### Scenario: Resume replays unacknowledged outbound stanzas
- **WHEN** a client disconnects before acknowledging two outbound messages and resumes within the TTL with matching `previd` and `h`
- **THEN** the server replays only the unacknowledged messages and resumes sequence counting cleanly

---
### Requirement: Client State Indication throttling
The server SHALL implement XEP-0352 so sessions marked `inactive` defer non-urgent presence broadcasts while continuing to accept critical message deliveries.

#### Scenario: Inactive session defers presence updates
- **WHEN** a session sends `<inactive/>` and a contact updates presence
- **THEN** the server suppresses immediate presence traffic until the session returns to `<active/>`

---
### Requirement: Message Carbons multi-device sync
The server SHALL implement XEP-0280 by forwarding `<sent>` and `<received>` carbon wrappers to other carbon-enabled sessions of the same `BareJid` for 1-on-1 messages.

#### Scenario: Second device receives carbon copy
- **WHEN** `alice` has two carbon-enabled sessions and receives a message from `bob`
- **THEN** both sessions observe the message without duplicating delivery to the originally addressed full JID

---
### Requirement: Message Archive Management with RSM pagination
The server SHALL implement XEP-0313 backed by `migrations/2_mam.sql` with composite indexes, caller-supplied timestamps, and batched writes, supporting `with`, `start`, `end`, and RSM (`before`, `after`, `max`) filters.

#### Scenario: Paginated MAM query returns bounded slice
- **WHEN** a client queries MAM with `with=bob@example.com` and `max=2` across 5 archived messages
- **THEN** the server returns 2 messages plus `<fin complete="false">` and a valid RSM cursor for the next page

---
### Requirement: SASL2 and FAST rapid reconnection
The server SHALL support XEP-0388 (SASL2) inline authentication and XEP-0484 (FAST) short-lived tokens stored strictly as cryptographic hashes and verified in constant time.

#### Scenario: Valid FAST token authenticates and expired token fails
- **WHEN** a client reconnects using an unexpired FAST token versus an expired or revoked token
- **THEN** the valid token completes authentication and the expired token is rejected
