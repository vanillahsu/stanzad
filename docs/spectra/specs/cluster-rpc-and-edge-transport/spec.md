# cluster-rpc-and-edge-transport Specification

## Purpose

Enable multi-node `stanzad` clustering via inter-node mTLS stanza forwarding, direct-to-S3/SeaweedFS file uploads (XEP-0363), privacy-preserving mobile push triggers (XEP-0357), and RFC 7395 WebSocket C2S connectivity.

## Requirements

### Requirement: Inter-node mTLS stanza forwarding
Nodes in a `hiqlite` cluster SHALL exchange remote stanzas over authenticated mTLS links with bounded queues and timeouts, keeping active session and presence state strictly in local memory rather than Raft.

#### Scenario: Cross-node message delivery
- **WHEN** `alice` is connected to Node 1 and sends a message to `bob` connected to Node 2
- **THEN** Node 1 forwards the stanza over mTLS to Node 2 and `bob` receives it without L7 XML inspection at the frontend

---
### Requirement: XEP-0363 presigned upload slots
The server SHALL handle XEP-0363 upload slot requests by validating size limits and issuing short-lived presigned PUT/GET URLs for S3 or SeaweedFS without proxying binary payloads through XML streams.

#### Scenario: Oversized upload slot rejected
- **WHEN** a client requests an upload slot exceeding the configured maximum byte size
- **THEN** the server rejects the request with a `<not-acceptable/>` error stanza

---
### Requirement: XEP-0357 privacy-preserving push notifications
The server SHALL emit minimal XEP-0357 wake-up notifications through an asynchronous bounded queue when messages arrive for offline push-registered accounts, omitting plaintext message bodies.

#### Scenario: Push notification omits message content
- **WHEN** a message arrives for an offline account with push enabled
- **THEN** the dispatched notification triggers wake-up without embedding the message body text

---
### Requirement: RFC 7395 WebSocket C2S transport
The server SHALL accept XMPP over WebSocket on `/xmpp-websocket` using the `xmpp` subprotocol and feed frames into the same bounded XML and typestate C2S session pipeline.

#### Scenario: WebSocket client completes login
- **WHEN** a client connects to `/xmpp-websocket` with subprotocol `xmpp` and performs SASL + Bind
- **THEN** the session reaches the `Bound` state identically to direct TLS connections
