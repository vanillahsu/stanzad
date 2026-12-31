## Purpose

Deliver the working Phase 1 MVP of `stanzad`: TLS/STARTTLS client listeners with optional PROXY protocol v2 support, a typestate C2S session engine, a bounded in-memory stanza router, core IQ/Presence/Message handlers with offline queueing, and graceful stream teardown.

## ADDED Requirements

### Requirement: TLS listeners with ALPN and optional PROXY protocol v2
The server SHALL expose Direct TLS on port 5223 (advertising ALPN `xmpp-client`) and STARTTLS on port 5222 using `rustls` backed exclusively by `aws-lc-rs`. When PROXY protocol v2 is enabled, the server SHALL accept the header only from configured trusted proxy IP CIDRs.

#### Scenario: Untrusted PROXY protocol v2 header rejected
- **WHEN** a connection from a source IP outside the trusted proxy list sends a PROXY protocol v2 preamble
- **THEN** the server rejects or ignores the spoofed address and closes the connection

#### Scenario: Direct TLS advertises xmpp-client ALPN
- **WHEN** a TLS client connects to the Direct TLS listener requesting ALPN `xmpp-client`
- **THEN** the handshake succeeds and negotiates `xmpp-client`

### Requirement: Typestate C2S session lifecycle
The C2S session engine SHALL enforce the ordered lifecycle `Open -> TlsEstablished -> Authenticated -> Bound` via distinct types so unauthenticated or unbound sessions cannot access the stanza router.

#### Scenario: Premature SASL rejected before TLS
- **WHEN** a plaintext client on port 5222 attempts `<auth>` before completing STARTTLS
- **THEN** the server rejects the request and does not advance the session state

#### Scenario: XML policy violation terminates stream
- **WHEN** a client triggers a stanza size or nesting depth limit violation
- **THEN** the server emits a `<policy-violation/>` stream error and closes the connection

### Requirement: Bounded in-memory stanza router
The router SHALL map `BareJid` to active session handles using a bounded outbound channel per session (capacity 256) and SHALL never hold a lock across an `.await` point. Full outbound channels SHALL trigger slow-consumer disconnection rather than unbounded memory growth.

#### Scenario: Slow consumer disconnected safely
- **WHEN** a recipient session stops reading and its outbound queue fills past 256 stanzas
- **THEN** the router drops the slow session handle without blocking other senders

### Requirement: Core IQ, Presence, and 1-on-1 Message handlers
The server SHALL handle `disco#info` (XEP-0030), `ping` (XEP-0199), `roster` get/set/push (RFC 6121), presence broadcast and basic `subscribe`/`subscribed`/`unsubscribe` flows, and 1-on-1 message delivery with offline queueing when no recipient session is online.

#### Scenario: Online message delivery and offline catch-up
- **WHEN** `alice@example.com` sends a message while `bob@example.com` is offline and `bob` subsequently connects and sends initial presence
- **THEN** the message is persisted while offline and delivered to `bob` upon initial presence

#### Scenario: Disco info and ping response
- **WHEN** an active client sends an IQ `ping` or `disco#info` get to the server domain
- **THEN** the server replies with an IQ `result` containing the expected empty pong or supported feature namespaces

### Requirement: Graceful stream shutdown broadcast
On `SIGTERM`, the server drain hook SHALL send `</stream:stream>` to every active C2S session, wait up to the configured drain deadline, shut down `HiqliteStore`, and exit with status `0`.

#### Scenario: Active client receives closing stream tag
- **WHEN** `SIGTERM` is sent while a client session is active
- **THEN** the client receives `</stream:stream>` before the socket closes and the server exits with code `0`
