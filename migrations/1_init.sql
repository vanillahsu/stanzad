-- Initial deterministic schema for stanzad.
-- All timestamp columns are passed explicitly from Rust as UTC epoch milliseconds.
-- Do NOT use CURRENT_TIMESTAMP or other non-deterministic SQL functions.

CREATE TABLE IF NOT EXISTS accounts (
    bare_jid TEXT PRIMARY KEY NOT NULL,
    scram_salt BLOB NOT NULL,
    scram_iterations INTEGER NOT NULL,
    scram_stored_key BLOB NOT NULL,
    scram_server_key BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS roster_items (
    owner_jid TEXT NOT NULL,
    contact_jid TEXT NOT NULL,
    name TEXT,
    subscription TEXT NOT NULL,
    groups_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (owner_jid, contact_jid)
);

CREATE TABLE IF NOT EXISTS offline_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient_jid TEXT NOT NULL,
    sender_jid TEXT NOT NULL,
    stanza_xml TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_offline_messages_recipient
    ON offline_messages (recipient_jid, id);
