-- Phase 3 deterministic schema for XEP-0045 MUC and XEP-0384 PEP/OMEMO storage.
-- All timestamps are supplied explicitly from Rust as UTC epoch milliseconds.
-- Do NOT use CURRENT_TIMESTAMP or other non-deterministic SQL functions.

CREATE TABLE IF NOT EXISTS muc_rooms (
    room_jid TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    owner_jid TEXT NOT NULL,
    max_history INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS muc_affiliations (
    room_jid TEXT NOT NULL,
    bare_jid TEXT NOT NULL,
    affiliation TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (room_jid, bare_jid)
);

CREATE TABLE IF NOT EXISTS muc_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_jid TEXT NOT NULL,
    sender_nick TEXT NOT NULL,
    sender_jid TEXT NOT NULL,
    stanza_xml TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_muc_history_room_id
    ON muc_history (room_jid, id);

CREATE TABLE IF NOT EXISTS pep_items (
    owner_jid TEXT NOT NULL,
    node TEXT NOT NULL,
    item_id TEXT NOT NULL,
    payload_xml TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (owner_jid, node, item_id)
);

CREATE INDEX IF NOT EXISTS idx_pep_items_owner_node
    ON pep_items (owner_jid, node);
