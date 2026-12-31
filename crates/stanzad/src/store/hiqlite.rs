use std::path::Path;
use std::time::Duration;

use hiqlite::{Client, Node, NodeConfig, Param};
use rust_embed::Embed;

use crate::jid::BareJid;
use crate::sasl::ScramCredential;
use crate::store::{
    AccountRecord, FastTokenRecord, MamMessage, MamPage, MamQuery, MucAffiliation, MucHistoryEntry,
    MucRoom, OfflineMessage, PepItem, RosterItem, RosterSubscription, Store, StoreError,
    StoreFuture,
};

#[derive(Embed)]
#[folder = "../../migrations"]
#[include = "[0-9]*.sql"]
struct Migrations;

const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

fn map_hiqlite_err(err: hiqlite::Error) -> StoreError {
    let msg = err.to_string();
    if msg.contains("UNIQUE constraint failed") || msg.contains("PRIMARY KEY constraint failed") {
        StoreError::AlreadyExists(msg)
    } else {
        StoreError::Backend(msg)
    }
}

fn parse_account_row(mut row: hiqlite::Row<'_>) -> Result<AccountRecord, StoreError> {
    let bare_jid_str: String = row.get("bare_jid");
    let salt: Vec<u8> = row.get("scram_salt");
    let iterations_i64: i64 = row.get("scram_iterations");
    let stored_key: Vec<u8> = row.get("scram_stored_key");
    let server_key: Vec<u8> = row.get("scram_server_key");
    let created_at_ms: i64 = row.get("created_at_ms");
    let updated_at_ms: i64 = row.get("updated_at_ms");

    let jid = BareJid::parse(&bare_jid_str).map_err(|err| {
        StoreError::InvalidData(format!("invalid bare_jid '{bare_jid_str}': {err}"))
    })?;
    let iterations = u32::try_from(iterations_i64).map_err(|_| {
        StoreError::InvalidData(format!("invalid scram_iterations: {iterations_i64}"))
    })?;

    Ok(AccountRecord {
        jid,
        credential: ScramCredential {
            salt,
            iterations,
            stored_key,
            server_key,
        },
        created_at_ms,
        updated_at_ms,
    })
}

fn parse_roster_row(mut row: hiqlite::Row<'_>) -> Result<RosterItem, StoreError> {
    let contact_str: String = row.get("contact_jid");
    let name: Option<String> = row.get("name");
    let subscription_str: String = row.get("subscription");
    let groups_json: String = row.get("groups_json");
    let updated_at_ms: i64 = row.get("updated_at_ms");

    let jid = BareJid::parse(&contact_str).map_err(|err| {
        StoreError::InvalidData(format!("invalid contact_jid '{contact_str}': {err}"))
    })?;
    let subscription = RosterSubscription::parse(&subscription_str)?;
    let groups: Vec<String> = serde_json::from_str(&groups_json).map_err(|err| {
        StoreError::InvalidData(format!("invalid groups_json '{groups_json}': {err}"))
    })?;

    Ok(RosterItem {
        jid,
        name,
        subscription,
        groups,
        updated_at_ms,
    })
}

fn parse_offline_row(mut row: hiqlite::Row<'_>) -> Result<OfflineMessage, StoreError> {
    let id: i64 = row.get("id");
    let recipient_str: String = row.get("recipient_jid");
    let sender_str: String = row.get("sender_jid");
    let stanza_xml: String = row.get("stanza_xml");
    let created_at_ms: i64 = row.get("created_at_ms");

    let recipient_jid = BareJid::parse(&recipient_str).map_err(|err| {
        StoreError::InvalidData(format!("invalid recipient_jid '{recipient_str}': {err}"))
    })?;
    let sender_jid = BareJid::parse(&sender_str).map_err(|err| {
        StoreError::InvalidData(format!("invalid sender_jid '{sender_str}': {err}"))
    })?;

    Ok(OfflineMessage {
        id,
        recipient_jid,
        sender_jid,
        stanza_xml,
        created_at_ms,
    })
}

fn parse_mam_row(mut row: hiqlite::Row<'_>) -> Result<MamMessage, StoreError> {
    let id: i64 = row.get("id");
    let stanza_id: String = row.get("stanza_id");
    let owner_str: String = row.get("owner_jid");
    let peer_str: String = row.get("peer_jid");
    let direction: String = row.get("direction");
    let stanza_xml: String = row.get("stanza_xml");
    let created_at_ms: i64 = row.get("created_at_ms");

    let owner_jid = BareJid::parse(&owner_str).map_err(|err| {
        StoreError::InvalidData(format!("invalid owner_jid '{owner_str}': {err}"))
    })?;
    let peer_jid = BareJid::parse(&peer_str)
        .map_err(|err| StoreError::InvalidData(format!("invalid peer_jid '{peer_str}': {err}")))?;

    Ok(MamMessage {
        id,
        stanza_id,
        owner_jid,
        peer_jid,
        direction,
        stanza_xml,
        created_at_ms,
    })
}

fn parse_fast_token_row(mut row: hiqlite::Row<'_>) -> Result<FastTokenRecord, StoreError> {
    let hash_vec: Vec<u8> = row.get("token_hash");
    let token_hash: [u8; 32] = hash_vec
        .try_into()
        .map_err(|_| StoreError::InvalidData("invalid fast token_hash length".to_string()))?;
    let bare_str: String = row.get("bare_jid");
    let bare_jid = BareJid::parse(&bare_str)
        .map_err(|err| StoreError::InvalidData(format!("invalid bare_jid '{bare_str}': {err}")))?;
    let expires_at_ms: i64 = row.get("expires_at_ms");
    let created_at_ms: i64 = row.get("created_at_ms");

    Ok(FastTokenRecord {
        token_hash,
        bare_jid,
        expires_at_ms,
        created_at_ms,
    })
}

/// Returns the list of embedded migration file names (strictly `[0-9]*.sql`).
pub fn embedded_migration_names() -> Vec<String> {
    let mut names: Vec<String> = Migrations::iter().map(|n| n.into_owned()).collect();
    names.sort();
    names
}

/// Embedded `hiqlite` Raft SQLite implementation of [`Store`].
#[derive(Clone)]
pub struct HiqliteStore {
    client: Client,
}

impl HiqliteStore {
    /// Starts an embedded `hiqlite` node from an existing [`NodeConfig`] and runs deterministic
    /// SQL migrations embedded via `rust-embed`.
    pub async fn start(node_config: NodeConfig) -> Result<Self, StoreError> {
        let client = hiqlite::start_node(node_config)
            .await
            .map_err(map_hiqlite_err)?;
        client
            .try_migrate::<Migrations>()
            .await
            .map_err(map_hiqlite_err)?;
        Ok(Self { client })
    }

    /// Convenience constructor for a single-node local `hiqlite` instance using `data_dir`.
    pub async fn start_single_node(
        data_dir: &Path,
        raft_addr: &str,
        api_addr: &str,
        secret_raft: String,
        secret_api: String,
    ) -> Result<Self, StoreError> {
        let cfg = NodeConfig {
            node_id: 1,
            nodes: vec![Node {
                id: 1,
                addr_raft: raft_addr.to_string(),
                addr_api: api_addr.to_string(),
            }],
            data_dir: data_dir.to_string_lossy().into_owned().into(),
            filename_db: "stanzad.db".into(),
            secret_raft,
            secret_api,
            raft_config: NodeConfig::default_raft_config(10_000),
            ..Default::default()
        };
        Self::start(cfg).await
    }

    /// Wraps an already-running `hiqlite::Client` without re-running startup.
    pub fn from_client(client: Client) -> Self {
        Self { client }
    }

    /// Shuts down the embedded `hiqlite` node with a bounded timeout.
    pub async fn shutdown(&self) -> Result<(), StoreError> {
        self.shutdown_with_timeout(DEFAULT_SHUTDOWN_TIMEOUT).await
    }

    pub async fn shutdown_with_timeout(&self, timeout: Duration) -> Result<(), StoreError> {
        match tokio::time::timeout(timeout, self.client.shutdown()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(map_hiqlite_err(err)),
            Err(_) => Err(StoreError::Backend(format!(
                "hiqlite shutdown timed out after {}ms",
                timeout.as_millis()
            ))),
        }
    }
}

impl Store for HiqliteStore {
    fn create_account<'a>(
        &'a self,
        jid: &'a BareJid,
        mut credential: ScramCredential,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let iterations = i64::from(credential.iterations);
            let salt = std::mem::take(&mut credential.salt);
            let stored_key = std::mem::take(&mut credential.stored_key);
            let server_key = std::mem::take(&mut credential.server_key);
            self.client
                .execute(
                    "INSERT INTO accounts \
                     (bare_jid, scram_salt, scram_iterations, scram_stored_key, scram_server_key, \
                      created_at_ms, updated_at_ms) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    vec![
                        Param::Text(jid.as_str().to_string()),
                        Param::Blob(salt),
                        Param::Integer(iterations),
                        Param::Blob(stored_key),
                        Param::Blob(server_key),
                        Param::Integer(now_ms),
                        Param::Integer(now_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(())
        })
    }

    fn get_account<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Option<AccountRecord>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT bare_jid, scram_salt, scram_iterations, scram_stored_key, \
                     scram_server_key, created_at_ms, updated_at_ms \
                     FROM accounts WHERE bare_jid = $1",
                    vec![Param::Text(jid.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let Some(row) = rows.into_iter().next() else {
                return Ok(None);
            };
            parse_account_row(row).map(Some)
        })
    }

    fn update_password<'a>(
        &'a self,
        jid: &'a BareJid,
        mut credential: ScramCredential,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let iterations = i64::from(credential.iterations);
            let salt = std::mem::take(&mut credential.salt);
            let stored_key = std::mem::take(&mut credential.stored_key);
            let server_key = std::mem::take(&mut credential.server_key);
            let affected = self
                .client
                .execute(
                    "UPDATE accounts \
                     SET scram_salt = $1, scram_iterations = $2, scram_stored_key = $3, \
                         scram_server_key = $4, updated_at_ms = $5 \
                     WHERE bare_jid = $6",
                    vec![
                        Param::Blob(salt),
                        Param::Integer(iterations),
                        Param::Blob(stored_key),
                        Param::Blob(server_key),
                        Param::Integer(now_ms),
                        Param::Text(jid.as_str().to_string()),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            if affected == 0 {
                return Err(StoreError::NotFound(jid.as_str().to_string()));
            }
            Ok(())
        })
    }

    fn upsert_roster_item<'a>(
        &'a self,
        owner: &'a BareJid,
        item: RosterItem,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let groups_json = serde_json::to_string(&item.groups).map_err(|err| {
                StoreError::InvalidData(format!("failed to serialize groups: {err}"))
            })?;
            self.client
                .execute(
                    "INSERT INTO roster_items \
                     (owner_jid, contact_jid, name, subscription, groups_json, updated_at_ms) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT(owner_jid, contact_jid) DO UPDATE SET \
                         name = excluded.name, \
                         subscription = excluded.subscription, \
                         groups_json = excluded.groups_json, \
                         updated_at_ms = excluded.updated_at_ms",
                    vec![
                        Param::Text(owner.as_str().to_string()),
                        Param::Text(item.jid.as_str().to_string()),
                        item.name.map_or(Param::Null, Param::Text),
                        Param::Text(item.subscription.as_str().to_string()),
                        Param::Text(groups_json),
                        Param::Integer(item.updated_at_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(())
        })
    }

    fn list_roster<'a>(&'a self, owner: &'a BareJid) -> StoreFuture<'a, Vec<RosterItem>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT contact_jid, name, subscription, groups_json, updated_at_ms \
                     FROM roster_items \
                     WHERE owner_jid = $1 \
                     ORDER BY contact_jid ASC",
                    vec![Param::Text(owner.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let mut items = Vec::with_capacity(rows.len());
            for row in rows {
                items.push(parse_roster_row(row)?);
            }
            Ok(items)
        })
    }

    fn delete_roster_item<'a>(
        &'a self,
        owner: &'a BareJid,
        contact: &'a BareJid,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let affected = self
                .client
                .execute(
                    "DELETE FROM roster_items WHERE owner_jid = $1 AND contact_jid = $2",
                    vec![
                        Param::Text(owner.as_str().to_string()),
                        Param::Text(contact.as_str().to_string()),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected > 0)
        })
    }

    fn enqueue_offline<'a>(
        &'a self,
        recipient: &'a BareJid,
        sender: &'a BareJid,
        stanza_xml: String,
        now_ms: i64,
    ) -> StoreFuture<'a, i64> {
        Box::pin(async move {
            let mut row = self
                .client
                .execute_returning_one(
                    "INSERT INTO offline_messages \
                     (recipient_jid, sender_jid, stanza_xml, created_at_ms) \
                     VALUES ($1, $2, $3, $4) \
                     RETURNING id",
                    vec![
                        Param::Text(recipient.as_str().to_string()),
                        Param::Text(sender.as_str().to_string()),
                        Param::Text(stanza_xml),
                        Param::Integer(now_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let id: i64 = row.get("id");
            Ok(id)
        })
    }

    fn drain_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>> {
        Box::pin(async move {
            // SQLite deletes rows atomically in a single statement. Ordering explicitly in Rust
            // guarantees FIFO order by autoincrement id regardless of SQLite's RETURNING order.
            let rows = self
                .client
                .execute_returning(
                    "DELETE FROM offline_messages \
                     WHERE recipient_jid = $1 \
                     RETURNING id, recipient_jid, sender_jid, stanza_xml, created_at_ms",
                    vec![Param::Text(recipient.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let mut messages = Vec::with_capacity(rows.len());
            for row_res in rows {
                let row = row_res.map_err(map_hiqlite_err)?;
                messages.push(parse_offline_row(row)?);
            }
            messages.sort_by_key(|m| m.id);
            Ok(messages)
        })
    }

    fn append_mam_batch<'a>(&'a self, messages: Vec<MamMessage>) -> StoreFuture<'a, Vec<i64>> {
        Box::pin(async move {
            let mut ids = Vec::with_capacity(messages.len());
            for msg in messages {
                let mut row = self
                    .client
                    .execute_returning_one(
                        "INSERT INTO mam_messages \
                         (stanza_id, owner_jid, peer_jid, direction, stanza_xml, created_at_ms) \
                         VALUES ($1, $2, $3, $4, $5, $6) \
                         RETURNING id",
                        vec![
                            Param::Text(msg.stanza_id),
                            Param::Text(msg.owner_jid.as_str().to_string()),
                            Param::Text(msg.peer_jid.as_str().to_string()),
                            Param::Text(msg.direction),
                            Param::Text(msg.stanza_xml),
                            Param::Integer(msg.created_at_ms),
                        ],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                let id: i64 = row.get("id");
                ids.push(id);
            }
            Ok(ids)
        })
    }

    fn query_mam<'a>(&'a self, query: &'a MamQuery) -> StoreFuture<'a, MamPage> {
        Box::pin(async move {
            let mut base_clauses = vec!["owner_jid = $1".to_string()];
            let mut base_params = vec![Param::Text(query.owner_jid.as_str().to_string())];
            let mut idx = 2_usize;

            if let Some(ref with) = query.with {
                base_clauses.push(format!("peer_jid = ${idx}"));
                base_params.push(Param::Text(with.as_str().to_string()));
                idx += 1;
            }
            if let Some(start_ms) = query.start_ms {
                base_clauses.push(format!("created_at_ms >= ${idx}"));
                base_params.push(Param::Integer(start_ms));
                idx += 1;
            }
            if let Some(end_ms) = query.end_ms {
                base_clauses.push(format!("created_at_ms <= ${idx}"));
                base_params.push(Param::Integer(end_ms));
                idx += 1;
            }

            let count_sql = format!(
                "SELECT COUNT(*) AS cnt FROM mam_messages WHERE {}",
                base_clauses.join(" AND ")
            );
            let count_rows = self
                .client
                .query_raw(count_sql, base_params.clone())
                .await
                .map_err(map_hiqlite_err)?;
            let count: usize = match count_rows.into_iter().next() {
                Some(mut r) => {
                    let c: i64 = r.get("cnt");
                    usize::try_from(c).unwrap_or(0)
                }
                None => 0,
            };

            let mut page_clauses = base_clauses;
            let mut page_params = base_params;
            if let Some(after_id) = query.after_id {
                page_clauses.push(format!("id > ${idx}"));
                page_params.push(Param::Integer(after_id));
                idx += 1;
            }
            if let Some(before_id) = query.before_id {
                page_clauses.push(format!("id < ${idx}"));
                page_params.push(Param::Integer(before_id));
                idx += 1;
            }

            let reverse = query.before_last || query.before_id.is_some();
            let order = if reverse {
                "ORDER BY created_at_ms DESC, id DESC"
            } else {
                "ORDER BY created_at_ms ASC, id ASC"
            };
            let limit_plus_one = i64::try_from(query.max.saturating_add(1)).unwrap_or(i64::MAX);
            page_params.push(Param::Integer(limit_plus_one));

            let sql = format!(
                "SELECT id, stanza_id, owner_jid, peer_jid, direction, stanza_xml, created_at_ms \
                 FROM mam_messages WHERE {} {order} LIMIT ${idx}",
                page_clauses.join(" AND ")
            );
            let rows = self
                .client
                .query_raw(sql, page_params)
                .await
                .map_err(map_hiqlite_err)?;

            let mut messages = Vec::with_capacity(rows.len());
            for row in rows {
                messages.push(parse_mam_row(row)?);
            }
            let complete = messages.len() <= query.max;
            if messages.len() > query.max {
                messages.truncate(query.max);
            }
            if reverse {
                messages.reverse();
            }

            let first_id = messages.first().map(|m| m.id);
            let last_id = messages.last().map(|m| m.id);
            Ok(MamPage {
                messages,
                complete,
                first_id,
                last_id,
                count,
            })
        })
    }

    fn store_fast_token<'a>(&'a self, record: FastTokenRecord) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.client
                .execute(
                    "INSERT INTO fast_tokens (token_hash, bare_jid, expires_at_ms, created_at_ms) \
                     VALUES ($1, $2, $3, $4) \
                     ON CONFLICT(token_hash) DO UPDATE SET \
                         bare_jid = excluded.bare_jid, \
                         expires_at_ms = excluded.expires_at_ms, \
                         created_at_ms = excluded.created_at_ms",
                    vec![
                        Param::Blob(record.token_hash.to_vec()),
                        Param::Text(record.bare_jid.as_str().to_string()),
                        Param::Integer(record.expires_at_ms),
                        Param::Integer(record.created_at_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(())
        })
    }

    fn list_fast_tokens<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Vec<FastTokenRecord>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT token_hash, bare_jid, expires_at_ms, created_at_ms \
                     FROM fast_tokens WHERE bare_jid = $1",
                    vec![Param::Text(jid.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(parse_fast_token_row(row)?);
            }
            Ok(out)
        })
    }

    fn delete_fast_token<'a>(&'a self, token_hash: &'a [u8; 32]) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let affected = self
                .client
                .execute(
                    "DELETE FROM fast_tokens WHERE token_hash = $1",
                    vec![Param::Blob(token_hash.to_vec())],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected > 0)
        })
    }

    fn prune_expired_fast_tokens<'a>(&'a self, now_ms: i64) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            let affected = self
                .client
                .execute(
                    "DELETE FROM fast_tokens WHERE expires_at_ms <= $1",
                    vec![Param::Integer(now_ms)],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected)
        })
    }

    fn upsert_muc_room<'a>(&'a self, room: MucRoom) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let max_history = i64::try_from(room.max_history).unwrap_or(50);
            self.client
                .execute(
                    "INSERT INTO muc_rooms (room_jid, name, owner_jid, max_history, created_at_ms) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT(room_jid) DO UPDATE SET \
                         name = excluded.name, \
                         owner_jid = excluded.owner_jid, \
                         max_history = excluded.max_history",
                    vec![
                        Param::Text(room.room_jid.as_str().to_owned()),
                        Param::Text(room.name),
                        Param::Text(room.owner_jid.as_str().to_owned()),
                        Param::Integer(max_history),
                        Param::Integer(room.created_at_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(())
        })
    }

    fn get_muc_room<'a>(&'a self, room_jid: &'a BareJid) -> StoreFuture<'a, Option<MucRoom>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT room_jid, name, owner_jid, max_history, created_at_ms \
                     FROM muc_rooms WHERE room_jid = $1",
                    vec![Param::Text(room_jid.as_str().to_owned())],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let Some(mut row) = rows.into_iter().next() else {
                return Ok(None);
            };
            let room_str: String = row.get("room_jid");
            let name: String = row.get("name");
            let owner_str: String = row.get("owner_jid");
            let max_history_i64: i64 = row.get("max_history");
            let created_at_ms: i64 = row.get("created_at_ms");
            Ok(Some(MucRoom {
                room_jid: BareJid::parse(&room_str)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))?,
                name,
                owner_jid: BareJid::parse(&owner_str)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))?,
                max_history: usize::try_from(max_history_i64).unwrap_or(50),
                created_at_ms,
            }))
        })
    }

    fn set_muc_affiliation<'a>(
        &'a self,
        room_jid: &'a BareJid,
        bare_jid: &'a BareJid,
        affiliation: MucAffiliation,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.client
                .execute(
                    "INSERT INTO muc_affiliations (room_jid, bare_jid, affiliation, updated_at_ms) \
                     VALUES ($1, $2, $3, $4) \
                     ON CONFLICT(room_jid, bare_jid) DO UPDATE SET \
                         affiliation = excluded.affiliation, \
                         updated_at_ms = excluded.updated_at_ms",
                    vec![
                        Param::Text(room_jid.as_str().to_owned()),
                        Param::Text(bare_jid.as_str().to_owned()),
                        Param::Text(affiliation.as_str().to_owned()),
                        Param::Integer(now_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(())
        })
    }

    fn get_muc_affiliation<'a>(
        &'a self,
        room_jid: &'a BareJid,
        bare_jid: &'a BareJid,
    ) -> StoreFuture<'a, MucAffiliation> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT affiliation FROM muc_affiliations WHERE room_jid = $1 AND bare_jid = $2",
                    vec![
                        Param::Text(room_jid.as_str().to_owned()),
                        Param::Text(bare_jid.as_str().to_owned()),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let Some(mut row) = rows.into_iter().next() else {
                return Ok(MucAffiliation::None);
            };
            let aff_str: String = row.get("affiliation");
            MucAffiliation::parse(&aff_str)
        })
    }

    fn append_muc_history<'a>(&'a self, entry: MucHistoryEntry) -> StoreFuture<'a, i64> {
        Box::pin(async move {
            let mut row = self
                .client
                .execute_returning_one(
                    "INSERT INTO muc_history \
                     (room_jid, sender_nick, sender_jid, stanza_xml, created_at_ms) \
                     VALUES ($1, $2, $3, $4, $5) \
                     RETURNING id",
                    vec![
                        Param::Text(entry.room_jid.as_str().to_owned()),
                        Param::Text(entry.sender_nick),
                        Param::Text(entry.sender_jid.as_str().to_owned()),
                        Param::Text(entry.stanza_xml),
                        Param::Integer(entry.created_at_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let id: i64 = row.get("id");
            Ok(id)
        })
    }

    fn load_muc_history<'a>(
        &'a self,
        room_jid: &'a BareJid,
        max_stanzas: usize,
    ) -> StoreFuture<'a, Vec<MucHistoryEntry>> {
        Box::pin(async move {
            let limit = i64::try_from(max_stanzas).unwrap_or(50);
            let rows = self
                .client
                .query_raw(
                    "SELECT id, room_jid, sender_nick, sender_jid, stanza_xml, created_at_ms \
                     FROM muc_history WHERE room_jid = $1 ORDER BY id DESC LIMIT $2",
                    vec![
                        Param::Text(room_jid.as_str().to_owned()),
                        Param::Integer(limit),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let mut entries = Vec::with_capacity(rows.len());
            for mut row in rows {
                let room_str: String = row.get("room_jid");
                let sender_str: String = row.get("sender_jid");
                entries.push(MucHistoryEntry {
                    id: row.get("id"),
                    room_jid: BareJid::parse(&room_str)
                        .map_err(|e| StoreError::InvalidData(e.to_string()))?,
                    sender_nick: row.get("sender_nick"),
                    sender_jid: BareJid::parse(&sender_str)
                        .map_err(|e| StoreError::InvalidData(e.to_string()))?,
                    stanza_xml: row.get("stanza_xml"),
                    created_at_ms: row.get("created_at_ms"),
                });
            }
            entries.reverse();
            Ok(entries)
        })
    }

    fn put_pep_item<'a>(&'a self, item: PepItem) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.client
                .execute(
                    "INSERT INTO pep_items (owner_jid, node, item_id, payload_xml, updated_at_ms) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT(owner_jid, node, item_id) DO UPDATE SET \
                         payload_xml = excluded.payload_xml, \
                         updated_at_ms = excluded.updated_at_ms",
                    vec![
                        Param::Text(item.owner_jid.as_str().to_owned()),
                        Param::Text(item.node),
                        Param::Text(item.item_id),
                        Param::Text(item.payload_xml),
                        Param::Integer(item.updated_at_ms),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            Ok(())
        })
    }

    fn get_pep_item<'a>(
        &'a self,
        owner: &'a BareJid,
        node: &'a str,
        item_id: &'a str,
    ) -> StoreFuture<'a, Option<PepItem>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT owner_jid, node, item_id, payload_xml, updated_at_ms \
                     FROM pep_items WHERE owner_jid = $1 AND node = $2 AND item_id = $3",
                    vec![
                        Param::Text(owner.as_str().to_owned()),
                        Param::Text(node.to_owned()),
                        Param::Text(item_id.to_owned()),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let Some(mut row) = rows.into_iter().next() else {
                return Ok(None);
            };
            let owner_str: String = row.get("owner_jid");
            Ok(Some(PepItem {
                owner_jid: BareJid::parse(&owner_str)
                    .map_err(|e| StoreError::InvalidData(e.to_string()))?,
                node: row.get("node"),
                item_id: row.get("item_id"),
                payload_xml: row.get("payload_xml"),
                updated_at_ms: row.get("updated_at_ms"),
            }))
        })
    }

    fn list_pep_items<'a>(
        &'a self,
        owner: &'a BareJid,
        node: &'a str,
    ) -> StoreFuture<'a, Vec<PepItem>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT owner_jid, node, item_id, payload_xml, updated_at_ms \
                     FROM pep_items WHERE owner_jid = $1 AND node = $2",
                    vec![
                        Param::Text(owner.as_str().to_owned()),
                        Param::Text(node.to_owned()),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let mut items = Vec::with_capacity(rows.len());
            for mut row in rows {
                let owner_str: String = row.get("owner_jid");
                items.push(PepItem {
                    owner_jid: BareJid::parse(&owner_str)
                        .map_err(|e| StoreError::InvalidData(e.to_string()))?,
                    node: row.get("node"),
                    item_id: row.get("item_id"),
                    payload_xml: row.get("payload_xml"),
                    updated_at_ms: row.get("updated_at_ms"),
                });
            }
            Ok(items)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;
    use crate::store::run_store_contract;
    use crate::test_support::Must;

    fn pick_free_addr() -> Result<String, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        Ok(addr.to_string())
    }

    #[test]
    fn embedded_migrations_only_include_numbered_sql() -> Result<(), String> {
        let names = embedded_migration_names();
        assert_eq!(
            names,
            vec![
                "1_init.sql".to_string(),
                "2_mam.sql".to_string(),
                "3_muc_pep.sql".to_string(),
            ]
        );
        assert!(
            !names
                .iter()
                .any(|n| n.starts_with("._") || n.contains(".DS_Store"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn hiqlite_store_passes_contract() -> Result<(), String> {
        let dir = tempfile::tempdir().must()?;
        let raft_addr = pick_free_addr()?;
        let api_addr = pick_free_addr()?;
        let store = HiqliteStore::start_single_node(
            dir.path(),
            &raft_addr,
            &api_addr,
            "stanzad-test-raft-secret-012345".to_string(),
            "stanzad-test-api-secret-0123456".to_string(),
        )
        .await
        .must()?;

        let res = run_store_contract(&store).await;
        store.shutdown().await.must()?;
        res
    }
}
