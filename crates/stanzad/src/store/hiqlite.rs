use std::path::Path;
use std::time::Duration;

use hiqlite::{Client, Node, NodeConfig, Param};
use rust_embed::Embed;

use crate::jid::BareJid;
use crate::sasl::ScramCredential;
use crate::store::{
    AccountRecord, FastTokenRecord, MamMessage, MamPage, MamQuery, MucAffiliation, MucHistoryEntry,
    MucRoom, OfflineEnqueueItem, OfflineMessage, OfflinePageCursor, OfflinePageResult, PepItem,
    RosterItem, RosterSubscription, Store, StoreError, StoreFuture, chunk_offline_items,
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
    let receive_seq: i64 = row.get("receive_seq");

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
        receive_seq,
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

/// Returns the highest embedded SQL migration ID supported by this build.
pub fn current_max_migration_id() -> u32 {
    embedded_migration_names()
        .into_iter()
        .filter_map(|name| name.split('_').next()?.parse::<u32>().ok())
        .max()
        .unwrap_or(0)
}

/// Embedded `hiqlite` Raft SQLite implementation of [`Store`].
#[derive(Clone)]
pub struct HiqliteStore {
    client: Client,
}

impl HiqliteStore {
    /// Builds a `NodeConfig` with hiqlite's built-in backup cron disabled via an
    /// impossible Feb 30 schedule (`0 0 0 30 2 * *`, for which `cron::Schedule::upcoming`
    /// yields `None` so hiqlite's internal cron task never triggers a backup).
    ///
    /// Also enforces the `HQL_*` environment guard both BEFORE and AFTER
    /// `NodeConfig::from_toml` (which invokes `dotenvy::dotenv()`), and writes the
    /// temporary TOML file inside `node_config.data_dir` with `create_new` + `0600`
    /// (never using the system temp directory).
    async fn apply_disabled_hiqlite_cron(node_config: &mut NodeConfig) -> Result<(), StoreError> {
        crate::backup::reject_forbidden_hql_env().map_err(StoreError::Backend)?;

        let data_dir = Path::new(node_config.data_dir.as_ref());
        let toml_body = "[hiqlite]\n\
            node_id = 1\n\
            nodes = [\"1 127.0.0.1:8100 127.0.0.1:8200\"]\n\
            secret_raft = \"stanzad-cron-placeholder-secret-1\"\n\
            secret_api = \"stanzad-cron-placeholder-secret-2\"\n\
            backup_cron = \"0 0 0 30 2 * *\"\n";
        let (tmp_path, _guard) = crate::backup::create_hql_cron_temp_config(data_dir, toml_body)
            .map_err(StoreError::Backend)?;

        let path_str = tmp_path.to_string_lossy();
        let parsed_res = NodeConfig::from_toml(&path_str, Some("hiqlite"), None, None).await;
        // Re-check immediately after `from_toml` (which invokes `dotenvy::dotenv()`),
        // even if `from_toml` failed (e.g. from `HQL_SECRETS_FILE` or invalid `HQL_BACKUP_CRON`).
        crate::backup::reject_forbidden_hql_env().map_err(StoreError::Backend)?;
        let parsed = parsed_res.map_err(map_hiqlite_err)?;
        node_config.backup_config = parsed.backup_config;
        node_config.backup_keep_for_local = Duration::from_secs(365 * 50 * 86_400);
        Ok(())
    }

    /// Starts an embedded `hiqlite` node from an existing [`NodeConfig`] and runs deterministic
    /// SQL migrations embedded via `rust-embed`.
    ///
    /// Before opening hiqlite, completes any pending restore switchover journal and cleans
    /// up leftover restore/cron temporary files under `data_dir`.
    pub async fn start(mut node_config: NodeConfig) -> Result<Self, StoreError> {
        let data_dir = Path::new(node_config.data_dir.as_ref());
        crate::backup::recover_or_cleanup_restore_state(data_dir).map_err(StoreError::Backend)?;
        Self::apply_disabled_hiqlite_cron(&mut node_config).await?;
        let client = hiqlite::start_node(node_config)
            .await
            .map_err(map_hiqlite_err)?;
        client
            .try_migrate::<Migrations>()
            .await
            .map_err(map_hiqlite_err)?;
        let rows = client
            .query_raw(
                "SELECT COALESCE(MAX(receive_seq), 0) AS max_seq FROM offline_messages",
                vec![],
            )
            .await
            .map_err(map_hiqlite_err)?;
        if let Some(mut row) = rows.into_iter().next() {
            let max_seq: i64 = row.get("max_seq");
            crate::store::seed_receive_seq_floor(max_seq);
        }
        Ok(Self { client })
    }

    /// Starts an embedded `hiqlite` node from an existing backup file with a bounded
    /// startup timeout, applies any pending migrations, seeds `receive_seq`, and runs
    /// a read verification query.
    pub async fn start_from_backup(
        mut node_config: NodeConfig,
        backup_path: &Path,
        startup_timeout: Duration,
    ) -> Result<Self, StoreError> {
        Self::apply_disabled_hiqlite_cron(&mut node_config).await?;
        let src = hiqlite::BackupSource::File(backup_path.to_string_lossy().into_owned());
        let client = tokio::time::timeout(
            startup_timeout,
            hiqlite::start_node_from_backup(node_config, src),
        )
        .await
        .map_err(|_| {
            StoreError::Backend(format!(
                "hiqlite restore startup timed out after {}s",
                startup_timeout.as_secs()
            ))
        })?
        .map_err(map_hiqlite_err)?;
        client
            .try_migrate::<Migrations>()
            .await
            .map_err(map_hiqlite_err)?;
        let rows = client
            .query_raw(
                "SELECT COALESCE(MAX(receive_seq), 0) AS max_seq FROM offline_messages",
                vec![],
            )
            .await
            .map_err(map_hiqlite_err)?;
        if let Some(mut row) = rows.into_iter().next() {
            let max_seq: i64 = row.get("max_seq");
            crate::store::seed_receive_seq_floor(max_seq);
        }
        let store = Self { client };
        // Verify the restored SQLite database is queryable before returning.
        let _ = store.count_accounts().await?;
        Ok(store)
    }

    /// Returns total account count (used for restore verification summary).
    pub async fn count_accounts(&self) -> Result<usize, StoreError> {
        let rows = self
            .client
            .query_raw("SELECT COUNT(*) AS cnt FROM accounts", vec![])
            .await
            .map_err(map_hiqlite_err)?;
        Ok(rows.into_iter().next().map_or(0, |mut r| {
            usize::try_from(r.get::<i64>("cnt").max(0)).unwrap_or(0)
        }))
    }

    /// Returns total offline message count across all accounts (used for restore verification summary).
    pub async fn count_all_offline(&self) -> Result<usize, StoreError> {
        let rows = self
            .client
            .query_raw("SELECT COUNT(*) AS cnt FROM offline_messages", vec![])
            .await
            .map_err(map_hiqlite_err)?;
        Ok(rows.into_iter().next().map_or(0, |mut r| {
            usize::try_from(r.get::<i64>("cnt").max(0)).unwrap_or(0)
        }))
    }

    /// Formats an `IpAddr` for `hiqlite`'s `build_listen_addr`, which concatenates
    /// `format!("{listen_addr}:{port}")` directly — IPv6 addresses MUST be bracketed.
    fn format_ip_for_hiqlite(ip: std::net::IpAddr) -> String {
        match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        }
    }

    /// Resolves the actual bind IP for `hiqlite` from an optional explicit
    /// `listen_addr_*` setting and the advertised `host:port` address.
    ///
    /// - If `configured` is `Some`, it must be a valid IPv4/IPv6 address (brackets optional).
    /// - If `configured` is `None`:
    ///   - Loopback IP -> bind that loopback IP (IPv6 bracketed).
    ///   - `localhost` -> bind `127.0.0.1`.
    ///   - Any other host -> bind `127.0.0.1` and log a warning that external exposure
    ///     requires explicitly setting `storage.listen_addr_raft` / `storage.listen_addr_api`.
    pub fn resolve_listen_addr(
        field_name: &str,
        configured: Option<&str>,
        advertised_addr: &str,
    ) -> Result<String, StoreError> {
        if let Some(raw) = configured {
            let stripped = raw.trim().trim_matches(['[', ']']);
            let ip: std::net::IpAddr = stripped.parse().map_err(|_| {
                StoreError::InvalidData(format!(
                    "{field_name} '{raw}' must be a valid IPv4 or IPv6 address"
                ))
            })?;
            return Ok(Self::format_ip_for_hiqlite(ip));
        }

        if let Ok(sock) = advertised_addr.parse::<std::net::SocketAddr>() {
            if sock.ip().is_loopback() {
                return Ok(Self::format_ip_for_hiqlite(sock.ip()));
            }
            tracing::warn!(
                field = field_name,
                advertised = advertised_addr,
                "defaulting hiqlite listener to 127.0.0.1; set storage.listen_addr_raft / storage.listen_addr_api explicitly to bind externally"
            );
            return Ok("127.0.0.1".to_string());
        }

        let host = advertised_addr
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(['[', ']']))
            .unwrap_or(advertised_addr);
        if host.eq_ignore_ascii_case("localhost") {
            return Ok("127.0.0.1".to_string());
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && ip.is_loopback()
        {
            return Ok(Self::format_ip_for_hiqlite(ip));
        }
        tracing::warn!(
            field = field_name,
            advertised = advertised_addr,
            "defaulting hiqlite listener to 127.0.0.1; set storage.listen_addr_raft / storage.listen_addr_api explicitly to bind externally"
        );
        Ok("127.0.0.1".to_string())
    }

    /// Builds a single-node local [`NodeConfig`] separating advertised addresses
    /// from bind addresses, defaulting to loopback instead of `hiqlite`'s `0.0.0.0`.
    pub fn build_single_node_config_with_listen(
        data_dir: &Path,
        raft_addr: &str,
        api_addr: &str,
        listen_addr_raft: Option<&str>,
        listen_addr_api: Option<&str>,
        secret_raft: String,
        secret_api: String,
    ) -> Result<NodeConfig, StoreError> {
        let listen_raft =
            Self::resolve_listen_addr("storage.listen_addr_raft", listen_addr_raft, raft_addr)?;
        let listen_api =
            Self::resolve_listen_addr("storage.listen_addr_api", listen_addr_api, api_addr)?;
        Ok(NodeConfig {
            node_id: 1,
            nodes: vec![Node {
                id: 1,
                addr_raft: raft_addr.to_string(),
                addr_api: api_addr.to_string(),
            }],
            listen_addr_raft: listen_raft.into(),
            listen_addr_api: listen_api.into(),
            data_dir: data_dir.to_string_lossy().into_owned().into(),
            filename_db: "stanzad.db".into(),
            secret_raft,
            secret_api,
            raft_config: NodeConfig::default_raft_config(10_000),
            backup_keep_for_local: Duration::from_secs(365 * 50 * 86_400),
            ..Default::default()
        })
    }

    /// Starts a single-node local `hiqlite` instance with optional explicit listen IPs.
    pub async fn start_single_node_with_listen(
        data_dir: &Path,
        raft_addr: &str,
        api_addr: &str,
        listen_addr_raft: Option<&str>,
        listen_addr_api: Option<&str>,
        secret_raft: String,
        secret_api: String,
    ) -> Result<Self, StoreError> {
        let cfg = Self::build_single_node_config_with_listen(
            data_dir,
            raft_addr,
            api_addr,
            listen_addr_raft,
            listen_addr_api,
            secret_raft,
            secret_api,
        )?;
        Self::start(cfg).await
    }

    /// Convenience constructor for a single-node local `hiqlite` instance using `data_dir`.
    pub async fn start_single_node(
        data_dir: &Path,
        raft_addr: &str,
        api_addr: &str,
        secret_raft: String,
        secret_api: String,
    ) -> Result<Self, StoreError> {
        Self::start_single_node_with_listen(
            data_dir,
            raft_addr,
            api_addr,
            None,
            None,
            secret_raft,
            secret_api,
        )
        .await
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
        let receive_seq = crate::store::next_receive_seq();
        self.enqueue_offline_with_seq(recipient, sender, stanza_xml, now_ms, receive_seq)
    }

    fn enqueue_offline_with_seq<'a>(
        &'a self,
        recipient: &'a BareJid,
        sender: &'a BareJid,
        stanza_xml: String,
        now_ms: i64,
        receive_seq: i64,
    ) -> StoreFuture<'a, i64> {
        Box::pin(async move {
            crate::store::seed_receive_seq_floor(receive_seq);
            let mut row = self
                .client
                .execute_returning_one(
                    "INSERT INTO offline_messages \
                     (recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq) \
                     VALUES ($1, $2, $3, $4, $5) \
                     RETURNING id",
                    vec![
                        Param::Text(recipient.as_str().to_string()),
                        Param::Text(sender.as_str().to_string()),
                        Param::Text(stanza_xml),
                        Param::Integer(now_ms),
                        Param::Integer(receive_seq),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let id: i64 = row.get("id");
            Ok(id)
        })
    }

    fn enqueue_offline_batch<'a>(
        &'a self,
        items: &'a [OfflineEnqueueItem],
    ) -> StoreFuture<'a, Vec<i64>> {
        Box::pin(async move {
            if items.is_empty() {
                return Ok(Vec::new());
            }
            let mut ids = Vec::with_capacity(items.len());
            for chunk in chunk_offline_items(items) {
                let mut params = Vec::with_capacity(chunk.len() * 5);
                let mut values_sql = Vec::with_capacity(chunk.len());
                for (idx, item) in chunk.iter().enumerate() {
                    crate::store::seed_receive_seq_floor(item.receive_seq);
                    let base = idx * 5;
                    values_sql.push(format!(
                        "(${}, ${}, ${}, ${}, ${})",
                        base + 1,
                        base + 2,
                        base + 3,
                        base + 4,
                        base + 5
                    ));
                    params.push(Param::Text(item.recipient_jid.as_str().to_string()));
                    params.push(Param::Text(item.sender_jid.as_str().to_string()));
                    params.push(Param::Text(item.stanza_xml.clone()));
                    params.push(Param::Integer(item.created_at_ms));
                    params.push(Param::Integer(item.receive_seq));
                }
                let sql = format!(
                    "INSERT INTO offline_messages \
                     (recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq) \
                     VALUES {} \
                     RETURNING id",
                    values_sql.join(", ")
                );
                let rows = self
                    .client
                    .execute_returning(sql, params)
                    .await
                    .map_err(map_hiqlite_err)?;
                let mut chunk_ids = Vec::with_capacity(rows.len());
                for row_res in rows {
                    let mut row = row_res.map_err(map_hiqlite_err)?;
                    let id: i64 = row.get("id");
                    chunk_ids.push(id);
                }
                chunk_ids.sort_unstable();
                ids.extend(chunk_ids);
            }
            Ok(ids)
        })
    }

    fn drain_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>> {
        Box::pin(async move {
            // SQLite deletes rows atomically in a single statement. Ordering explicitly in Rust
            // guarantees (receive_seq, id) order regardless of SQLite's RETURNING order.
            let rows = self
                .client
                .execute_returning(
                    "DELETE FROM offline_messages \
                     WHERE recipient_jid = $1 \
                     RETURNING id, recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq",
                    vec![Param::Text(recipient.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let mut messages = Vec::with_capacity(rows.len());
            for row_res in rows {
                let row = row_res.map_err(map_hiqlite_err)?;
                messages.push(parse_offline_row(row)?);
            }
            messages.sort_by_key(|m| (m.receive_seq, m.id));
            Ok(messages)
        })
    }

    fn list_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT id, recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq \
                     FROM offline_messages \
                     WHERE recipient_jid = $1 \
                     ORDER BY receive_seq ASC, id ASC",
                    vec![Param::Text(recipient.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let mut messages = Vec::with_capacity(rows.len());
            for row in rows {
                messages.push(parse_offline_row(row)?);
            }
            Ok(messages)
        })
    }

    fn list_offline_page<'a>(
        &'a self,
        recipient: &'a BareJid,
        after_id: i64,
        max_count: usize,
        max_bytes: usize,
    ) -> StoreFuture<'a, Vec<OfflineMessage>> {
        Box::pin(async move {
            if max_count == 0 {
                return Ok(Vec::new());
            }
            let limit = i64::try_from(max_count).unwrap_or(i64::MAX);
            // Step 1: Fetch only row IDs and exact UTF-8 byte lengths (NOT char
            // lengths — SQLite `length(TEXT)` counts code points, while
            // `length(CAST(TEXT AS BLOB))` counts UTF-8 bytes on all SQLite versions).
            let (selected_count, end_id) = {
                let meta_rows = self
                    .client
                    .query_raw(
                        "SELECT id, length(CAST(stanza_xml AS BLOB)) AS byte_len \
                         FROM offline_messages \
                         WHERE recipient_jid = $1 AND id > $2 \
                         ORDER BY id ASC \
                         LIMIT $3",
                        vec![
                            Param::Text(recipient.as_str().to_string()),
                            Param::Integer(after_id),
                            Param::Integer(limit),
                        ],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;

                if meta_rows.is_empty() {
                    return Ok(Vec::new());
                }

                let mut total_bytes = 0_usize;
                let mut selected_count = 0_usize;
                let mut end_id = after_id;
                for mut row in meta_rows {
                    let id: i64 = row.get("id");
                    let byte_len_i64: i64 = row.get("byte_len");
                    let len = usize::try_from(byte_len_i64.max(0)).unwrap_or(usize::MAX);
                    if selected_count > 0 && total_bytes.saturating_add(len) > max_bytes {
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(len);
                    selected_count += 1;
                    end_id = id;
                }
                (selected_count, end_id)
            };

            // Step 2: Fetch full stanza payloads strictly for the bounded id range.
            let limit2 = i64::try_from(selected_count).unwrap_or(i64::MAX);
            let rows = self
                .client
                .query_raw(
                    "SELECT id, recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq \
                     FROM offline_messages \
                     WHERE recipient_jid = $1 AND id > $2 AND id <= $3 \
                     ORDER BY id ASC \
                     LIMIT $4",
                    vec![
                        Param::Text(recipient.as_str().to_string()),
                        Param::Integer(after_id),
                        Param::Integer(end_id),
                        Param::Integer(limit2),
                    ],
                )
                .await
                .map_err(map_hiqlite_err)?;

            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(parse_offline_row(row)?);
            }
            Ok(out)
        })
    }

    fn list_offline_page_ordered<'a>(
        &'a self,
        recipient: &'a BareJid,
        cursor: OfflinePageCursor,
        max_count: usize,
        max_bytes: usize,
    ) -> StoreFuture<'a, OfflinePageResult> {
        Box::pin(async move {
            let is_first_round = cursor.min_id_exclusive == 0;
            if max_count == 0 {
                return Ok(OfflinePageResult {
                    messages: Vec::new(),
                    next_cursor: None,
                    is_first_round,
                });
            }
            let snap_max = match cursor.max_id_inclusive {
                Some(m) => m,
                None => {
                    let max_rows = self
                        .client
                        .query_raw(
                            "SELECT MAX(id) AS max_id \
                             FROM offline_messages \
                             WHERE recipient_jid = $1 AND id > $2",
                            vec![
                                Param::Text(recipient.as_str().to_string()),
                                Param::Integer(cursor.min_id_exclusive),
                            ],
                        )
                        .await
                        .map_err(map_hiqlite_err)?;
                    let max_opt: Option<i64> = max_rows
                        .into_iter()
                        .next()
                        .and_then(|mut r| r.get("max_id"));
                    let Some(m) = max_opt else {
                        return Ok(OfflinePageResult {
                            messages: Vec::new(),
                            next_cursor: None,
                            is_first_round,
                        });
                    };
                    m
                }
            };
            let limit = i64::try_from(max_count).unwrap_or(i64::MAX);
            let (selected_count, end_seq, end_id) = {
                let meta_rows = match cursor.after_seq_id {
                    Some((after_seq, after_id)) => self
                        .client
                        .query_raw(
                            "SELECT id, receive_seq, length(CAST(stanza_xml AS BLOB)) AS byte_len \
                             FROM offline_messages \
                             WHERE recipient_jid = $1 \
                               AND id > $2 AND id <= $3 \
                               AND (receive_seq > $4 OR (receive_seq = $4 AND id > $5)) \
                             ORDER BY receive_seq ASC, id ASC \
                             LIMIT $6",
                            vec![
                                Param::Text(recipient.as_str().to_string()),
                                Param::Integer(cursor.min_id_exclusive),
                                Param::Integer(snap_max),
                                Param::Integer(after_seq),
                                Param::Integer(after_id),
                                Param::Integer(limit),
                            ],
                        )
                        .await
                        .map_err(map_hiqlite_err)?,
                    None => self
                        .client
                        .query_raw(
                            "SELECT id, receive_seq, length(CAST(stanza_xml AS BLOB)) AS byte_len \
                             FROM offline_messages \
                             WHERE recipient_jid = $1 \
                               AND id > $2 AND id <= $3 \
                             ORDER BY receive_seq ASC, id ASC \
                             LIMIT $4",
                            vec![
                                Param::Text(recipient.as_str().to_string()),
                                Param::Integer(cursor.min_id_exclusive),
                                Param::Integer(snap_max),
                                Param::Integer(limit),
                            ],
                        )
                        .await
                        .map_err(map_hiqlite_err)?,
                };

                if meta_rows.is_empty() {
                    return Ok(OfflinePageResult {
                        messages: Vec::new(),
                        next_cursor: Some(OfflinePageCursor {
                            min_id_exclusive: snap_max,
                            max_id_inclusive: None,
                            after_seq_id: None,
                        }),
                        is_first_round,
                    });
                }

                let mut total_bytes = 0_usize;
                let mut selected_count = 0_usize;
                let mut end_seq = 0_i64;
                let mut end_id = 0_i64;
                for mut row in meta_rows {
                    let id: i64 = row.get("id");
                    let seq: i64 = row.get("receive_seq");
                    let byte_len_i64: i64 = row.get("byte_len");
                    let len = usize::try_from(byte_len_i64.max(0)).unwrap_or(usize::MAX);
                    if selected_count > 0 && total_bytes.saturating_add(len) > max_bytes {
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(len);
                    selected_count += 1;
                    end_seq = seq;
                    end_id = id;
                }
                (selected_count, end_seq, end_id)
            };

            let limit2 = i64::try_from(selected_count).unwrap_or(i64::MAX);
            let rows = match cursor.after_seq_id {
                Some((after_seq, after_id)) => self
                    .client
                    .query_raw(
                        "SELECT id, recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq \
                         FROM offline_messages \
                         WHERE recipient_jid = $1 \
                           AND id > $2 AND id <= $3 \
                           AND (receive_seq > $4 OR (receive_seq = $4 AND id > $5)) \
                           AND (receive_seq < $6 OR (receive_seq = $6 AND id <= $7)) \
                         ORDER BY receive_seq ASC, id ASC \
                         LIMIT $8",
                        vec![
                            Param::Text(recipient.as_str().to_string()),
                            Param::Integer(cursor.min_id_exclusive),
                            Param::Integer(snap_max),
                            Param::Integer(after_seq),
                            Param::Integer(after_id),
                            Param::Integer(end_seq),
                            Param::Integer(end_id),
                            Param::Integer(limit2),
                        ],
                    )
                    .await
                    .map_err(map_hiqlite_err)?,
                None => self
                    .client
                    .query_raw(
                        "SELECT id, recipient_jid, sender_jid, stanza_xml, created_at_ms, receive_seq \
                         FROM offline_messages \
                         WHERE recipient_jid = $1 \
                           AND id > $2 AND id <= $3 \
                           AND (receive_seq < $4 OR (receive_seq = $4 AND id <= $5)) \
                         ORDER BY receive_seq ASC, id ASC \
                         LIMIT $6",
                        vec![
                            Param::Text(recipient.as_str().to_string()),
                            Param::Integer(cursor.min_id_exclusive),
                            Param::Integer(snap_max),
                            Param::Integer(end_seq),
                            Param::Integer(end_id),
                            Param::Integer(limit2),
                        ],
                    )
                    .await
                    .map_err(map_hiqlite_err)?,
            };

            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                out.push(parse_offline_row(row)?);
            }
            let next_after = out.last().map(|m| (m.receive_seq, m.id));
            Ok(OfflinePageResult {
                messages: out,
                next_cursor: Some(OfflinePageCursor {
                    min_id_exclusive: cursor.min_id_exclusive,
                    max_id_inclusive: Some(snap_max),
                    after_seq_id: next_after,
                }),
                is_first_round,
            })
        })
    }

    fn count_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            let rows = self
                .client
                .query_raw(
                    "SELECT COUNT(*) AS cnt FROM offline_messages WHERE recipient_jid = $1",
                    vec![Param::Text(recipient.as_str().to_string())],
                )
                .await
                .map_err(map_hiqlite_err)?;
            let count = match rows.into_iter().next() {
                Some(mut r) => {
                    let c: i64 = r.get("cnt");
                    usize::try_from(c.max(0)).unwrap_or(0)
                }
                None => 0,
            };
            Ok(count)
        })
    }

    fn prune_offline_before<'a>(
        &'a self,
        cutoff_ms: i64,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            if batch_limit == 0 {
                return Ok(0);
            }
            let lim = i64::try_from(batch_limit).unwrap_or(256);
            let ids: Vec<i64> = {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT id FROM offline_messages WHERE created_at_ms < $1 ORDER BY id ASC LIMIT $2",
                        vec![Param::Integer(cutoff_ms), Param::Integer(lim)],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                rows.into_iter().map(|mut r| r.get("id")).collect()
            };
            if ids.is_empty() {
                return Ok(0);
            }
            let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "DELETE FROM offline_messages WHERE id IN ({})",
                placeholders.join(", ")
            );
            let params: Vec<Param> = ids.into_iter().map(Param::Integer).collect();
            let affected = self
                .client
                .execute(sql, params)
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected)
        })
    }

    fn prune_mam_before<'a>(
        &'a self,
        cutoff_ms: i64,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            if batch_limit == 0 {
                return Ok(0);
            }
            let lim = i64::try_from(batch_limit).unwrap_or(256);
            let ids: Vec<i64> = {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT id FROM mam_messages WHERE created_at_ms < $1 ORDER BY id ASC LIMIT $2",
                        vec![Param::Integer(cutoff_ms), Param::Integer(lim)],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                rows.into_iter().map(|mut r| r.get("id")).collect()
            };
            if ids.is_empty() {
                return Ok(0);
            }
            let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "DELETE FROM mam_messages WHERE id IN ({})",
                placeholders.join(", ")
            );
            let params: Vec<Param> = ids.into_iter().map(Param::Integer).collect();
            let affected = self
                .client
                .execute(sql, params)
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected)
        })
    }

    fn prune_muc_history_before<'a>(
        &'a self,
        cutoff_ms: i64,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            if batch_limit == 0 {
                return Ok(0);
            }
            let lim = i64::try_from(batch_limit).unwrap_or(256);
            let ids: Vec<i64> = {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT id FROM muc_history WHERE created_at_ms < $1 ORDER BY id ASC LIMIT $2",
                        vec![Param::Integer(cutoff_ms), Param::Integer(lim)],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                rows.into_iter().map(|mut r| r.get("id")).collect()
            };
            if ids.is_empty() {
                return Ok(0);
            }
            let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "DELETE FROM muc_history WHERE id IN ({})",
                placeholders.join(", ")
            );
            let params: Vec<Param> = ids.into_iter().map(Param::Integer).collect();
            let affected = self
                .client
                .execute(sql, params)
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected)
        })
    }

    fn trim_mam_excess_all<'a>(
        &'a self,
        max_per_user: usize,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            if max_per_user == 0 || batch_limit == 0 {
                return Ok(0);
            }
            let max_i64 = i64::try_from(max_per_user).unwrap_or(i64::MAX);
            // Find owners currently exceeding `max_per_user` once, then trim
            // per-owner using the `(owner_jid, id)` index without full-table
            // window re-scans on every 256-row batch.
            let owners: Vec<(String, i64)> = {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT owner_jid, COUNT(*) AS cnt FROM mam_messages \
                         GROUP BY owner_jid HAVING COUNT(*) > $1",
                        vec![Param::Integer(max_i64)],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                rows.into_iter()
                    .map(|mut r| (r.get::<String>("owner_jid"), r.get::<i64>("cnt")))
                    .collect()
            };
            if owners.is_empty() {
                return Ok(0);
            }
            let mut deleted_total = 0_usize;
            for (owner, cnt) in owners {
                if deleted_total >= batch_limit {
                    break;
                }
                let excess = usize::try_from((cnt - max_i64).max(0)).unwrap_or(0);
                let to_delete = excess.min(batch_limit - deleted_total);
                if to_delete == 0 {
                    continue;
                }
                let lim = i64::try_from(to_delete).unwrap_or(256);
                let ids: Vec<i64> = {
                    let rows = self
                        .client
                        .query_raw(
                            "SELECT id FROM mam_messages WHERE owner_jid = $1 ORDER BY id ASC LIMIT $2",
                            vec![Param::Text(owner), Param::Integer(lim)],
                        )
                        .await
                        .map_err(map_hiqlite_err)?;
                    rows.into_iter().map(|mut r| r.get("id")).collect()
                };
                if ids.is_empty() {
                    continue;
                }
                let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
                let sql = format!(
                    "DELETE FROM mam_messages WHERE id IN ({})",
                    placeholders.join(", ")
                );
                let params: Vec<Param> = ids.into_iter().map(Param::Integer).collect();
                let affected = self
                    .client
                    .execute(sql, params)
                    .await
                    .map_err(map_hiqlite_err)?;
                deleted_total += affected;
            }
            Ok(deleted_total)
        })
    }

    fn trim_muc_history_excess<'a>(
        &'a self,
        room_jid: &'a BareJid,
        max_per_room: usize,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            if max_per_room == 0 || batch_limit == 0 {
                return Ok(0);
            }
            let total: usize = {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT COUNT(*) AS cnt FROM muc_history WHERE room_jid = $1",
                        vec![Param::Text(room_jid.as_str().to_string())],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                match rows.into_iter().next() {
                    Some(mut r) => usize::try_from(r.get::<i64>("cnt").max(0)).unwrap_or(0),
                    None => 0,
                }
            };
            if total <= max_per_room {
                return Ok(0);
            }
            let to_delete = (total - max_per_room).min(batch_limit);
            let lim = i64::try_from(to_delete).unwrap_or(256);
            let ids: Vec<i64> =
                {
                    let rows = self
                    .client
                    .query_raw(
                        "SELECT id FROM muc_history WHERE room_jid = $1 ORDER BY id ASC LIMIT $2",
                        vec![Param::Text(room_jid.as_str().to_string()), Param::Integer(lim)],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                    rows.into_iter().map(|mut r| r.get("id")).collect()
                };
            if ids.is_empty() {
                return Ok(0);
            }
            let placeholders: Vec<String> = (1..=ids.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "DELETE FROM muc_history WHERE id IN ({})",
                placeholders.join(", ")
            );
            let params: Vec<Param> = ids.into_iter().map(Param::Integer).collect();
            let affected = self
                .client
                .execute(sql, params)
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected)
        })
    }

    fn delete_offline_ids<'a>(
        &'a self,
        recipient: &'a BareJid,
        ids: &'a [i64],
    ) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            if ids.is_empty() {
                return Ok(0);
            }
            let mut total = 0_usize;
            for chunk in ids.chunks(500) {
                let mut params = Vec::with_capacity(chunk.len() + 1);
                params.push(Param::Text(recipient.as_str().to_string()));
                let mut placeholders = Vec::with_capacity(chunk.len());
                for (idx, id) in chunk.iter().enumerate() {
                    placeholders.push(format!("${}", idx + 2));
                    params.push(Param::Integer(*id));
                }
                let sql = format!(
                    "DELETE FROM offline_messages WHERE recipient_jid = $1 AND id IN ({})",
                    placeholders.join(", ")
                );
                let affected = self
                    .client
                    .execute(sql, params)
                    .await
                    .map_err(map_hiqlite_err)?;
                total = total.saturating_add(affected);
            }
            Ok(total)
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
            let after_key = if let Some(ref sid) = query.after_stanza_id {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT id, created_at_ms FROM mam_messages \
                         WHERE owner_jid = $1 AND stanza_id = $2 LIMIT 1",
                        vec![
                            Param::Text(query.owner_jid.as_str().to_string()),
                            Param::Text(sid.clone()),
                        ],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                let mut row = rows
                    .into_iter()
                    .next()
                    .ok_or_else(|| StoreError::NotFound(format!("MAM cursor not found: {sid}")))?;
                let id: i64 = row.get("id");
                let ts: i64 = row.get("created_at_ms");
                Some((ts, id))
            } else {
                None
            };
            let before_key = if let Some(ref sid) = query.before_stanza_id {
                let rows = self
                    .client
                    .query_raw(
                        "SELECT id, created_at_ms FROM mam_messages \
                         WHERE owner_jid = $1 AND stanza_id = $2 LIMIT 1",
                        vec![
                            Param::Text(query.owner_jid.as_str().to_string()),
                            Param::Text(sid.clone()),
                        ],
                    )
                    .await
                    .map_err(map_hiqlite_err)?;
                let mut row = rows
                    .into_iter()
                    .next()
                    .ok_or_else(|| StoreError::NotFound(format!("MAM cursor not found: {sid}")))?;
                let id: i64 = row.get("id");
                let ts: i64 = row.get("created_at_ms");
                Some((ts, id))
            } else {
                None
            };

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
            let count: usize = {
                let count_rows = self
                    .client
                    .query_raw(count_sql, base_params.clone())
                    .await
                    .map_err(map_hiqlite_err)?;
                match count_rows.into_iter().next() {
                    Some(mut r) => {
                        let c: i64 = r.get("cnt");
                        usize::try_from(c).unwrap_or(0)
                    }
                    None => 0,
                }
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
            if let Some((ats, aid)) = after_key {
                let p_ts = idx;
                let p_id = idx + 1;
                page_clauses.push(format!(
                    "(created_at_ms > ${p_ts} OR (created_at_ms = ${p_ts} AND id > ${p_id}))"
                ));
                page_params.push(Param::Integer(ats));
                page_params.push(Param::Integer(aid));
                idx += 2;
            }
            if let Some((bts, bid)) = before_key {
                let p_ts = idx;
                let p_id = idx + 1;
                page_clauses.push(format!(
                    "(created_at_ms < ${p_ts} OR (created_at_ms = ${p_ts} AND id < ${p_id}))"
                ));
                page_params.push(Param::Integer(bts));
                page_params.push(Param::Integer(bid));
                idx += 2;
            }

            let reverse =
                query.before_last || query.before_id.is_some() || query.before_stanza_id.is_some();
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
            let first_stanza_id = messages.first().map(|m| m.stanza_id.clone());
            let last_stanza_id = messages.last().map(|m| m.stanza_id.clone());
            Ok(MamPage {
                messages,
                complete,
                first_id,
                last_id,
                first_stanza_id,
                last_stanza_id,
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

    fn delete_all_fast_tokens<'a>(&'a self) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            let affected = self
                .client
                .execute("DELETE FROM fast_tokens", vec![])
                .await
                .map_err(map_hiqlite_err)?;
            Ok(affected)
        })
    }

    fn create_backup<'a>(&'a self) -> StoreFuture<'a, ()> {
        Box::pin(async move { self.client.backup().await.map_err(map_hiqlite_err) })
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
                "4_offline_receive_seq.sql".to_string(),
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

    #[derive(Embed)]
    #[folder = "../../migrations"]
    #[include = "[1-3]_*.sql"]
    struct LegacyMigrations1To3;

    #[tokio::test]
    async fn upgrade_from_legacy_migrations_backfills_receive_seq_and_seeds_floor()
    -> Result<(), String> {
        let dir = tempfile::tempdir().must()?;
        let raft_addr1 = pick_free_addr()?;
        let api_addr1 = pick_free_addr()?;
        let cfg1 = HiqliteStore::build_single_node_config_with_listen(
            dir.path(),
            &raft_addr1,
            &api_addr1,
            None,
            None,
            "stanzad-test-raft-secret-012345".to_string(),
            "stanzad-test-api-secret-0123456".to_string(),
        )
        .must()?;

        // Step 1: Boot with legacy migrations 1..=3 and insert pre-upgrade rows.
        let legacy_client = hiqlite::start_node(cfg1).await.must()?;
        legacy_client
            .try_migrate::<LegacyMigrations1To3>()
            .await
            .must()?;
        let same_ms = 1_700_000_000_500_i64;
        // Include a row with a future timestamp to simulate system clock step-back across restart.
        let future_ms = 2_500_000_000_000_i64;
        for (body, ts) in [
            ("legacy-0", same_ms),
            ("legacy-1", same_ms),
            ("legacy-future", future_ms),
        ] {
            legacy_client
                .execute(
                    "INSERT INTO offline_messages (recipient_jid, sender_jid, stanza_xml, created_at_ms) \
                     VALUES ($1, $2, $3, $4)",
                    vec![
                        Param::Text("alice@example.com".to_string()),
                        Param::Text("bob@example.com".to_string()),
                        Param::Text(format!("<message><body>{body}</body></message>")),
                        Param::Integer(ts),
                    ],
                )
                .await
                .must()?;
        }
        legacy_client.shutdown().await.must()?;

        // Step 2: Reopen the same data_dir with the new HiqliteStore (applies migration 4 + seeds floor).
        let raft_addr2 = pick_free_addr()?;
        let api_addr2 = pick_free_addr()?;
        let store = HiqliteStore::start_single_node(
            dir.path(),
            &raft_addr2,
            &api_addr2,
            "stanzad-test-raft-secret-012345".to_string(),
            "stanzad-test-api-secret-0123456".to_string(),
        )
        .await
        .must()?;

        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let upgraded = store.list_offline(&alice).await.must()?;
        assert_eq!(upgraded.len(), 3);
        for row in &upgraded {
            assert_eq!(
                row.receive_seq,
                row.created_at_ms * 1000 + row.id,
                "migration 4 must backfill receive_seq = created_at_ms * 1000 + id"
            );
        }
        assert_eq!(upgraded[0].created_at_ms, same_ms);
        assert_eq!(upgraded[1].created_at_ms, same_ms);
        assert_eq!(upgraded[2].created_at_ms, future_ms);
        assert!(upgraded[0].receive_seq < upgraded[1].receive_seq);
        assert!(upgraded[1].receive_seq < upgraded[2].receive_seq);

        // Step 3: Enqueue a new message whose wall clock (1_700_000_001_000) is earlier
        // than `future_ms`, simulating clock step-back across restart.
        let new_ms = 1_700_000_001_000_i64;
        store
            .enqueue_offline(
                &alice,
                &bob,
                "<message><body>post-upgrade</body></message>".to_string(),
                new_ms,
            )
            .await
            .must()?;

        let page = store
            .list_offline_page_ordered(&alice, OfflinePageCursor::start(), 10, usize::MAX)
            .await
            .must()?;
        let all = page.messages;
        let bodies: Vec<&str> = all.iter().map(|m| m.stanza_xml.as_str()).collect();
        assert_eq!(
            bodies,
            vec![
                "<message><body>legacy-0</body></message>",
                "<message><body>legacy-1</body></message>",
                "<message><body>legacy-future</body></message>",
                "<message><body>post-upgrade</body></message>",
            ],
            "post-upgrade message must strictly follow all pre-upgrade rows even after clock step-back"
        );
        // Original created_at_ms is preserved for XEP-0203 <delay>.
        assert_eq!(all[3].created_at_ms, new_ms);
        assert!(all[3].receive_seq > all[2].receive_seq);

        store.shutdown().await.must()?;
        Ok(())
    }

    #[test]
    fn single_node_config_binds_loopback_instead_of_all_interfaces() -> Result<(), String> {
        let cfg = HiqliteStore::build_single_node_config_with_listen(
            Path::new("/tmp/stanzad-test"),
            "127.0.0.1:8100",
            "127.0.0.1:8200",
            None,
            None,
            "0123456789abcdef0123456789abcdef".to_string(),
            "fedcba9876543210fedcba9876543210".to_string(),
        )
        .must()?;
        assert_eq!(cfg.listen_addr_raft.as_ref(), "127.0.0.1");
        assert_eq!(cfg.listen_addr_api.as_ref(), "127.0.0.1");

        let cfg_localhost = HiqliteStore::build_single_node_config_with_listen(
            Path::new("/tmp/stanzad-test"),
            "localhost:8100",
            "localhost:8200",
            None,
            None,
            "0123456789abcdef0123456789abcdef".to_string(),
            "fedcba9876543210fedcba9876543210".to_string(),
        )
        .must()?;
        assert_eq!(cfg_localhost.listen_addr_raft.as_ref(), "127.0.0.1");
        assert_eq!(cfg_localhost.listen_addr_api.as_ref(), "127.0.0.1");

        let cfg_v6 = HiqliteStore::build_single_node_config_with_listen(
            Path::new("/tmp/stanzad-test"),
            "[::1]:8100",
            "[::1]:8200",
            None,
            None,
            "0123456789abcdef0123456789abcdef".to_string(),
            "fedcba9876543210fedcba9876543210".to_string(),
        )
        .must()?;
        assert_eq!(cfg_v6.listen_addr_raft.as_ref(), "[::1]");
        assert_eq!(cfg_v6.listen_addr_api.as_ref(), "[::1]");

        let bad = HiqliteStore::build_single_node_config_with_listen(
            Path::new("/tmp/stanzad-test"),
            "127.0.0.1:8100",
            "127.0.0.1:8200",
            Some("not-an-ip"),
            None,
            "0123456789abcdef0123456789abcdef".to_string(),
            "fedcba9876543210fedcba9876543210".to_string(),
        );
        assert!(bad.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn hiqlite_starts_with_localhost_and_ipv6_loopback() -> Result<(), String> {
        let dir1 = tempfile::tempdir().must()?;
        let raft_port = std::net::TcpListener::bind("127.0.0.1:0")
            .must()?
            .local_addr()
            .must()?
            .port();
        let api_port = std::net::TcpListener::bind("127.0.0.1:0")
            .must()?
            .local_addr()
            .must()?
            .port();
        let s1 = HiqliteStore::start_single_node_with_listen(
            dir1.path(),
            &format!("localhost:{raft_port}"),
            &format!("localhost:{api_port}"),
            None,
            None,
            "stanzad-test-raft-secret-012345".to_string(),
            "stanzad-test-api-secret-0123456".to_string(),
        )
        .await
        .must()?;
        s1.shutdown().await.must()?;

        // Test IPv6 loopback if host supports it.
        if let (Ok(l_raft), Ok(l_api)) = (
            std::net::TcpListener::bind("[::1]:0"),
            std::net::TcpListener::bind("[::1]:0"),
        ) {
            let p_raft = l_raft.local_addr().must()?.port();
            let p_api = l_api.local_addr().must()?.port();
            drop(l_raft);
            drop(l_api);
            let dir2 = tempfile::tempdir().must()?;
            let s2 = HiqliteStore::start_single_node_with_listen(
                dir2.path(),
                &format!("[::1]:{p_raft}"),
                &format!("[::1]:{p_api}"),
                None,
                None,
                "stanzad-test-raft-secret-012345".to_string(),
                "stanzad-test-api-secret-0123456".to_string(),
            )
            .await
            .must()?;
            s2.shutdown().await.must()?;
        }
        Ok(())
    }
}
