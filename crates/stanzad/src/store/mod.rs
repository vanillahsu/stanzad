pub mod hiqlite;
pub mod memory;

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::jid::BareJid;
use crate::sasl::ScramCredential;

pub use hiqlite::HiqliteStore;
pub use memory::MemoryStore;

pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    AlreadyExists(String),
    NotFound(String),
    Backend(String),
    InvalidData(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists(msg) => write!(f, "record already exists: {msg}"),
            Self::NotFound(msg) => write!(f, "record not found: {msg}"),
            Self::Backend(msg) => write!(f, "store backend error: {msg}"),
            Self::InvalidData(msg) => write!(f, "invalid stored data: {msg}"),
        }
    }
}

impl Error for StoreError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterSubscription {
    None,
    To,
    From,
    Both,
}

impl RosterSubscription {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::To => "to",
            Self::From => "from",
            Self::Both => "both",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "none" => Ok(Self::None),
            "to" => Ok(Self::To),
            "from" => Ok(Self::From),
            "both" => Ok(Self::Both),
            other => Err(StoreError::InvalidData(format!(
                "unknown roster subscription: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    pub jid: BareJid,
    pub credential: ScramCredential,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterItem {
    pub jid: BareJid,
    pub name: Option<String>,
    pub subscription: RosterSubscription,
    pub groups: Vec<String>,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineMessage {
    pub id: i64,
    pub recipient_jid: BareJid,
    pub sender_jid: BareJid,
    pub stanza_xml: String,
    pub created_at_ms: i64,
    pub receive_seq: i64,
}

/// Input entry for [`Store::enqueue_offline_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineEnqueueItem {
    pub recipient_jid: BareJid,
    pub sender_jid: BareJid,
    pub stanza_xml: String,
    pub created_at_ms: i64,
    pub receive_seq: i64,
}

/// Bounded ID-window + `(receive_seq, id)` cursor for lossless multi-round
/// offline pagination.
///
/// Each round snapshots `(min_id_exclusive, max_id_inclusive]` so rows inserted
/// mid-pagination with a smaller `receive_seq` (e.g. from an expiring hibernated
/// session) have `id > max_id_inclusive` and are delivered in the next round
/// with zero loss and zero duplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflinePageCursor {
    /// Exclusive lower ID bound for the current round (`0` on round 1).
    pub min_id_exclusive: i64,
    /// Inclusive upper ID bound snapshotted for the current round (`None` until
    /// the round resolves `MAX(id)` for `id > min_id_exclusive`).
    pub max_id_inclusive: Option<i64>,
    /// Within `(min_id_exclusive, max_id_inclusive]`, return rows strictly after
    /// `(receive_seq, id)`. `None` starts at the beginning of the round.
    pub after_seq_id: Option<(i64, i64)>,
}

impl OfflinePageCursor {
    /// Cursor starting round 1 from the beginning of the recipient's offline queue.
    pub const fn start() -> Self {
        Self {
            min_id_exclusive: 0,
            max_id_inclusive: None,
            after_seq_id: None,
        }
    }
}

/// One bounded page returned by [`Store::list_offline_page_ordered`], together
/// with the exact cursor for the next call (`None` when completely drained).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflinePageResult {
    pub messages: Vec<OfflineMessage>,
    /// Next cursor to pass on the following call, or `None` when completely drained.
    pub next_cursor: Option<OfflinePageCursor>,
    /// `true` when this page/transition belongs to round 1 (`min_id_exclusive == 0`).
    pub is_first_round: bool,
}

/// Maximum number of offline messages written in a single DB batch statement.
pub const OFFLINE_BATCH_MAX_COUNT: usize = 500;

/// Maximum approximate payload byte size of a single DB offline batch statement.
pub const OFFLINE_BATCH_MAX_BYTES: usize = 1024 * 1024;

/// Splits `items` into contiguous slices bounded by both
/// [`OFFLINE_BATCH_MAX_COUNT`] and [`OFFLINE_BATCH_MAX_BYTES`].
/// A single item exceeding [`OFFLINE_BATCH_MAX_BYTES`] is emitted in its own
/// single-element slice so progress is always guaranteed.
pub fn chunk_offline_items(items: &[OfflineEnqueueItem]) -> Vec<&[OfflineEnqueueItem]> {
    let mut chunks = Vec::new();
    let mut start = 0_usize;
    let mut bytes = 0_usize;
    for (idx, item) in items.iter().enumerate() {
        let item_bytes = item.stanza_xml.len()
            + item.recipient_jid.as_str().len()
            + item.sender_jid.as_str().len();
        let count = idx - start;
        if count > 0
            && (count >= OFFLINE_BATCH_MAX_COUNT
                || bytes.saturating_add(item_bytes) > OFFLINE_BATCH_MAX_BYTES)
        {
            chunks.push(&items[start..idx]);
            start = idx;
            bytes = item_bytes;
        } else {
            bytes = bytes.saturating_add(item_bytes);
        }
    }
    if start < items.len() {
        chunks.push(&items[start..]);
    }
    chunks
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MamMessage {
    pub id: i64,
    pub stanza_id: String,
    pub owner_jid: BareJid,
    pub peer_jid: BareJid,
    pub direction: String,
    pub stanza_xml: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MamQuery {
    pub owner_jid: BareJid,
    pub with: Option<BareJid>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub after_id: Option<i64>,
    pub before_id: Option<i64>,
    pub after_stanza_id: Option<String>,
    pub before_stanza_id: Option<String>,
    pub before_last: bool,
    pub max: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MamPage {
    pub messages: Vec<MamMessage>,
    pub complete: bool,
    pub first_id: Option<i64>,
    pub last_id: Option<i64>,
    pub first_stanza_id: Option<String>,
    pub last_stanza_id: Option<String>,
    pub count: usize,
}

/// Stored XEP-0484 FAST token metadata. Contains strictly the SHA-256 hash of
/// the raw token — plaintext tokens are never persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastTokenRecord {
    pub token_hash: [u8; 32],
    pub bare_jid: BareJid,
    pub expires_at_ms: i64,
    pub created_at_ms: i64,
}

/// XEP-0045 MUC room affiliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MucAffiliation {
    Owner,
    Admin,
    Member,
    Outcast,
    None,
}

impl MucAffiliation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Outcast => "outcast",
            Self::None => "none",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "owner" => Ok(Self::Owner),
            "admin" => Ok(Self::Admin),
            "member" => Ok(Self::Member),
            "outcast" => Ok(Self::Outcast),
            "none" => Ok(Self::None),
            other => Err(StoreError::InvalidData(format!(
                "unknown MUC affiliation: {other}"
            ))),
        }
    }
}

/// Persisted XEP-0045 MUC room metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MucRoom {
    pub room_jid: BareJid,
    pub name: String,
    pub owner_jid: BareJid,
    pub max_history: usize,
    pub created_at_ms: i64,
}

/// Persisted XEP-0045 room history entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MucHistoryEntry {
    pub id: i64,
    pub room_jid: BareJid,
    pub sender_nick: String,
    pub sender_jid: BareJid,
    pub stanza_xml: String,
    pub created_at_ms: i64,
}

/// Persisted XEP-0163 / XEP-0384 PEP item (opaque XML payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PepItem {
    pub owner_jid: BareJid,
    pub node: String,
    pub item_id: String,
    pub payload_xml: String,
    pub updated_at_ms: i64,
}

/// Returns the current UTC timestamp as epoch milliseconds.
pub fn now_epoch_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

static LAST_RECEIVE_SEQ: AtomicI64 = AtomicI64::new(0);

/// Returns a strictly monotonically increasing receive-order sequence number:
/// `max(current_utc_epoch_micros, previous + 1)`.
///
/// Seeded from persisted `offline_messages.receive_seq` on startup via
/// [`seed_receive_seq_floor`] so new messages after restart or system clock
/// step-back never sort ahead of already-persisted offline messages.
pub fn next_receive_seq() -> i64 {
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
    let mut cur = LAST_RECEIVE_SEQ.load(Ordering::Acquire);
    loop {
        let next = now_us.max(cur.saturating_add(1));
        match LAST_RECEIVE_SEQ.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return next,
            Err(observed) => cur = observed,
        }
    }
}

/// Raises the monotonic receive-sequence floor so subsequent calls to
/// [`next_receive_seq`] are strictly greater than `floor`.
pub fn seed_receive_seq_floor(floor: i64) {
    LAST_RECEIVE_SEQ.fetch_max(floor, Ordering::AcqRel);
}

/// Unified asynchronous persistence interface for accounts, rosters, and offline messages.
///
/// Designed to be dyn-compatible so upper layers depend strictly on `Arc<dyn Store>`.
pub trait Store: Send + Sync {
    fn create_account<'a>(
        &'a self,
        jid: &'a BareJid,
        credential: ScramCredential,
        now_ms: i64,
    ) -> StoreFuture<'a, ()>;

    fn get_account<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Option<AccountRecord>>;

    fn update_password<'a>(
        &'a self,
        jid: &'a BareJid,
        credential: ScramCredential,
        now_ms: i64,
    ) -> StoreFuture<'a, ()>;

    fn upsert_roster_item<'a>(
        &'a self,
        owner: &'a BareJid,
        item: RosterItem,
    ) -> StoreFuture<'a, ()>;

    fn list_roster<'a>(&'a self, owner: &'a BareJid) -> StoreFuture<'a, Vec<RosterItem>>;

    fn delete_roster_item<'a>(
        &'a self,
        owner: &'a BareJid,
        contact: &'a BareJid,
    ) -> StoreFuture<'a, bool>;

    fn enqueue_offline<'a>(
        &'a self,
        recipient: &'a BareJid,
        sender: &'a BareJid,
        stanza_xml: String,
        now_ms: i64,
    ) -> StoreFuture<'a, i64>;

    /// Enqueues a single offline message preserving an explicit `receive_seq`.
    fn enqueue_offline_with_seq<'a>(
        &'a self,
        recipient: &'a BareJid,
        sender: &'a BareJid,
        stanza_xml: String,
        now_ms: i64,
        receive_seq: i64,
    ) -> StoreFuture<'a, i64> {
        Box::pin(async move {
            let item = OfflineEnqueueItem {
                recipient_jid: recipient.clone(),
                sender_jid: sender.clone(),
                stanza_xml,
                created_at_ms: now_ms,
                receive_seq,
            };
            let ids = self
                .enqueue_offline_batch(std::slice::from_ref(&item))
                .await?;
            ids.into_iter()
                .next()
                .ok_or_else(|| StoreError::Backend("enqueue_offline_batch returned no id".into()))
        })
    }

    /// Enqueues multiple offline messages in chunks bounded by both count and
    /// byte size. Returns the inserted row IDs in input order.
    fn enqueue_offline_batch<'a>(
        &'a self,
        items: &'a [OfflineEnqueueItem],
    ) -> StoreFuture<'a, Vec<i64>>;

    fn drain_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>>;

    /// Lists queued offline messages in `(receive_seq ASC, id ASC)` order without removing them.
    fn list_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>>;

    /// Lists up to `max_count` queued offline messages with `id > after_id` in
    /// FIFO `id ASC` order, stopping once cumulative `stanza_xml.len()` would
    /// exceed `max_bytes`. Always returns at least one row when matching rows
    /// exist so forward progress is guaranteed.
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
            let all = self.list_offline(recipient).await?;
            let mut out = Vec::new();
            let mut total_bytes = 0_usize;
            for msg in all.into_iter().filter(|m| m.id > after_id).take(max_count) {
                let len = msg.stanza_xml.len();
                if !out.is_empty() && total_bytes.saturating_add(len) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(len);
                out.push(msg);
            }
            Ok(out)
        })
    }

    /// Lists up to `max_count` queued offline messages within the current ID-window
    /// snapshot round in `(receive_seq ASC, id ASC)` order, stopping once cumulative
    /// `stanza_xml.len()` would exceed `max_bytes` (always returning at least one row
    /// when matching rows exist).
    ///
    /// When a round's `(min_id_exclusive, max_id_inclusive]` range is exhausted,
    /// returns an empty `messages` vec with `next_cursor` pointing to the next round
    /// (`min_id_exclusive = max_id_inclusive, max_id_inclusive = None`) so any rows
    /// inserted mid-pagination (even with an earlier `receive_seq`) are delivered in
    /// the following round. Returns `next_cursor = None` once no rows exist with
    /// `id > min_id_exclusive`.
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
            let all = self.list_offline(recipient).await?;
            let snap_max = match cursor.max_id_inclusive {
                Some(m) => m,
                None => {
                    let Some(m) = all
                        .iter()
                        .filter(|msg| msg.id > cursor.min_id_exclusive)
                        .map(|msg| msg.id)
                        .max()
                    else {
                        return Ok(OfflinePageResult {
                            messages: Vec::new(),
                            next_cursor: None,
                            is_first_round,
                        });
                    };
                    m
                }
            };
            let mut in_round: Vec<OfflineMessage> = all
                .into_iter()
                .filter(|m| m.id > cursor.min_id_exclusive && m.id <= snap_max)
                .filter(|m| match cursor.after_seq_id {
                    Some((seq, id)) => (m.receive_seq, m.id) > (seq, id),
                    None => true,
                })
                .collect();
            in_round.sort_by_key(|m| (m.receive_seq, m.id));
            if in_round.is_empty() {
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
            let mut out = Vec::new();
            let mut total_bytes = 0_usize;
            for msg in in_round.into_iter().take(max_count) {
                let len = msg.stanza_xml.len();
                if !out.is_empty() && total_bytes.saturating_add(len) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(len);
                out.push(msg);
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

    /// Returns the number of queued offline messages for `recipient`.
    fn count_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, usize> {
        Box::pin(async move { Ok(self.list_offline(recipient).await?.len()) })
    }

    /// Returns `true` if this node is the cluster leader (always `true` for
    /// single-node / in-memory stores). Retention cleanup runs only on the leader.
    fn is_leader(&self) -> bool {
        true
    }

    /// Deletes up to `batch_limit` offline messages with `created_at_ms < cutoff_ms`.
    fn prune_offline_before<'a>(
        &'a self,
        _cutoff_ms: i64,
        _batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Deletes up to `batch_limit` MAM messages with `created_at_ms < cutoff_ms`.
    fn prune_mam_before<'a>(
        &'a self,
        _cutoff_ms: i64,
        _batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Deletes up to `batch_limit` MUC history entries with `created_at_ms < cutoff_ms`.
    fn prune_muc_history_before<'a>(
        &'a self,
        _cutoff_ms: i64,
        _batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Deletes up to `batch_limit` oldest MAM archive rows exceeding
    /// `max_per_user` across all owners. `max_per_user == 0` is a no-op.
    fn trim_mam_excess_all<'a>(
        &'a self,
        _max_per_user: usize,
        _batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Trims oldest MUC history rows for `room_jid` exceeding `max_per_room`
    /// (at most `batch_limit` rows per call).
    fn trim_muc_history_excess<'a>(
        &'a self,
        _room_jid: &'a BareJid,
        _max_per_room: usize,
        _batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Removes the specified offline message IDs belonging to `recipient`.
    fn delete_offline_ids<'a>(
        &'a self,
        recipient: &'a BareJid,
        ids: &'a [i64],
    ) -> StoreFuture<'a, usize>;

    fn append_mam_batch<'a>(&'a self, messages: Vec<MamMessage>) -> StoreFuture<'a, Vec<i64>>;

    fn query_mam<'a>(&'a self, query: &'a MamQuery) -> StoreFuture<'a, MamPage>;

    fn store_fast_token<'a>(&'a self, record: FastTokenRecord) -> StoreFuture<'a, ()>;

    fn list_fast_tokens<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Vec<FastTokenRecord>>;

    fn delete_fast_token<'a>(&'a self, token_hash: &'a [u8; 32]) -> StoreFuture<'a, bool>;

    fn prune_expired_fast_tokens<'a>(&'a self, now_ms: i64) -> StoreFuture<'a, usize>;

    /// Deletes ALL stored FAST tokens across every account (used after backup restore
    /// so previously revoked tokens cannot become valid again).
    fn delete_all_fast_tokens<'a>(&'a self) -> StoreFuture<'a, usize> {
        Box::pin(std::future::ready(Ok(0)))
    }

    /// Triggers an on-demand local SQLite backup on the backing store.
    fn create_backup<'a>(&'a self) -> StoreFuture<'a, ()> {
        Box::pin(std::future::ready(Err(StoreError::Backend(
            "backup is not supported by this store backend".to_string(),
        ))))
    }

    fn upsert_muc_room<'a>(&'a self, room: MucRoom) -> StoreFuture<'a, ()>;

    fn get_muc_room<'a>(&'a self, room_jid: &'a BareJid) -> StoreFuture<'a, Option<MucRoom>>;

    fn set_muc_affiliation<'a>(
        &'a self,
        room_jid: &'a BareJid,
        bare_jid: &'a BareJid,
        affiliation: MucAffiliation,
        now_ms: i64,
    ) -> StoreFuture<'a, ()>;

    fn get_muc_affiliation<'a>(
        &'a self,
        room_jid: &'a BareJid,
        bare_jid: &'a BareJid,
    ) -> StoreFuture<'a, MucAffiliation>;

    fn append_muc_history<'a>(&'a self, entry: MucHistoryEntry) -> StoreFuture<'a, i64>;

    fn load_muc_history<'a>(
        &'a self,
        room_jid: &'a BareJid,
        max_stanzas: usize,
    ) -> StoreFuture<'a, Vec<MucHistoryEntry>>;

    fn put_pep_item<'a>(&'a self, item: PepItem) -> StoreFuture<'a, ()>;

    fn get_pep_item<'a>(
        &'a self,
        owner: &'a BareJid,
        node: &'a str,
        item_id: &'a str,
    ) -> StoreFuture<'a, Option<PepItem>>;

    fn list_pep_items<'a>(
        &'a self,
        owner: &'a BareJid,
        node: &'a str,
    ) -> StoreFuture<'a, Vec<PepItem>>;
}

/// Runs a single bounded, deterministic retention cleanup pass on the Raft leader.
///
/// Deletes expired offline, MAM, and MUC history rows in batches of at most
/// `cfg.cleanup_batch_size` (capped at 256), yielding between batches and
/// passing Rust-computed `cutoff_ms` as SQL parameters (never `datetime('now')`).
pub async fn run_retention_cleanup_pass(
    store: &dyn Store,
    cfg: &crate::config::RetentionConfig,
    now_ms: i64,
) -> Result<(usize, usize, usize), StoreError> {
    run_retention_cleanup_pass_with_stop(store, cfg, now_ms, None).await
}

/// Runs a single bounded, deterministic retention cleanup pass on the Raft
/// leader, stopping promptly between batches when `stop_rx` signals `true`.
pub async fn run_retention_cleanup_pass_with_stop(
    store: &dyn Store,
    cfg: &crate::config::RetentionConfig,
    now_ms: i64,
    stop_rx: Option<&tokio::sync::watch::Receiver<bool>>,
) -> Result<(usize, usize, usize), StoreError> {
    let should_stop = || stop_rx.is_some_and(|rx| *rx.borrow());
    if !store.is_leader() || should_stop() {
        return Ok((0, 0, 0));
    }
    let batch = cfg.cleanup_batch_size.clamp(1, 256);
    let ms_per_day = 86_400_000_i64;

    let mut off_total = 0_usize;
    if cfg.offline_ttl_days > 0 {
        let cutoff = now_ms.saturating_sub(
            i64::try_from(cfg.offline_ttl_days)
                .unwrap_or(i64::MAX / ms_per_day)
                .saturating_mul(ms_per_day),
        );
        loop {
            if should_stop() {
                return Ok((off_total, 0, 0));
            }
            let n = store.prune_offline_before(cutoff, batch).await?;
            off_total += n;
            if n < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    let mut mam_total = 0_usize;
    if cfg.mam_ttl_days > 0 {
        let cutoff = now_ms.saturating_sub(
            i64::try_from(cfg.mam_ttl_days)
                .unwrap_or(i64::MAX / ms_per_day)
                .saturating_mul(ms_per_day),
        );
        loop {
            if should_stop() {
                return Ok((off_total, mam_total, 0));
            }
            let n = store.prune_mam_before(cutoff, batch).await?;
            mam_total += n;
            if n < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    if cfg.mam_max_per_user > 0 {
        loop {
            if should_stop() {
                return Ok((off_total, mam_total, 0));
            }
            let n = store
                .trim_mam_excess_all(cfg.mam_max_per_user, batch)
                .await?;
            mam_total += n;
            if n < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    let mut muc_total = 0_usize;
    if cfg.muc_history_ttl_days > 0 {
        let cutoff = now_ms.saturating_sub(
            i64::try_from(cfg.muc_history_ttl_days)
                .unwrap_or(i64::MAX / ms_per_day)
                .saturating_mul(ms_per_day),
        );
        loop {
            if should_stop() {
                return Ok((off_total, mam_total, muc_total));
            }
            let n = store.prune_muc_history_before(cutoff, batch).await?;
            muc_total += n;
            if n < batch {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    Ok((off_total, mam_total, muc_total))
}

/// Spawns the periodic retention cleanup background task running on
/// `cfg.cleanup_interval_secs`, stopping cleanly when `stop_rx` signals `true`.
///
/// Individual pass failures are logged and retried on the next tick.
pub fn spawn_retention_cleanup(
    store: std::sync::Arc<dyn Store>,
    cfg: crate::config::RetentionConfig,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval_secs = cfg.cleanup_interval_secs.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick so startup is not delayed by a cleanup scan.
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let now_ms = i64::try_from(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis()),
                    )
                    .unwrap_or(i64::MAX);
                    match run_retention_cleanup_pass_with_stop(
                        store.as_ref(),
                        &cfg,
                        now_ms,
                        Some(&stop_rx),
                    )
                    .await
                    {
                        Ok((off, mam, muc)) if off > 0 || mam > 0 || muc > 0 => {
                            tracing::info!(
                                offline_pruned = off,
                                mam_pruned = mam,
                                muc_pruned = muc,
                                "retention cleanup pass completed"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "retention cleanup pass failed; will retry on next tick"
                            );
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
pub(crate) async fn run_store_contract<S: Store>(store: &S) -> Result<(), String> {
    use crate::test_support::{Must, MustErr};

    let alice = BareJid::parse("alice@example.com").must()?;
    let bob = BareJid::parse("bob@example.com").must()?;
    let carol = BareJid::parse("carol@example.com").must()?;

    let cred1 = ScramCredential {
        salt: b"0123456789abcdef".to_vec(),
        iterations: 4096,
        stored_key: vec![0x11; 32],
        server_key: vec![0x22; 32],
    };
    let cred2 = ScramCredential {
        salt: b"fedcba9876543210".to_vec(),
        iterations: 8192,
        stored_key: vec![0x33; 32],
        server_key: vec![0x44; 32],
    };

    // Account lookup before creation returns None.
    assert!(store.get_account(&alice).await.must()?.is_none());

    // Create account and verify stored fields.
    store
        .create_account(&alice, cred1.clone(), 1_700_000_000_000)
        .await
        .must()?;
    let fetched = store
        .get_account(&alice)
        .await
        .must()?
        .ok_or_else(|| "expected alice account to exist".to_string())?;
    assert_eq!(fetched.jid, alice);
    assert_eq!(fetched.credential.salt, cred1.salt);
    assert_eq!(fetched.credential.iterations, cred1.iterations);
    assert_eq!(fetched.credential.stored_key, cred1.stored_key);
    assert_eq!(fetched.credential.server_key, cred1.server_key);
    assert_eq!(fetched.created_at_ms, 1_700_000_000_000);
    assert_eq!(fetched.updated_at_ms, 1_700_000_000_000);

    // Duplicate account creation is rejected.
    let dup_err = store
        .create_account(&alice, cred2.clone(), 1_700_000_000_100)
        .await
        .must_err()?;
    assert!(matches!(dup_err, StoreError::AlreadyExists(_)));

    // Updating a missing account returns NotFound.
    let miss_err = store
        .update_password(&bob, cred2.clone(), 1_700_000_000_200)
        .await
        .must_err()?;
    assert!(matches!(miss_err, StoreError::NotFound(_)));

    // Update password and verify updated timestamp and credential material.
    store
        .update_password(&alice, cred2.clone(), 1_700_000_000_300)
        .await
        .must()?;
    let updated = store
        .get_account(&alice)
        .await
        .must()?
        .ok_or_else(|| "expected alice account after password update".to_string())?;
    assert_eq!(updated.credential.salt, cred2.salt);
    assert_eq!(updated.credential.iterations, cred2.iterations);
    assert_eq!(updated.credential.stored_key, cred2.stored_key);
    assert_eq!(updated.credential.server_key, cred2.server_key);
    assert_eq!(updated.created_at_ms, 1_700_000_000_000);
    assert_eq!(updated.updated_at_ms, 1_700_000_000_300);

    // Roster CRUD: upsert, update, list, delete.
    assert!(store.list_roster(&alice).await.must()?.is_empty());

    let item_bob = RosterItem {
        jid: bob.clone(),
        name: Some("Bob".to_string()),
        subscription: RosterSubscription::To,
        groups: vec!["Friends".to_string(), "Ops".to_string()],
        updated_at_ms: 1_700_000_001_000,
    };
    let item_carol = RosterItem {
        jid: carol.clone(),
        name: None,
        subscription: RosterSubscription::Both,
        groups: vec![],
        updated_at_ms: 1_700_000_001_100,
    };
    store.upsert_roster_item(&alice, item_carol).await.must()?;
    store.upsert_roster_item(&alice, item_bob).await.must()?;

    let roster = store.list_roster(&alice).await.must()?;
    assert_eq!(roster.len(), 2);
    assert_eq!(roster[0].jid, bob);
    assert_eq!(roster[0].name.as_deref(), Some("Bob"));
    assert_eq!(roster[0].subscription, RosterSubscription::To);
    assert_eq!(roster[0].groups, vec!["Friends", "Ops"]);
    assert_eq!(roster[1].jid, carol);
    assert_eq!(roster[1].name, None);
    assert_eq!(roster[1].subscription, RosterSubscription::Both);

    // Upsert overwrites existing roster entry.
    let item_bob_updated = RosterItem {
        jid: bob.clone(),
        name: Some("Robert".to_string()),
        subscription: RosterSubscription::Both,
        groups: vec!["Core".to_string()],
        updated_at_ms: 1_700_000_001_200,
    };
    store
        .upsert_roster_item(&alice, item_bob_updated)
        .await
        .must()?;
    let roster_after_upsert = store.list_roster(&alice).await.must()?;
    assert_eq!(roster_after_upsert.len(), 2);
    assert_eq!(roster_after_upsert[0].name.as_deref(), Some("Robert"));
    assert_eq!(
        roster_after_upsert[0].subscription,
        RosterSubscription::Both
    );
    assert_eq!(roster_after_upsert[0].groups, vec!["Core"]);

    // Delete roster item returns true once, false on second delete.
    assert!(store.delete_roster_item(&alice, &bob).await.must()?);
    assert!(!store.delete_roster_item(&alice, &bob).await.must()?);
    let roster_final = store.list_roster(&alice).await.must()?;
    assert_eq!(roster_final.len(), 1);
    assert_eq!(roster_final[0].jid, carol);

    // Offline messages: FIFO order and atomic single-delivery drain.
    let msg1 = "<message to='bob@example.com'><body>first</body></message>".to_string();
    let msg2 = "<message to='bob@example.com'><body>second</body></message>".to_string();
    let id1 = store
        .enqueue_offline(&bob, &alice, msg1.clone(), 1_700_000_002_000)
        .await
        .must()?;
    let id2 = store
        .enqueue_offline(&bob, &carol, msg2.clone(), 1_700_000_002_100)
        .await
        .must()?;
    assert!(id2 > id1);

    // Other recipient queue stays isolated.
    assert!(store.drain_offline(&alice).await.must()?.is_empty());

    let drained = store.drain_offline(&bob).await.must()?;
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].id, id1);
    assert_eq!(drained[0].recipient_jid, bob);
    assert_eq!(drained[0].sender_jid, alice);
    assert_eq!(drained[0].stanza_xml, msg1);
    assert_eq!(drained[0].created_at_ms, 1_700_000_002_000);
    assert_eq!(drained[1].id, id2);
    assert_eq!(drained[1].recipient_jid, bob);
    assert_eq!(drained[1].sender_jid, carol);
    assert_eq!(drained[1].stanza_xml, msg2);
    assert_eq!(drained[1].created_at_ms, 1_700_000_002_100);

    // Second drain returns empty list.
    assert!(store.drain_offline(&bob).await.must()?.is_empty());

    // Batch offline enqueue preserves order across count and byte chunk boundaries.
    let mut batch_items = Vec::new();
    for i in 0..505_i64 {
        batch_items.push(OfflineEnqueueItem {
            recipient_jid: bob.clone(),
            sender_jid: alice.clone(),
            stanza_xml: format!("<message to='bob@example.com'><body>b{i}</body></message>"),
            created_at_ms: 1_700_000_003_000 + i,
            receive_seq: next_receive_seq(),
        });
    }
    let batch_ids = store.enqueue_offline_batch(&batch_items).await.must()?;
    assert_eq!(batch_ids.len(), 505);
    for w in batch_ids.windows(2) {
        assert!(w[1] > w[0]);
    }
    let listed_batch = store.list_offline(&bob).await.must()?;
    assert_eq!(listed_batch.len(), 505);
    assert_eq!(listed_batch[0].created_at_ms, 1_700_000_003_000);
    assert_eq!(listed_batch[504].created_at_ms, 1_700_000_003_504);
    assert_eq!(
        store.delete_offline_ids(&bob, &batch_ids).await.must()?,
        505
    );
    assert!(store.list_offline(&bob).await.must()?.is_empty());

    // Offline cursor pagination: max_count, max_bytes, and oversized single-row progress.
    let page_items = vec![
        OfflineEnqueueItem {
            recipient_jid: bob.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>1111111111</body></message>".to_string(),
            created_at_ms: 1_700_000_004_001,
            receive_seq: next_receive_seq(),
        },
        OfflineEnqueueItem {
            recipient_jid: bob.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>2222222222</body></message>".to_string(),
            created_at_ms: 1_700_000_004_002,
            receive_seq: next_receive_seq(),
        },
        OfflineEnqueueItem {
            recipient_jid: bob.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>3333333333</body></message>".to_string(),
            created_at_ms: 1_700_000_004_003,
            receive_seq: next_receive_seq(),
        },
        OfflineEnqueueItem {
            recipient_jid: bob.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>4444444444</body></message>".to_string(),
            created_at_ms: 1_700_000_004_004,
            receive_seq: next_receive_seq(),
        },
    ];
    let page_ids = store.enqueue_offline_batch(&page_items).await.must()?;
    let one_len = page_items[0].stanza_xml.len();

    // max_count caps at 2.
    let p1 = store
        .list_offline_page(&bob, 0, 2, usize::MAX)
        .await
        .must()?;
    assert_eq!(p1.len(), 2);
    assert_eq!(p1[0].id, page_ids[0]);
    assert_eq!(p1[1].id, page_ids[1]);

    // Cursor after page 1 returns remaining 2.
    let p2 = store
        .list_offline_page(&bob, p1[1].id, 10, usize::MAX)
        .await
        .must()?;
    assert_eq!(p2.len(), 2);
    assert_eq!(p2[0].id, page_ids[2]);
    assert_eq!(p2[1].id, page_ids[3]);

    // Past last id returns empty.
    assert!(
        store
            .list_offline_page(&bob, page_ids[3], 10, usize::MAX)
            .await
            .must()?
            .is_empty()
    );

    // max_bytes caps cumulative stanza_xml.len() (fits 2, stops before 3rd).
    let pb = store
        .list_offline_page(&bob, 0, 10, one_len * 2)
        .await
        .must()?;
    assert_eq!(pb.len(), 2);
    assert_eq!(pb[0].id, page_ids[0]);
    assert_eq!(pb[1].id, page_ids[1]);

    // Oversized single row (max_bytes = 1 < stanza_xml.len()) still returns 1 row.
    let po = store.list_offline_page(&bob, 0, 10, 1).await.must()?;
    assert_eq!(po.len(), 1);
    assert_eq!(po[0].id, page_ids[0]);

    // max_count = 0 returns empty.
    assert!(
        store
            .list_offline_page(&bob, 0, 0, usize::MAX)
            .await
            .must()?
            .is_empty()
    );

    // Multi-byte UTF-8 (CJK): max_bytes must count bytes, not characters.
    let cjk = BareJid::parse("cjk@example.com").must()?;
    let cjk_xml = format!("<message><body>{}</body></message>", "中".repeat(50));
    let cjk_items: Vec<OfflineEnqueueItem> = (0..4_i64)
        .map(|i| OfflineEnqueueItem {
            recipient_jid: cjk.clone(),
            sender_jid: alice.clone(),
            stanza_xml: cjk_xml.clone(),
            created_at_ms: 1_700_000_005_000 + i,
            receive_seq: next_receive_seq(),
        })
        .collect();
    let cjk_ids = store.enqueue_offline_batch(&cjk_items).await.must()?;
    let cjk_page = store
        .list_offline_page(&cjk, 0, 10, cjk_xml.len() * 2)
        .await
        .must()?;
    assert_eq!(cjk_page.len(), 2);
    assert_eq!(store.delete_offline_ids(&cjk, &cjk_ids).await.must()?, 4);

    assert_eq!(
        store.delete_offline_ids(&bob, &page_ids).await.must()?,
        page_ids.len()
    );

    // Multi-round ordered offline pagination: inserting earlier `receive_seq` rows
    // AFTER reading page 1 must still be delivered in round 2 with zero loss/dups.
    let mid = BareJid::parse("midpage@example.com").must()?;
    let round1_items = vec![
        OfflineEnqueueItem {
            recipient_jid: mid.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>r1-0</body></message>".to_string(),
            created_at_ms: 1_700_000_006_000,
            receive_seq: 1_700_000_006_000_100,
        },
        OfflineEnqueueItem {
            recipient_jid: mid.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>r1-1</body></message>".to_string(),
            created_at_ms: 1_700_000_006_000,
            receive_seq: 1_700_000_006_000_101,
        },
        OfflineEnqueueItem {
            recipient_jid: mid.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>r1-2</body></message>".to_string(),
            created_at_ms: 1_700_000_006_000,
            receive_seq: 1_700_000_006_000_102,
        },
        OfflineEnqueueItem {
            recipient_jid: mid.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>r1-3</body></message>".to_string(),
            created_at_ms: 1_700_000_006_000,
            receive_seq: 1_700_000_006_000_103,
        },
    ];
    let mut mid_ids = store.enqueue_offline_batch(&round1_items).await.must()?;

    // Read page 1 of round 1 (2 rows).
    let res1 = store
        .list_offline_page_ordered(&mid, OfflinePageCursor::start(), 2, usize::MAX)
        .await
        .must()?;
    assert!(res1.is_first_round);
    assert_eq!(res1.messages.len(), 2);
    assert_eq!(
        res1.messages[0].stanza_xml,
        "<message><body>r1-0</body></message>"
    );
    assert_eq!(
        res1.messages[1].stanza_xml,
        "<message><body>r1-1</body></message>"
    );

    // Mid-pagination: insert 2 rows with SMALLER `receive_seq` (earlier than page 1!).
    let late_items = vec![
        OfflineEnqueueItem {
            recipient_jid: mid.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>late-0</body></message>".to_string(),
            created_at_ms: 1_700_000_005_900,
            receive_seq: 1_700_000_005_900_050,
        },
        OfflineEnqueueItem {
            recipient_jid: mid.clone(),
            sender_jid: alice.clone(),
            stanza_xml: "<message><body>late-1</body></message>".to_string(),
            created_at_ms: 1_700_000_005_900,
            receive_seq: 1_700_000_005_900_051,
        },
    ];
    mid_ids.extend(store.enqueue_offline_batch(&late_items).await.must()?);

    // Drain remaining pages across rounds until `next_cursor` is None.
    let mut collected: Vec<String> = res1.messages.into_iter().map(|m| m.stanza_xml).collect();
    let mut cur = res1.next_cursor;
    while let Some(c) = cur {
        let page = store
            .list_offline_page_ordered(&mid, c, 2, usize::MAX)
            .await
            .must()?;
        collected.extend(page.messages.into_iter().map(|m| m.stanza_xml));
        cur = page.next_cursor;
    }
    assert_eq!(
        collected,
        vec![
            "<message><body>r1-0</body></message>",
            "<message><body>r1-1</body></message>",
            "<message><body>r1-2</body></message>",
            "<message><body>r1-3</body></message>",
            "<message><body>late-0</body></message>",
            "<message><body>late-1</body></message>",
        ],
        "earlier-seq rows inserted mid-pagination must be delivered in round 2 in exact receive_seq order"
    );
    assert_eq!(
        store.delete_offline_ids(&mid, &mid_ids).await.must()?,
        mid_ids.len()
    );

    // MAM archive batch append + filtering + RSM pagination.
    let mut mam_batch = Vec::new();
    for i in 1..=5_i64 {
        mam_batch.push(MamMessage {
            id: 0,
            stanza_id: format!("mam-bob-{i}"),
            owner_jid: alice.clone(),
            peer_jid: bob.clone(),
            direction: if i % 2 == 0 {
                "out".to_string()
            } else {
                "in".to_string()
            },
            stanza_xml: format!("<message><body>m{i}</body></message>"),
            created_at_ms: 1_700_000_010_000 + i * 1_000,
        });
    }
    mam_batch.push(MamMessage {
        id: 0,
        stanza_id: "mam-carol-1".to_string(),
        owner_jid: alice.clone(),
        peer_jid: carol.clone(),
        direction: "in".to_string(),
        stanza_xml: "<message><body>from-carol</body></message>".to_string(),
        created_at_ms: 1_700_000_020_000,
    });
    let ids = store.append_mam_batch(mam_batch).await.must()?;
    assert_eq!(ids.len(), 6);

    let page1 = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 2,
        })
        .await
        .must()?;
    assert_eq!(page1.messages.len(), 2);
    assert!(!page1.complete);
    assert_eq!(page1.count, 5);
    assert_eq!(page1.messages[0].stanza_id, "mam-bob-1");
    assert_eq!(page1.messages[1].stanza_id, "mam-bob-2");

    let page2 = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: None,
            end_ms: None,
            after_id: page1.last_id,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 2,
        })
        .await
        .must()?;
    assert_eq!(page2.messages.len(), 2);
    assert!(!page2.complete);
    assert_eq!(page2.messages[0].stanza_id, "mam-bob-3");
    assert_eq!(page2.messages[1].stanza_id, "mam-bob-4");

    let page3 = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: None,
            end_ms: None,
            after_id: page2.last_id,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 2,
        })
        .await
        .must()?;
    assert_eq!(page3.messages.len(), 1);
    assert!(page3.complete);
    assert_eq!(page3.messages[0].stanza_id, "mam-bob-5");

    // Time range filtering (start / end).
    let ranged = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: Some(1_700_000_012_000),
            end_ms: Some(1_700_000_014_000),
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: None,
            before_last: false,
            max: 10,
        })
        .await
        .must()?;
    assert_eq!(ranged.messages.len(), 3);
    assert!(ranged.complete);

    // Unified stanza_id cursor pagination + item-not-found on missing cursor (Stage A).
    let by_sid = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: Some("mam-bob-2".to_string()),
            before_stanza_id: None,
            before_last: false,
            max: 2,
        })
        .await
        .must()?;
    assert_eq!(by_sid.messages.len(), 2);
    assert_eq!(by_sid.first_stanza_id.as_deref(), Some("mam-bob-3"));
    assert_eq!(by_sid.last_stanza_id.as_deref(), Some("mam-bob-4"));

    let by_before_sid = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: None,
            before_stanza_id: Some("mam-bob-4".to_string()),
            before_last: false,
            max: 2,
        })
        .await
        .must()?;
    assert_eq!(by_before_sid.messages.len(), 2);
    assert_eq!(by_before_sid.first_stanza_id.as_deref(), Some("mam-bob-2"));
    assert_eq!(by_before_sid.last_stanza_id.as_deref(), Some("mam-bob-3"));

    let missing_err = store
        .query_mam(&MamQuery {
            owner_jid: alice.clone(),
            with: Some(bob.clone()),
            start_ms: None,
            end_ms: None,
            after_id: None,
            before_id: None,
            after_stanza_id: Some("no-such-cursor".to_string()),
            before_stanza_id: None,
            before_last: false,
            max: 2,
        })
        .await
        .must_err()?;
    assert!(matches!(missing_err, StoreError::NotFound(_)));

    // FAST tokens: store, list, delete, prune expired.
    let hash_live = [0xAA; 32];
    let hash_expired = [0xBB; 32];
    store
        .store_fast_token(FastTokenRecord {
            token_hash: hash_live,
            bare_jid: alice.clone(),
            expires_at_ms: 2_000_000_000_000,
            created_at_ms: 1_700_000_000_000,
        })
        .await
        .must()?;
    store
        .store_fast_token(FastTokenRecord {
            token_hash: hash_expired,
            bare_jid: alice.clone(),
            expires_at_ms: 1_600_000_000_000,
            created_at_ms: 1_500_000_000_000,
        })
        .await
        .must()?;

    let tokens = store.list_fast_tokens(&alice).await.must()?;
    assert_eq!(tokens.len(), 2);

    let pruned = store
        .prune_expired_fast_tokens(1_700_000_000_000)
        .await
        .must()?;
    assert_eq!(pruned, 1);

    let tokens_after_prune = store.list_fast_tokens(&alice).await.must()?;
    assert_eq!(tokens_after_prune.len(), 1);
    assert_eq!(tokens_after_prune[0].token_hash, hash_live);

    assert!(store.delete_fast_token(&hash_live).await.must()?);
    assert!(!store.delete_fast_token(&hash_live).await.must()?);
    assert!(store.list_fast_tokens(&alice).await.must()?.is_empty());

    Ok(())
}
