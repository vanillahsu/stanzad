pub mod hiqlite;
pub mod memory;

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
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
    pub before_last: bool,
    pub max: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MamPage {
    pub messages: Vec<MamMessage>,
    pub complete: bool,
    pub first_id: Option<i64>,
    pub last_id: Option<i64>,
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

    fn drain_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>>;

    fn append_mam_batch<'a>(&'a self, messages: Vec<MamMessage>) -> StoreFuture<'a, Vec<i64>>;

    fn query_mam<'a>(&'a self, query: &'a MamQuery) -> StoreFuture<'a, MamPage>;

    fn store_fast_token<'a>(&'a self, record: FastTokenRecord) -> StoreFuture<'a, ()>;

    fn list_fast_tokens<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Vec<FastTokenRecord>>;

    fn delete_fast_token<'a>(&'a self, token_hash: &'a [u8; 32]) -> StoreFuture<'a, bool>;

    fn prune_expired_fast_tokens<'a>(&'a self, now_ms: i64) -> StoreFuture<'a, usize>;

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
            before_last: false,
            max: 10,
        })
        .await
        .must()?;
    assert_eq!(ranged.messages.len(), 3);
    assert!(ranged.complete);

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
