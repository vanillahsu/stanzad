use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};

use parking_lot::RwLock;

use crate::jid::BareJid;
use crate::sasl::ScramCredential;
use crate::store::{
    AccountRecord, FastTokenRecord, MamMessage, MamPage, MamQuery, MucAffiliation, MucHistoryEntry,
    MucRoom, OfflineEnqueueItem, OfflineMessage, OfflinePageCursor, OfflinePageResult, PepItem,
    RosterItem, Store, StoreError, StoreFuture,
};

#[derive(Debug, Default)]
struct MemoryState {
    accounts: HashMap<String, AccountRecord>,
    rosters: HashMap<String, BTreeMap<String, RosterItem>>,
    offline: HashMap<String, Vec<OfflineMessage>>,
    next_offline_id: i64,
    mam: Vec<MamMessage>,
    next_mam_id: i64,
    fast_tokens: HashMap<[u8; 32], FastTokenRecord>,
    muc_rooms: HashMap<String, MucRoom>,
    muc_affiliations: HashMap<(String, String), MucAffiliation>,
    muc_history: HashMap<String, Vec<MucHistoryEntry>>,
    next_muc_history_id: i64,
    pep_items: HashMap<(String, String, String), PepItem>,
}

/// Thread-safe in-memory [`Store`] implementation for fast isolated unit and integration tests.
///
/// The internal `parking_lot::RwLock` is never held across an `.await` point.
#[derive(Debug, Default)]
pub struct MemoryStore {
    state: RwLock<MemoryState>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(MemoryState {
                next_offline_id: 1,
                next_mam_id: 1,
                next_muc_history_id: 1,
                ..MemoryState::default()
            }),
        }
    }
}

impl Store for MemoryStore {
    fn create_account<'a>(
        &'a self,
        jid: &'a BareJid,
        credential: ScramCredential,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        let key = jid.as_str().to_string();
        let res = {
            let mut state = self.state.write();
            match state.accounts.entry(key) {
                Entry::Occupied(occ) => Err(StoreError::AlreadyExists(occ.key().clone())),
                Entry::Vacant(vac) => {
                    vac.insert(AccountRecord {
                        jid: jid.clone(),
                        credential,
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                    });
                    Ok(())
                }
            }
        };
        Box::pin(std::future::ready(res))
    }

    fn get_account<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Option<AccountRecord>> {
        let res = {
            let state = self.state.read();
            Ok(state.accounts.get(jid.as_str()).cloned())
        };
        Box::pin(std::future::ready(res))
    }

    fn update_password<'a>(
        &'a self,
        jid: &'a BareJid,
        credential: ScramCredential,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        let key = jid.as_str();
        let res = {
            let mut state = self.state.write();
            match state.accounts.get_mut(key) {
                Some(account) => {
                    account.credential = credential;
                    account.updated_at_ms = now_ms;
                    Ok(())
                }
                None => Err(StoreError::NotFound(key.to_string())),
            }
        };
        Box::pin(std::future::ready(res))
    }

    fn upsert_roster_item<'a>(
        &'a self,
        owner: &'a BareJid,
        item: RosterItem,
    ) -> StoreFuture<'a, ()> {
        let owner_key = owner.as_str().to_string();
        let contact_key = item.jid.as_str().to_string();
        {
            let mut state = self.state.write();
            state
                .rosters
                .entry(owner_key)
                .or_default()
                .insert(contact_key, item);
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn list_roster<'a>(&'a self, owner: &'a BareJid) -> StoreFuture<'a, Vec<RosterItem>> {
        let items = {
            let state = self.state.read();
            state
                .rosters
                .get(owner.as_str())
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default()
        };
        Box::pin(std::future::ready(Ok(items)))
    }

    fn delete_roster_item<'a>(
        &'a self,
        owner: &'a BareJid,
        contact: &'a BareJid,
    ) -> StoreFuture<'a, bool> {
        let removed = {
            let mut state = self.state.write();
            state
                .rosters
                .get_mut(owner.as_str())
                .and_then(|m| m.remove(contact.as_str()))
                .is_some()
        };
        Box::pin(std::future::ready(Ok(removed)))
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
        crate::store::seed_receive_seq_floor(receive_seq);
        let id = {
            let mut state = self.state.write();
            let id = state.next_offline_id;
            state.next_offline_id = state.next_offline_id.saturating_add(1);
            state
                .offline
                .entry(recipient.as_str().to_string())
                .or_default()
                .push(OfflineMessage {
                    id,
                    recipient_jid: recipient.clone(),
                    sender_jid: sender.clone(),
                    stanza_xml,
                    created_at_ms: now_ms,
                    receive_seq,
                });
            id
        };
        Box::pin(std::future::ready(Ok(id)))
    }

    fn enqueue_offline_batch<'a>(
        &'a self,
        items: &'a [OfflineEnqueueItem],
    ) -> StoreFuture<'a, Vec<i64>> {
        let mut ids = Vec::with_capacity(items.len());
        if !items.is_empty() {
            let mut state = self.state.write();
            for item in items {
                crate::store::seed_receive_seq_floor(item.receive_seq);
                let id = state.next_offline_id;
                state.next_offline_id = state.next_offline_id.saturating_add(1);
                state
                    .offline
                    .entry(item.recipient_jid.as_str().to_string())
                    .or_default()
                    .push(OfflineMessage {
                        id,
                        recipient_jid: item.recipient_jid.clone(),
                        sender_jid: item.sender_jid.clone(),
                        stanza_xml: item.stanza_xml.clone(),
                        created_at_ms: item.created_at_ms,
                        receive_seq: item.receive_seq,
                    });
                ids.push(id);
            }
        }
        Box::pin(std::future::ready(Ok(ids)))
    }

    fn drain_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>> {
        let mut drained = {
            let mut state = self.state.write();
            state.offline.remove(recipient.as_str()).unwrap_or_default()
        };
        drained.sort_by_key(|m| (m.receive_seq, m.id));
        Box::pin(std::future::ready(Ok(drained)))
    }

    fn list_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, Vec<OfflineMessage>> {
        let list = {
            let state = self.state.read();
            let mut msgs = state
                .offline
                .get(recipient.as_str())
                .cloned()
                .unwrap_or_default();
            msgs.sort_by_key(|m| (m.receive_seq, m.id));
            msgs
        };
        Box::pin(std::future::ready(Ok(list)))
    }

    fn list_offline_page<'a>(
        &'a self,
        recipient: &'a BareJid,
        after_id: i64,
        max_count: usize,
        max_bytes: usize,
    ) -> StoreFuture<'a, Vec<OfflineMessage>> {
        let page = if max_count == 0 {
            Vec::new()
        } else {
            let state = self.state.read();
            let mut refs: Vec<&OfflineMessage> = state
                .offline
                .get(recipient.as_str())
                .map(|list| list.iter().filter(|m| m.id > after_id).collect())
                .unwrap_or_default();
            refs.sort_by_key(|m| m.id);
            let mut out = Vec::new();
            let mut total_bytes = 0_usize;
            for msg in refs.into_iter().take(max_count) {
                let len = msg.stanza_xml.len();
                if !out.is_empty() && total_bytes.saturating_add(len) > max_bytes {
                    break;
                }
                total_bytes = total_bytes.saturating_add(len);
                out.push(msg.clone());
            }
            out
        };
        Box::pin(std::future::ready(Ok(page)))
    }

    fn list_offline_page_ordered<'a>(
        &'a self,
        recipient: &'a BareJid,
        cursor: OfflinePageCursor,
        max_count: usize,
        max_bytes: usize,
    ) -> StoreFuture<'a, OfflinePageResult> {
        let is_first_round = cursor.min_id_exclusive == 0;
        let res = if max_count == 0 {
            OfflinePageResult {
                messages: Vec::new(),
                next_cursor: None,
                is_first_round,
            }
        } else {
            let state = self.state.read();
            let list_opt = state.offline.get(recipient.as_str());
            let snap_max = match cursor.max_id_inclusive {
                Some(m) => Some(m),
                None => list_opt.and_then(|list| {
                    list.iter()
                        .filter(|m| m.id > cursor.min_id_exclusive)
                        .map(|m| m.id)
                        .max()
                }),
            };
            let Some(snap_max) = snap_max else {
                return Box::pin(std::future::ready(Ok(OfflinePageResult {
                    messages: Vec::new(),
                    next_cursor: None,
                    is_first_round,
                })));
            };
            let mut refs: Vec<&OfflineMessage> = list_opt
                .map(|list| {
                    list.iter()
                        .filter(|m| m.id > cursor.min_id_exclusive && m.id <= snap_max)
                        .filter(|m| match cursor.after_seq_id {
                            Some((seq, id)) => (m.receive_seq, m.id) > (seq, id),
                            None => true,
                        })
                        .collect()
                })
                .unwrap_or_default();
            refs.sort_by_key(|m| (m.receive_seq, m.id));
            if refs.is_empty() {
                OfflinePageResult {
                    messages: Vec::new(),
                    next_cursor: Some(OfflinePageCursor {
                        min_id_exclusive: snap_max,
                        max_id_inclusive: None,
                        after_seq_id: None,
                    }),
                    is_first_round,
                }
            } else {
                let mut out = Vec::new();
                let mut total_bytes = 0_usize;
                for msg in refs.into_iter().take(max_count) {
                    let len = msg.stanza_xml.len();
                    if !out.is_empty() && total_bytes.saturating_add(len) > max_bytes {
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(len);
                    out.push(msg.clone());
                }
                let next_after = out.last().map(|m| (m.receive_seq, m.id));
                OfflinePageResult {
                    messages: out,
                    next_cursor: Some(OfflinePageCursor {
                        min_id_exclusive: cursor.min_id_exclusive,
                        max_id_inclusive: Some(snap_max),
                        after_seq_id: next_after,
                    }),
                    is_first_round,
                }
            }
        };
        Box::pin(std::future::ready(Ok(res)))
    }

    fn count_offline<'a>(&'a self, recipient: &'a BareJid) -> StoreFuture<'a, usize> {
        let count = self
            .state
            .read()
            .offline
            .get(recipient.as_str())
            .map_or(0, Vec::len);
        Box::pin(std::future::ready(Ok(count)))
    }

    fn prune_offline_before<'a>(
        &'a self,
        cutoff_ms: i64,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        let mut removed = 0_usize;
        if batch_limit > 0 {
            let mut state = self.state.write();
            for msgs in state.offline.values_mut() {
                if removed >= batch_limit {
                    break;
                }
                let mut i = 0;
                while i < msgs.len() && removed < batch_limit {
                    if msgs[i].created_at_ms < cutoff_ms {
                        msgs.remove(i);
                        removed += 1;
                    } else {
                        i += 1;
                    }
                }
            }
            state.offline.retain(|_, v| !v.is_empty());
        }
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn prune_mam_before<'a>(
        &'a self,
        cutoff_ms: i64,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        let mut removed = 0_usize;
        if batch_limit > 0 {
            let mut state = self.state.write();
            let mut i = 0;
            while i < state.mam.len() && removed < batch_limit {
                if state.mam[i].created_at_ms < cutoff_ms {
                    state.mam.remove(i);
                    removed += 1;
                } else {
                    i += 1;
                }
            }
        }
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn prune_muc_history_before<'a>(
        &'a self,
        cutoff_ms: i64,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        let mut removed = 0_usize;
        if batch_limit > 0 {
            let mut state = self.state.write();
            for hist in state.muc_history.values_mut() {
                if removed >= batch_limit {
                    break;
                }
                let mut i = 0;
                while i < hist.len() && removed < batch_limit {
                    if hist[i].created_at_ms < cutoff_ms {
                        hist.remove(i);
                        removed += 1;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn trim_mam_excess_all<'a>(
        &'a self,
        max_per_user: usize,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        let mut removed = 0_usize;
        if max_per_user > 0 && batch_limit > 0 {
            let mut state = self.state.write();
            let mut counts: std::collections::HashMap<String, usize> =
                std::collections::HashMap::new();
            for m in &state.mam {
                *counts.entry(m.owner_jid.as_str().to_string()).or_insert(0) += 1;
            }
            let mut i = 0;
            while i < state.mam.len() && removed < batch_limit {
                let owner = state.mam[i].owner_jid.as_str();
                if let Some(cnt) = counts.get_mut(owner)
                    && *cnt > max_per_user
                {
                    *cnt -= 1;
                    state.mam.remove(i);
                    removed += 1;
                } else {
                    i += 1;
                }
            }
        }
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn trim_muc_history_excess<'a>(
        &'a self,
        room_jid: &'a BareJid,
        max_per_room: usize,
        batch_limit: usize,
    ) -> StoreFuture<'a, usize> {
        let mut removed = 0_usize;
        if max_per_room > 0 && batch_limit > 0 {
            let mut state = self.state.write();
            if let Some(hist) = state.muc_history.get_mut(room_jid.as_str())
                && hist.len() > max_per_room
            {
                let excess = (hist.len() - max_per_room).min(batch_limit);
                hist.drain(..excess);
                removed = excess;
            }
        }
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn delete_offline_ids<'a>(
        &'a self,
        recipient: &'a BareJid,
        ids: &'a [i64],
    ) -> StoreFuture<'a, usize> {
        let removed = if ids.is_empty() {
            0
        } else {
            let id_set: std::collections::HashSet<i64> = ids.iter().copied().collect();
            let mut state = self.state.write();
            let mut count = 0_usize;
            let mut remove_key = false;
            if let Some(msgs) = state.offline.get_mut(recipient.as_str()) {
                let before = msgs.len();
                msgs.retain(|m| !id_set.contains(&m.id));
                count = before.saturating_sub(msgs.len());
                remove_key = msgs.is_empty();
            }
            if remove_key {
                state.offline.remove(recipient.as_str());
            }
            count
        };
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn append_mam_batch<'a>(&'a self, messages: Vec<MamMessage>) -> StoreFuture<'a, Vec<i64>> {
        let mut ids = Vec::with_capacity(messages.len());
        let res = {
            let mut state = self.state.write();
            for mut msg in messages {
                if state.mam.iter().any(|m| m.stanza_id == msg.stanza_id) {
                    return Box::pin(std::future::ready(Err(StoreError::AlreadyExists(
                        msg.stanza_id,
                    ))));
                }
                let id = state.next_mam_id;
                state.next_mam_id = state.next_mam_id.saturating_add(1);
                msg.id = id;
                state.mam.push(msg);
                ids.push(id);
            }
            Ok(ids)
        };
        Box::pin(std::future::ready(res))
    }

    fn query_mam<'a>(&'a self, query: &'a MamQuery) -> StoreFuture<'a, MamPage> {
        let res = (|| -> Result<MamPage, StoreError> {
            let state = self.state.read();
            let after_key = if let Some(ref sid) = query.after_stanza_id {
                let row = state
                    .mam
                    .iter()
                    .find(|m| m.owner_jid == query.owner_jid && m.stanza_id == *sid)
                    .ok_or_else(|| StoreError::NotFound(format!("MAM cursor not found: {sid}")))?;
                Some((row.created_at_ms, row.id))
            } else {
                None
            };
            let before_key = if let Some(ref sid) = query.before_stanza_id {
                let row = state
                    .mam
                    .iter()
                    .find(|m| m.owner_jid == query.owner_jid && m.stanza_id == *sid)
                    .ok_or_else(|| StoreError::NotFound(format!("MAM cursor not found: {sid}")))?;
                Some((row.created_at_ms, row.id))
            } else {
                None
            };

            let mut matched: Vec<MamMessage> = state
                .mam
                .iter()
                .filter(|m| m.owner_jid == query.owner_jid)
                .filter(|m| query.with.as_ref().is_none_or(|w| &m.peer_jid == w))
                .filter(|m| query.start_ms.is_none_or(|s| m.created_at_ms >= s))
                .filter(|m| query.end_ms.is_none_or(|e| m.created_at_ms <= e))
                .cloned()
                .collect();
            matched.sort_by_key(|m| (m.created_at_ms, m.id));
            let count = matched.len();

            let mut filtered: Vec<MamMessage> = matched
                .into_iter()
                .filter(|m| query.after_id.is_none_or(|a| m.id > a))
                .filter(|m| query.before_id.is_none_or(|b| m.id < b))
                .filter(|m| after_key.is_none_or(|k| (m.created_at_ms, m.id) > k))
                .filter(|m| before_key.is_none_or(|k| (m.created_at_ms, m.id) < k))
                .collect();

            let max = query.max;
            let (messages, complete) = if max == 0 {
                let complete = filtered.is_empty();
                (Vec::new(), complete)
            } else if query.before_last
                || query.before_id.is_some()
                || query.before_stanza_id.is_some()
            {
                if filtered.len() > max {
                    let keep_from = filtered.len() - max;
                    let slice = filtered.split_off(keep_from);
                    (slice, false)
                } else {
                    (filtered, true)
                }
            } else if filtered.len() > max {
                filtered.truncate(max);
                (filtered, false)
            } else {
                (filtered, true)
            };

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
        })();
        Box::pin(std::future::ready(res))
    }

    fn store_fast_token<'a>(&'a self, record: FastTokenRecord) -> StoreFuture<'a, ()> {
        {
            let mut state = self.state.write();
            state.fast_tokens.insert(record.token_hash, record);
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn list_fast_tokens<'a>(&'a self, jid: &'a BareJid) -> StoreFuture<'a, Vec<FastTokenRecord>> {
        let records = {
            let state = self.state.read();
            state
                .fast_tokens
                .values()
                .filter(|r| &r.bare_jid == jid)
                .cloned()
                .collect()
        };
        Box::pin(std::future::ready(Ok(records)))
    }

    fn delete_fast_token<'a>(&'a self, token_hash: &'a [u8; 32]) -> StoreFuture<'a, bool> {
        let removed = {
            let mut state = self.state.write();
            state.fast_tokens.remove(token_hash).is_some()
        };
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn prune_expired_fast_tokens<'a>(&'a self, now_ms: i64) -> StoreFuture<'a, usize> {
        let pruned = {
            let mut state = self.state.write();
            let before = state.fast_tokens.len();
            state.fast_tokens.retain(|_, r| r.expires_at_ms > now_ms);
            before.saturating_sub(state.fast_tokens.len())
        };
        Box::pin(std::future::ready(Ok(pruned)))
    }

    fn delete_all_fast_tokens<'a>(&'a self) -> StoreFuture<'a, usize> {
        let removed = {
            let mut state = self.state.write();
            let n = state.fast_tokens.len();
            state.fast_tokens.clear();
            n
        };
        Box::pin(std::future::ready(Ok(removed)))
    }

    fn upsert_muc_room<'a>(&'a self, room: MucRoom) -> StoreFuture<'a, ()> {
        {
            let mut state = self.state.write();
            state
                .muc_rooms
                .insert(room.room_jid.as_str().to_owned(), room);
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn get_muc_room<'a>(&'a self, room_jid: &'a BareJid) -> StoreFuture<'a, Option<MucRoom>> {
        let room = {
            let state = self.state.read();
            state.muc_rooms.get(room_jid.as_str()).cloned()
        };
        Box::pin(std::future::ready(Ok(room)))
    }

    fn set_muc_affiliation<'a>(
        &'a self,
        room_jid: &'a BareJid,
        bare_jid: &'a BareJid,
        affiliation: MucAffiliation,
        _now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        {
            let mut state = self.state.write();
            state.muc_affiliations.insert(
                (room_jid.as_str().to_owned(), bare_jid.as_str().to_owned()),
                affiliation,
            );
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn get_muc_affiliation<'a>(
        &'a self,
        room_jid: &'a BareJid,
        bare_jid: &'a BareJid,
    ) -> StoreFuture<'a, MucAffiliation> {
        let aff = {
            let state = self.state.read();
            state
                .muc_affiliations
                .get(&(room_jid.as_str().to_owned(), bare_jid.as_str().to_owned()))
                .copied()
                .unwrap_or(MucAffiliation::None)
        };
        Box::pin(std::future::ready(Ok(aff)))
    }

    fn append_muc_history<'a>(&'a self, mut entry: MucHistoryEntry) -> StoreFuture<'a, i64> {
        let id = {
            let mut state = self.state.write();
            let id = state.next_muc_history_id;
            state.next_muc_history_id = id.saturating_add(1);
            entry.id = id;
            state
                .muc_history
                .entry(entry.room_jid.as_str().to_owned())
                .or_default()
                .push(entry);
            id
        };
        Box::pin(std::future::ready(Ok(id)))
    }

    fn load_muc_history<'a>(
        &'a self,
        room_jid: &'a BareJid,
        max_stanzas: usize,
    ) -> StoreFuture<'a, Vec<MucHistoryEntry>> {
        let items = {
            let state = self.state.read();
            let Some(hist) = state.muc_history.get(room_jid.as_str()) else {
                return Box::pin(std::future::ready(Ok(Vec::new())));
            };
            let start = hist.len().saturating_sub(max_stanzas);
            hist[start..].to_vec()
        };
        Box::pin(std::future::ready(Ok(items)))
    }

    fn put_pep_item<'a>(&'a self, item: PepItem) -> StoreFuture<'a, ()> {
        {
            let mut state = self.state.write();
            state.pep_items.insert(
                (
                    item.owner_jid.as_str().to_owned(),
                    item.node.clone(),
                    item.item_id.clone(),
                ),
                item,
            );
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn get_pep_item<'a>(
        &'a self,
        owner: &'a BareJid,
        node: &'a str,
        item_id: &'a str,
    ) -> StoreFuture<'a, Option<PepItem>> {
        let item = {
            let state = self.state.read();
            state
                .pep_items
                .get(&(
                    owner.as_str().to_owned(),
                    node.to_owned(),
                    item_id.to_owned(),
                ))
                .cloned()
        };
        Box::pin(std::future::ready(Ok(item)))
    }

    fn list_pep_items<'a>(
        &'a self,
        owner: &'a BareJid,
        node: &'a str,
    ) -> StoreFuture<'a, Vec<PepItem>> {
        let items = {
            let state = self.state.read();
            state
                .pep_items
                .iter()
                .filter(|((o, n, _), _)| o == owner.as_str() && n == node)
                .map(|(_, v)| v.clone())
                .collect()
        };
        Box::pin(std::future::ready(Ok(items)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::run_store_contract;

    #[tokio::test]
    async fn memory_store_passes_contract() -> Result<(), String> {
        let store = MemoryStore::new();
        run_store_contract(&store).await
    }
}
