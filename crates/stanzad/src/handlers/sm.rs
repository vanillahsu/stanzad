//! XEP-0198 Stream Management with bounded in-memory unacknowledged queues.
//!
//! Resumption state is strictly ephemeral and never persisted into Raft/`hiqlite`.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use parking_lot::Mutex;

use crate::config::SmConfig;
use crate::handlers::{
    NS_STANZAS_ERR, NS_STREAM, NS_STREAMS_ERR, XmlNode, parse_single_xml_element,
};
use crate::jid::{BareJid, FullJid, Jid};
use crate::store::{
    OFFLINE_BATCH_MAX_BYTES, OFFLINE_BATCH_MAX_COUNT, OfflineEnqueueItem, OfflineMessage, Store,
    StoreError, now_epoch_ms,
};
use crate::xml::XmlWriter;

pub const NS_SM: &str = "urn:xmpp:sm:3";
pub const NS_MAM_2: &str = "urn:xmpp:mam:2";
pub const NS_MAM_1: &str = "urn:xmpp:mam:1";
pub const NS_CARBONS_2: &str = "urn:xmpp:carbons:2";
pub const NS_PUBSUB_EVENT: &str = "http://jabber.org/protocol/pubsub#event";

pub const SM_QUEUE_CAPACITY: usize = 1024;
pub const SM_MAX_UNACKED_BYTES: usize = 16 * 1024 * 1024;
pub const SM_MAX_GLOBAL_BYTES: usize = 256 * 1024 * 1024;
pub const SM_MAX_RESUMED_PER_ACCOUNT: usize = 8;
pub const SM_MAX_RESUMED_SESSIONS: usize = 4096;
pub const DEFAULT_SM_TTL: Duration = Duration::from_secs(300);
pub const DEFAULT_SM_REQUEST_EVERY: u32 = 16;
pub const DEFAULT_SM_ACK_IDLE: Duration = Duration::from_millis(5000);
pub const DEFAULT_SM_ACK_TIMEOUT: Duration = Duration::from_secs(60);

/// Runtime limits and timing parameters for XEP-0198 Stream Management.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmLimits {
    pub max_unacked: usize,
    pub max_unacked_bytes: usize,
    pub max_global_bytes: usize,
    pub max_resumed_per_account: usize,
    pub max_resumed_sessions: usize,
    pub ttl: Duration,
    pub request_every: u32,
    pub ack_idle: Duration,
    pub ack_timeout: Duration,
}

impl Default for SmLimits {
    fn default() -> Self {
        Self {
            max_unacked: SM_QUEUE_CAPACITY,
            max_unacked_bytes: SM_MAX_UNACKED_BYTES,
            max_global_bytes: SM_MAX_GLOBAL_BYTES,
            max_resumed_per_account: SM_MAX_RESUMED_PER_ACCOUNT,
            max_resumed_sessions: SM_MAX_RESUMED_SESSIONS,
            ttl: DEFAULT_SM_TTL,
            request_every: DEFAULT_SM_REQUEST_EVERY,
            ack_idle: DEFAULT_SM_ACK_IDLE,
            ack_timeout: DEFAULT_SM_ACK_TIMEOUT,
        }
    }
}

impl From<&SmConfig> for SmLimits {
    fn from(cfg: &SmConfig) -> Self {
        Self {
            max_unacked: cfg.max_unacked,
            max_unacked_bytes: cfg.max_unacked_bytes,
            max_global_bytes: cfg.max_global_bytes,
            max_resumed_per_account: cfg.max_resumed_per_account,
            max_resumed_sessions: cfg.max_resumed_sessions,
            ttl: Duration::from_secs(cfg.ttl_secs),
            request_every: cfg.request_every,
            ack_idle: Duration::from_millis(cfg.ack_idle_ms),
            ack_timeout: Duration::from_secs(cfg.ack_timeout_secs),
        }
    }
}

/// Metadata-carrying outbound stanza entry tracked by XEP-0198.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmOutboundEntry {
    pub stanza_xml: String,
    pub sender_bare: BareJid,
    pub received_at_ms: i64,
    pub receive_seq: i64,
    pub offline_id: Option<i64>,
}

impl SmOutboundEntry {
    pub fn new(
        stanza_xml: String,
        sender_bare: BareJid,
        received_at_ms: i64,
        offline_id: Option<i64>,
    ) -> Self {
        Self::with_seq(
            stanza_xml,
            sender_bare,
            received_at_ms,
            crate::store::next_receive_seq(),
            offline_id,
        )
    }

    pub fn with_seq(
        stanza_xml: String,
        sender_bare: BareJid,
        received_at_ms: i64,
        receive_seq: i64,
        offline_id: Option<i64>,
    ) -> Self {
        Self {
            stanza_xml,
            sender_bare,
            received_at_ms,
            receive_seq,
            offline_id,
        }
    }

    pub fn byte_len(&self) -> usize {
        self.stanza_xml.len()
    }
}

impl std::fmt::Display for SmOutboundEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SmOutboundEntry(from={}, len={})",
            self.sender_bare,
            self.stanza_xml.len()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmError {
    QueueFull,
    RngFailure,
}

impl std::fmt::Display for SmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueueFull => f.write_str("SM unacknowledged queue is full"),
            Self::RngFailure => f.write_str("SM random ID generation failed"),
        }
    }
}

impl std::error::Error for SmError {}

/// Generates a random hex-encoded SM stream identifier.
fn generate_sm_id() -> Result<String, SmError> {
    let mut bytes = [0_u8; 16];
    let rng = SystemRandom::new();
    rng.fill(&mut bytes).map_err(|_| SmError::RngFailure)?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
    }
    Ok(out)
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

/// Builds the unified XEP-0198 stream error for an out-of-range `h` count on
/// either `<a h='...'/>` or `<resume h='...'/>`.
pub fn build_handled_count_too_high_error() -> String {
    format!(
        "<stream:error><undefined-condition xmlns='{NS_STREAMS_ERR}'/><handled-count-too-high xmlns='{NS_SM}'/></stream:error></stream:stream>"
    )
}

/// Builds a standalone RFC 7395 WebSocket XML `<stream:error>` frame for an
/// out-of-range `h` count (declares `xmlns:stream` and omits `</stream:stream>`).
pub fn build_handled_count_too_high_error_ws() -> String {
    format!(
        "<stream:error xmlns:stream='{NS_STREAM}'><undefined-condition xmlns='{NS_STREAMS_ERR}'/><handled-count-too-high xmlns='{NS_SM}'/></stream:error>"
    )
}

/// Offline persistence and push wake-up eligibility for an outbound stanza.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflinePolicy {
    /// Do not store offline and do not trigger push (chat-state-only, `no-store`,
    /// non-messages, MUC, Carbons, MAM results, PEP events, errors, headlines).
    Drop,
    /// Store offline for later catch-up, but do NOT trigger push wake-up
    /// (XEP-0184 delivery receipts and XEP-0333 chat markers without body/encryption).
    StoreOnly,
    /// Store offline and trigger push wake-up (messages with `<body>`, encrypted
    /// payloads including bodyless OMEMO, or regular chat stanzas).
    StoreAndPush,
}

const NS_HINTS: &str = "urn:xmpp:hints";
const NS_CHATSTATES: &str = "http://jabber.org/protocol/chatstates";
const NS_RECEIPTS: &str = "urn:xmpp:receipts";
const NS_CHAT_MARKERS: &str = "urn:xmpp:chat-markers:0";
const NS_OMEMO_LEGACY: &str = "eu.siacs.conversations.axolotl";
const NS_OMEMO_2: &str = "urn:xmpp:omemo:2";
const NS_EME: &str = "urn:xmpp:eme:0";
const NS_OPENPGP_LEGACY: &str = "jabber:x:encrypted";

/// Unified storage and push classification shared by offline delivery, SM
/// hibernation persistence, MAM archiving, and MUC history persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageStoragePolicy {
    pub offline: OfflinePolicy,
    pub mam_archive: bool,
    pub muc_history: bool,
}

/// Classifies a parsed stanza element once for offline storage, push wake-up,
/// MAM archiving, and MUC room history persistence.
pub fn classify_message_storage(
    el: &crate::handlers::XmlElement,
    muc_domain: Option<&str>,
) -> MessageStoragePolicy {
    let drop_all = MessageStoragePolicy {
        offline: OfflinePolicy::Drop,
        mam_archive: false,
        muc_history: false,
    };
    if el.name != "message" {
        return drop_all;
    }
    let msg_type = el.attr("type");
    if let Some(t) = msg_type
        && matches!(t, "error" | "headline")
    {
        return drop_all;
    }
    let is_groupchat = msg_type == Some("groupchat");
    let from_muc_domain = if let (Some(muc_dom), Some(from)) = (muc_domain, el.attr("from")) {
        let bare = from.split('/').next().unwrap_or(from);
        let domain = bare.split('@').nth(1).unwrap_or(bare);
        domain.eq_ignore_ascii_case(muc_dom)
    } else {
        false
    };

    let mut has_body = false;
    let mut has_encrypted = false;
    let mut has_chat_state = false;
    let mut has_receipt_or_marker = false;
    let mut has_no_permanent_store = false;

    for node in &el.children {
        if let XmlNode::Element(child) = node {
            if child.name == "result"
                && (child.namespace == NS_MAM_2 || child.namespace == NS_MAM_1)
            {
                return drop_all;
            }
            if matches!(child.name.as_str(), "sent" | "received") && child.namespace == NS_CARBONS_2
            {
                return drop_all;
            }
            if child.name == "event" && child.namespace == NS_PUBSUB_EVENT {
                return drop_all;
            }
            if child.name == "no-store" && child.namespace == NS_HINTS {
                return drop_all;
            }
            if child.name == "no-permanent-store" && child.namespace == NS_HINTS {
                has_no_permanent_store = true;
            }
            if child.name == "body"
                && (child.namespace.is_empty()
                    || child.namespace == crate::handlers::NS_JABBER_CLIENT)
            {
                has_body = true;
            }
            if matches!(
                child.namespace.as_str(),
                NS_OMEMO_LEGACY | NS_OMEMO_2 | NS_EME | NS_OPENPGP_LEGACY
            ) {
                has_encrypted = true;
            }
            if child.namespace == NS_CHATSTATES {
                has_chat_state = true;
            }
            if (child.name == "received" && child.namespace == NS_RECEIPTS)
                || (matches!(
                    child.name.as_str(),
                    "received" | "displayed" | "acknowledged"
                ) && child.namespace == NS_CHAT_MARKERS)
            {
                has_receipt_or_marker = true;
            }
        }
    }

    let (base_offline, mam_ok, muc_ok) = if has_body || has_encrypted {
        (OfflinePolicy::StoreAndPush, true, true)
    } else if has_receipt_or_marker {
        (OfflinePolicy::StoreOnly, true, false)
    } else if has_chat_state {
        (OfflinePolicy::Drop, false, false)
    } else {
        (OfflinePolicy::StoreAndPush, true, true)
    };

    let offline = if is_groupchat || from_muc_domain {
        OfflinePolicy::Drop
    } else {
        base_offline
    };

    MessageStoragePolicy {
        offline,
        mam_archive: mam_ok && !has_no_permanent_store,
        muc_history: muc_ok && !has_no_permanent_store,
    }
}

/// Classifies an outbound stanza for offline storage and push wake-up across
/// all delivery/persistence paths.
pub fn classify_offline_message(xml: &str, muc_domain: Option<&str>) -> OfflinePolicy {
    let Some(el) = parse_single_xml_element(xml) else {
        return OfflinePolicy::Drop;
    };
    classify_message_storage(&el, muc_domain).offline
}

/// Returns `true` when `xml` is an outbound `<message>` eligible for offline
/// persistence on direct offline delivery, SM expiration, eviction, or shutdown.
pub fn is_offline_persistable(xml: &str, muc_domain: Option<&str>) -> bool {
    !matches!(
        classify_offline_message(xml, muc_domain),
        OfflinePolicy::Drop
    )
}

/// Returns `true` when `xml` should trigger a XEP-0357 push wake-up notification.
pub fn should_push_message(xml: &str, muc_domain: Option<&str>) -> bool {
    classify_offline_message(xml, muc_domain) == OfflinePolicy::StoreAndPush
}

/// Ephemeral XEP-0198 state for a single bound C2S or WebSocket session.
#[derive(Debug, Clone)]
pub struct SmSession {
    id: String,
    owner: FullJid,
    inbound_h: u32,
    outbound_h: u32,
    last_acked_h: u32,
    /// Stanzas already written to the transport (each counted in `outbound_h`).
    unacked: VecDeque<(u32, SmOutboundEntry)>,
    /// Stanzas buffered while hibernated; NOT counted in `outbound_h` until
    /// actually written after resumption, but DO count toward queue limits.
    pending: VecDeque<SmOutboundEntry>,
    /// Combined byte length of `unacked`, `pending`, and buffered presence.
    unacked_bytes: usize,
    resume_enabled: bool,
    ttl: Duration,
    limits: SmLimits,
    detached_at: Option<Instant>,
    since_last_req: u32,
    pub carbons_enabled: bool,
    pub csi_inactive: bool,
    /// True once the session has sent initial `<presence/>` (preserved across resume).
    pub initial_presence_sent: bool,
    /// True when this session inherited presence from a replaced session.
    pub inherited_presence: bool,
    /// Normal presence updates coalesced by [`Jid`] (full JID for device presence
    /// so a contact's mobile going offline does not overwrite their desktop).
    pending_presence_status: HashMap<Jid, String>,
    /// Subscription state stanzas (`subscribe`, `subscribed`, `unsubscribe`,
    /// `unsubscribed`) which may carry a bare `from` JID and must never be
    /// overwritten by normal presence.
    pending_presence_subs: VecDeque<(Jid, String)>,
}

impl SmSession {
    /// Enables XEP-0198 on a session with default limits and returns `(session, <enabled .../>)`.
    pub fn enable(owner: FullJid, resume: bool, ttl: Duration) -> Result<(Self, String), SmError> {
        let limits = SmLimits {
            ttl,
            ..SmLimits::default()
        };
        Self::enable_with_limits(owner, resume, limits)
    }

    /// Enables XEP-0198 on a session with explicit [`SmLimits`].
    pub fn enable_with_limits(
        owner: FullJid,
        resume: bool,
        limits: SmLimits,
    ) -> Result<(Self, String), SmError> {
        let id = generate_sm_id()?;
        let ttl = limits.ttl;
        let ttl_secs = ttl.as_secs().to_string();
        let mut w = XmlWriter::new();
        let xml = if resume {
            w.empty_element(
                "enabled",
                &[
                    ("xmlns", NS_SM),
                    ("id", &id),
                    ("resume", "true"),
                    ("max", &ttl_secs),
                ],
            )
            .and_then(|()| w.finish())
            .unwrap_or_default()
        } else {
            w.empty_element("enabled", &[("xmlns", NS_SM)])
                .and_then(|()| w.finish())
                .unwrap_or_default()
        };
        Ok((
            Self {
                id,
                owner,
                inbound_h: 0,
                outbound_h: 0,
                last_acked_h: 0,
                unacked: VecDeque::new(),
                pending: VecDeque::new(),
                unacked_bytes: 0,
                resume_enabled: resume,
                ttl,
                limits,
                detached_at: None,
                since_last_req: 0,
                carbons_enabled: false,
                csi_inactive: false,
                initial_presence_sent: false,
                inherited_presence: false,
                pending_presence_status: HashMap::new(),
                pending_presence_subs: VecDeque::new(),
            },
            xml,
        ))
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn owner(&self) -> &FullJid {
        &self.owner
    }

    pub fn inbound_h(&self) -> u32 {
        self.inbound_h
    }

    pub fn outbound_h(&self) -> u32 {
        self.outbound_h
    }

    pub fn last_acked_h(&self) -> u32 {
        self.last_acked_h
    }

    pub fn resume_enabled(&self) -> bool {
        self.resume_enabled
    }

    pub fn limits(&self) -> SmLimits {
        self.limits
    }

    pub fn unacked_len(&self) -> usize {
        self.unacked.len()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn total_queued_len(&self) -> usize {
        self.unacked.len() + self.pending.len()
    }

    /// Returns the set of offline message IDs already tracked in `unacked` or
    /// `pending` so `<resume>` catch-up never duplicates in-flight rows.
    pub fn offline_ids(&self) -> std::collections::HashSet<i64> {
        let mut ids = std::collections::HashSet::new();
        for (_, entry) in &self.unacked {
            if let Some(oid) = entry.offline_id {
                ids.insert(oid);
            }
        }
        for entry in &self.pending {
            if let Some(oid) = entry.offline_id {
                ids.insert(oid);
            }
        }
        ids
    }

    pub fn unacked_bytes(&self) -> usize {
        self.unacked_bytes
    }

    pub fn since_last_req(&self) -> u32 {
        self.since_last_req
    }

    pub fn reset_since_last_req(&mut self) {
        self.since_last_req = 0;
    }

    pub fn should_request_ack(&self) -> bool {
        self.since_last_req >= self.limits.request_every
    }

    /// Sets `outbound_h` and `last_acked_h` directly (unit tests for `u32` wrap-around).
    #[cfg(test)]
    pub fn set_outbound_counters_for_test(&mut self, outbound_h: u32, last_acked_h: u32) {
        self.outbound_h = outbound_h;
        self.last_acked_h = last_acked_h;
    }

    /// Increments the server's count of handled inbound stanzas.
    pub fn record_inbound(&mut self) {
        self.inbound_h = self.inbound_h.wrapping_add(1);
    }

    /// Records a stanza that has actually been written to the wire.
    /// Increments `outbound_h` using wrapping 32-bit arithmetic.
    pub fn record_outbound_entry(&mut self, entry: SmOutboundEntry) -> Result<u32, SmError> {
        let len = entry.byte_len();
        if self.total_queued_len() >= self.limits.max_unacked
            || self.unacked_bytes.saturating_add(len) > self.limits.max_unacked_bytes
        {
            return Err(SmError::QueueFull);
        }
        let next_h = self.outbound_h.wrapping_add(1);
        self.outbound_h = next_h;
        self.unacked_bytes = self.unacked_bytes.saturating_add(len);
        self.since_last_req = self.since_last_req.saturating_add(1);
        self.unacked.push_back((next_h, entry));
        Ok(next_h)
    }

    /// Convenience wrapper for recording raw XML with default metadata.
    pub fn record_outbound(&mut self, xml: String) -> Result<u32, SmError> {
        let entry = SmOutboundEntry::new(xml, self.owner.to_bare(), now_epoch_ms(), None);
        self.record_outbound_entry(entry)
    }

    /// Buffers a stanza received while the session is hibernated.
    /// Does NOT increment `outbound_h`, but DOES count toward `max_unacked` and
    /// `max_unacked_bytes`.
    ///
    /// Returns `Err(entry)` on overflow so callers can never silently drop data.
    #[must_use = "enqueue_pending returns the entry on overflow; callers must persist or handle it"]
    pub fn enqueue_pending(&mut self, entry: SmOutboundEntry) -> Result<(), SmOutboundEntry> {
        let len = entry.byte_len();
        if self.total_queued_len() >= self.limits.max_unacked
            || self.unacked_bytes.saturating_add(len) > self.limits.max_unacked_bytes
        {
            return Err(entry);
        }
        self.unacked_bytes = self.unacked_bytes.saturating_add(len);
        self.pending.push_back(entry);
        Ok(())
    }

    /// Unconditionally appends `entry` to `pending` during lossless shutdown,
    /// eviction, or takeover handoff. Callers MUST persist immediately if
    /// [`Self::is_overflowed`] becomes true.
    pub fn force_push_pending(&mut self, entry: SmOutboundEntry) {
        self.unacked_bytes = self.unacked_bytes.saturating_add(entry.byte_len());
        self.pending.push_back(entry);
    }

    /// Returns `true` when combined queued count or bytes exceed configured limits.
    pub fn is_overflowed(&self) -> bool {
        self.total_queued_len() > self.limits.max_unacked
            || self.unacked_bytes > self.limits.max_unacked_bytes
    }

    /// Records a contact presence stanza received while hibernated.
    ///
    /// - Subscription stanzas (`subscribe`, `subscribed`, `unsubscribe`,
    ///   `unsubscribed`) are queued separately (keyed by [`Jid`] so bare `from`
    ///   values are preserved) and never overwritten by normal presence updates.
    /// - Normal presence updates are coalesced by [`Jid`], keeping only the
    ///   latest stanza per sender.
    /// - Both contribute to single-session and global byte accounting.
    pub fn enqueue_pending_presence(&mut self, from: Jid, xml: String) -> Result<(), SmError> {
        let is_sub = parse_single_xml_element(&xml).is_some_and(|el| {
            el.name == "presence"
                && matches!(
                    el.attr("type"),
                    Some("subscribe" | "subscribed" | "unsubscribe" | "unsubscribed")
                )
        });
        let new_len = xml.len();
        if is_sub {
            if self.pending_presence_subs.len() >= self.limits.max_unacked
                || self.unacked_bytes.saturating_add(new_len) > self.limits.max_unacked_bytes
            {
                return Err(SmError::QueueFull);
            }
            self.unacked_bytes = self.unacked_bytes.saturating_add(new_len);
            self.pending_presence_subs.push_back((from, xml));
            Ok(())
        } else {
            let old_len = self
                .pending_presence_status
                .get(&from)
                .map_or(0, String::len);
            let next_bytes = self
                .unacked_bytes
                .saturating_sub(old_len)
                .saturating_add(new_len);
            let adds_new_key = old_len == 0 && !self.pending_presence_status.contains_key(&from);
            if (adds_new_key && self.pending_presence_status.len() >= self.limits.max_unacked)
                || next_bytes > self.limits.max_unacked_bytes
            {
                return Err(SmError::QueueFull);
            }
            self.unacked_bytes = next_bytes;
            self.pending_presence_status.insert(from, xml);
            Ok(())
        }
    }

    /// Drains buffered subscription and coalesced status presence updates,
    /// releasing their byte accounting.
    pub fn drain_pending_presence(&mut self) -> Vec<String> {
        let mut out = Vec::with_capacity(
            self.pending_presence_subs.len() + self.pending_presence_status.len(),
        );
        while let Some((_, xml)) = self.pending_presence_subs.pop_front() {
            self.unacked_bytes = self.unacked_bytes.saturating_sub(xml.len());
            out.push(xml);
        }
        for (_, xml) in self.pending_presence_status.drain() {
            self.unacked_bytes = self.unacked_bytes.saturating_sub(xml.len());
            out.push(xml);
        }
        out
    }

    /// Returns a snapshot of unacknowledged stanzas WITH their original sequence
    /// numbers for replay. Replay MUST NOT re-call `record_outbound_entry`.
    pub fn replay_entries(&self) -> Vec<(u32, SmOutboundEntry)> {
        self.unacked.iter().cloned().collect()
    }

    /// Drains stanzas buffered during hibernation so the resumed connection can
    /// write them and call `record_outbound_entry` as each one is actually sent.
    pub fn drain_pending(&mut self) -> Vec<SmOutboundEntry> {
        let mut drained = Vec::with_capacity(self.pending.len());
        while let Some(entry) = self.pending.pop_front() {
            self.unacked_bytes = self.unacked_bytes.saturating_sub(entry.byte_len());
            drained.push(entry);
        }
        drained
    }

    /// Processes an `<a h='...'/>` or `<resume h='...'/>` count using exact
    /// modular 32-bit arithmetic.
    ///
    /// Returns acknowledged offline message IDs on success, or the unified
    /// `undefined-condition` + `handled-count-too-high` stream error XML if
    /// `client_h` exceeds `outbound_h`.
    pub fn handle_ack_checked(&mut self, client_h: u32) -> Result<Vec<i64>, String> {
        let outstanding = self.outbound_h.wrapping_sub(self.last_acked_h);
        let delta = client_h.wrapping_sub(self.last_acked_h);
        if delta > outstanding {
            return Err(build_handled_count_too_high_error());
        }
        self.last_acked_h = client_h;
        let mut acked_offline_ids = Vec::new();
        while let Some((seq, _)) = self.unacked.front() {
            if client_h.wrapping_sub(*seq) < delta {
                if let Some((_, entry)) = self.unacked.pop_front() {
                    self.unacked_bytes = self.unacked_bytes.saturating_sub(entry.byte_len());
                    if let Some(oid) = entry.offline_id {
                        acked_offline_ids.push(oid);
                    }
                }
            } else {
                break;
            }
        }
        Ok(acked_offline_ids)
    }

    /// Builds the list of offline-persistable entries WITHOUT clearing memory,
    /// preserving original sender and receipt timestamp. Entries that already
    /// have an `offline_id` are skipped because they remain in the DB.
    pub fn eligible_for_offline(&self, muc_domain: Option<&str>) -> Vec<OfflineEnqueueItem> {
        let recipient = self.owner.to_bare();
        let mut out = Vec::new();
        for (_, entry) in &self.unacked {
            if entry.offline_id.is_none() && is_offline_persistable(&entry.stanza_xml, muc_domain) {
                out.push(OfflineEnqueueItem {
                    recipient_jid: recipient.clone(),
                    sender_jid: entry.sender_bare.clone(),
                    stanza_xml: entry.stanza_xml.clone(),
                    created_at_ms: entry.received_at_ms,
                    receive_seq: entry.receive_seq,
                });
            }
        }
        for entry in &self.pending {
            if entry.offline_id.is_none() && is_offline_persistable(&entry.stanza_xml, muc_domain) {
                out.push(OfflineEnqueueItem {
                    recipient_jid: recipient.clone(),
                    sender_jid: entry.sender_bare.clone(),
                    stanza_xml: entry.stanza_xml.clone(),
                    created_at_ms: entry.received_at_ms,
                    receive_seq: entry.receive_seq,
                });
            }
        }
        out
    }

    /// Clears all unacknowledged, pending, and buffered presence entries and
    /// resets byte accounting.
    pub fn clear_all_entries(&mut self) {
        self.unacked.clear();
        self.pending.clear();
        self.pending_presence_status.clear();
        self.pending_presence_subs.clear();
        self.unacked_bytes = 0;
    }

    /// Drains all eligible unacknowledged and pending entries for offline storage.
    pub fn drain_eligible_for_offline(
        &mut self,
        muc_domain: Option<&str>,
    ) -> Vec<OfflineEnqueueItem> {
        let items = self.eligible_for_offline(muc_domain);
        self.clear_all_entries();
        items
    }

    /// Returns `<r xmlns='urn:xmpp:sm:3'/>`.
    pub fn build_request() -> String {
        format!("<r xmlns='{NS_SM}'/>")
    }

    /// Returns `<a xmlns='urn:xmpp:sm:3' h='...'/>`.
    pub fn build_ack(&self) -> String {
        format!("<a xmlns='{NS_SM}' h='{}'/>", self.inbound_h)
    }

    /// Returns `<failed xmlns='urn:xmpp:sm:3' h='...'><condition/></failed>`.
    pub fn build_failed(condition: &str, h: Option<u32>) -> String {
        let mut w = XmlWriter::new();
        let h_str = h.map(|v| v.to_string());
        let mut attrs: Vec<(&str, &str)> = vec![("xmlns", NS_SM)];
        if let Some(ref hs) = h_str {
            attrs.push(("h", hs.as_str()));
        }
        w.start_element("failed", &attrs)
            .and_then(|()| w.empty_element(condition, &[("xmlns", NS_STANZAS_ERR)]))
            .and_then(|()| w.end_element())
            .and_then(|()| w.finish())
            .unwrap_or_default()
    }

    /// Returns `<resumed xmlns='urn:xmpp:sm:3' h='...' previd='...'/>`.
    pub fn build_resumed(&self) -> String {
        let h_str = self.inbound_h.to_string();
        let mut w = XmlWriter::new();
        w.empty_element(
            "resumed",
            &[("xmlns", NS_SM), ("h", &h_str), ("previd", &self.id)],
        )
        .and_then(|()| w.finish())
        .unwrap_or_default()
    }

    fn is_expired(&self, now: Instant) -> bool {
        self.detached_at
            .is_some_and(|at| now.saturating_duration_since(at) >= self.ttl)
    }
}

/// Outcome of [`SmRegistry::resume_checked`].
#[must_use]
#[derive(Debug)]
pub enum ResumeOutcome {
    Resumed {
        session: Box<SmSession>,
        replay: Vec<(u32, SmOutboundEntry)>,
        pending: Vec<SmOutboundEntry>,
        pending_presence: Vec<String>,
        acked_offline_ids: Vec<i64>,
        resumed_xml: String,
        eviction: GlobalEviction,
    },
    Failed {
        failed_xml: String,
        eviction: GlobalEviction,
    },
    HandledCountTooHigh {
        error_xml: String,
        session: Box<SmSession>,
        eviction: GlobalEviction,
    },
}

/// Outcome of attempting to buffer an outbound stanza in a hibernated session.
#[must_use]
#[derive(Debug)]
pub enum PendingEnqueueResult {
    NotHibernated(SmOutboundEntry),
    Enqueued(GlobalEviction),
    OverflowEvicted {
        session: Box<SmSession>,
        entry: SmOutboundEntry,
        eviction: GlobalEviction,
    },
}

/// Sessions selected for persistence or closure when enforcing limits.
#[must_use]
#[derive(Debug, Default)]
pub struct GlobalEviction {
    pub hibernated: Vec<SmSession>,
    pub active_session_id: Option<String>,
}

impl GlobalEviction {
    pub fn is_empty(&self) -> bool {
        self.hibernated.is_empty() && self.active_session_id.is_none()
    }
}

/// Persists all eligible unacknowledged/pending entries of `session` using
/// chunked [`Store::enqueue_offline_batch`] calls.
///
/// After EACH chunk succeeds, its entries are removed from `session` immediately
/// so a subsequent chunk failure NEVER causes duplicate writes on retry.
/// Unwritten chunks stay in memory for later retry.
pub async fn persist_session_to_offline(
    store: &dyn Store,
    session: &mut SmSession,
    muc_domain: Option<&str>,
) -> Result<usize, StoreError> {
    let recipient = session.owner.to_bare();
    let mut persisted_total = 0_usize;

    // Collect eligible entries with their source queue and original index.
    let mut sources: Vec<(bool, usize, OfflineEnqueueItem)> = Vec::new();
    for (idx, (_, entry)) in session.unacked.iter().enumerate() {
        if entry.offline_id.is_none() && is_offline_persistable(&entry.stanza_xml, muc_domain) {
            sources.push((
                true,
                idx,
                OfflineEnqueueItem {
                    recipient_jid: recipient.clone(),
                    sender_jid: entry.sender_bare.clone(),
                    stanza_xml: entry.stanza_xml.clone(),
                    created_at_ms: entry.received_at_ms,
                    receive_seq: entry.receive_seq,
                },
            ));
        }
    }
    for (idx, entry) in session.pending.iter().enumerate() {
        if entry.offline_id.is_none() && is_offline_persistable(&entry.stanza_xml, muc_domain) {
            sources.push((
                false,
                idx,
                OfflineEnqueueItem {
                    recipient_jid: recipient.clone(),
                    sender_jid: entry.sender_bare.clone(),
                    stanza_xml: entry.stanza_xml.clone(),
                    created_at_ms: entry.received_at_ms,
                    receive_seq: entry.receive_seq,
                },
            ));
        }
    }

    if sources.is_empty() {
        session.clear_all_entries();
        return Ok(0);
    }

    // Track which indices have been persisted so we can remove each chunk right
    // after it commits without shifting indices mid-loop.
    let mut persisted_unacked = std::collections::HashSet::<usize>::new();
    let mut persisted_pending = std::collections::HashSet::<usize>::new();

    let mut start = 0_usize;
    while start < sources.len() {
        let mut end = start;
        let mut bytes = 0_usize;
        while end < sources.len() {
            let item = &sources[end].2;
            let item_bytes = item.stanza_xml.len()
                + item.recipient_jid.as_str().len()
                + item.sender_jid.as_str().len();
            let count = end - start;
            if count > 0
                && (count >= OFFLINE_BATCH_MAX_COUNT
                    || bytes.saturating_add(item_bytes) > OFFLINE_BATCH_MAX_BYTES)
            {
                break;
            }
            bytes = bytes.saturating_add(item_bytes);
            end += 1;
        }

        let chunk_items: Vec<OfflineEnqueueItem> = sources[start..end]
            .iter()
            .map(|(_, _, it)| it.clone())
            .collect();
        let backoff_ms = [20_u64, 50_u64];
        let mut last_err = None;
        let mut saved_ids = None;
        for attempt in 0..=backoff_ms.len() {
            match store.enqueue_offline_batch(&chunk_items).await {
                Ok(ids) => {
                    saved_ids = Some(ids);
                    last_err = None;
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if let Some(&delay_ms) = backoff_ms.get(attempt) {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
            }
        }
        match saved_ids {
            Some(ids) => {
                persisted_total = persisted_total.saturating_add(ids.len());
                for (is_unacked, idx, _) in &sources[start..end] {
                    if *is_unacked {
                        persisted_unacked.insert(*idx);
                    } else {
                        persisted_pending.insert(*idx);
                    }
                }
            }
            None => {
                remove_persisted_indices(session, &persisted_unacked, &persisted_pending);
                let remaining = sources.len().saturating_sub(start);
                let err_display = last_err
                    .as_ref()
                    .map_or_else(|| "unknown error".to_owned(), ToString::to_string);
                tracing::error!(
                    error = %err_display,
                    owner = %session.owner(),
                    sm_id = %session.id(),
                    persisted_before_err = persisted_total,
                    count = remaining,
                    "failed to persist SM batch to offline store after retries; committed chunks removed, remaining retained"
                );
                return Err(last_err.unwrap_or_else(|| {
                    StoreError::Backend("offline batch persist failed".to_owned())
                }));
            }
        }
        start = end;
    }

    session.clear_all_entries();
    Ok(persisted_total)
}

fn remove_persisted_indices(
    session: &mut SmSession,
    persisted_unacked: &std::collections::HashSet<usize>,
    persisted_pending: &std::collections::HashSet<usize>,
) {
    if !persisted_unacked.is_empty() {
        let mut idx = 0_usize;
        session.unacked.retain(|(_, entry)| {
            let keep = !persisted_unacked.contains(&idx);
            if !keep {
                session.unacked_bytes = session.unacked_bytes.saturating_sub(entry.byte_len());
            }
            idx += 1;
            keep
        });
    }
    if !persisted_pending.is_empty() {
        let mut idx = 0_usize;
        session.pending.retain(|entry| {
            let keep = !persisted_pending.contains(&idx);
            if !keep {
                session.unacked_bytes = session.unacked_bytes.saturating_sub(entry.byte_len());
            }
            idx += 1;
            keep
        });
    }
}

/// Persists multiple evicted/expired/shutdown SM sessions in order.
/// Returns `(persisted_count, failed_sessions)`.
pub async fn persist_sessions_to_offline(
    store: &dyn Store,
    sessions: Vec<SmSession>,
    muc_domain: Option<&str>,
) -> (usize, Vec<SmSession>) {
    let mut persisted = 0_usize;
    let mut failed = Vec::new();
    for mut session in sessions {
        match persist_session_to_offline(store, &mut session, muc_domain).await {
            Ok(n) => persisted = persisted.saturating_add(n),
            Err(_) => failed.push(session),
        }
    }
    (persisted, failed)
}

/// Spawns the single background SM maintenance task responsible for:
/// 1. Processing evicted sessions sent via [`crate::router::Router::set_eviction_sender`]
///    (persisting eligible messages, broadcasting `unavailable`, and aborting
///    oversized active sessions selected by the global byte cap).
/// 2. Periodically pruning TTL-expired hibernated sessions.
pub fn spawn_sm_maintenance(
    ctx: std::sync::Arc<crate::handlers::HandlerContext>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<GlobalEviction>();
    ctx.router.set_eviction_sender(tx);
    let prune_interval = ctx
        .services
        .sm_registry
        .as_ref()
        .map_or(Duration::from_secs(1), |r| {
            r.limits()
                .ttl
                .min(Duration::from_secs(1))
                .max(Duration::from_millis(100))
        });

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(prune_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                ev = rx.recv() => {
                    let Some(ev) = ev else { break };
                    handle_eviction_batch(&ctx, ev).await;
                }
                _ = ticker.tick() => {
                    if let Some(ref reg) = ctx.services.sm_registry {
                        let expired = reg.prune_expired_sessions(Instant::now());
                        if !expired.is_empty() {
                            handle_eviction_batch(&ctx, GlobalEviction {
                                hibernated: expired,
                                active_session_id: None,
                            }).await;
                        }
                    }
                }
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
        // Drain any remaining queued evictions before exiting.
        while let Ok(ev) = rx.try_recv() {
            handle_eviction_batch(&ctx, ev).await;
        }
    })
}

/// RAII guard that removes an active SM session's byte tracking on drop unless
/// explicitly disarmed (e.g. when handed over to hibernation).
pub struct ActiveBytesGuard {
    registry: std::sync::Arc<SmRegistry>,
    sm_id: String,
    active: bool,
}

impl ActiveBytesGuard {
    pub fn new(registry: std::sync::Arc<SmRegistry>, sm_id: String) -> Self {
        Self {
            registry,
            sm_id,
            active: true,
        }
    }

    /// Disarms the guard so dropping it leaves `active_bytes` untouched.
    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for ActiveBytesGuard {
    fn drop(&mut self) {
        if self.active {
            self.registry.remove_active_bytes(&self.sm_id);
        }
    }
}

/// Merges offline DB rows and hibernated `pending` entries in strict receipt order.
///
/// Ordered by `(receive_seq, offline_id_or_max, original_index)` so messages
/// arriving in the same millisecond preserve their exact arrival sequence
/// regardless of whether the earlier message landed in offline storage or in
/// hibernated `pending`.
pub fn merge_offline_and_pending(
    offline: Vec<OfflineMessage>,
    pending: Vec<SmOutboundEntry>,
) -> Vec<SmOutboundEntry> {
    let mut keyed: Vec<(i64, i64, usize, SmOutboundEntry)> =
        Vec::with_capacity(offline.len() + pending.len());
    for (idx, msg) in offline.into_iter().enumerate() {
        let seq = msg.receive_seq;
        let id = msg.id;
        keyed.push((
            seq,
            id,
            idx,
            SmOutboundEntry::with_seq(
                msg.stanza_xml,
                msg.sender_jid,
                msg.created_at_ms,
                seq,
                Some(id),
            ),
        ));
    }
    for (idx, entry) in pending.into_iter().enumerate() {
        keyed.push((entry.receive_seq, i64::MAX, idx, entry));
    }
    keyed.sort_by_key(|(seq, id, idx, _)| (*seq, *id, *idx));
    keyed.into_iter().map(|(_, _, _, entry)| entry).collect()
}

/// Dispatches `eviction` to the background SM maintenance worker if attached,
/// or processes it directly (persisting eligible messages, broadcasting
/// `unavailable`, and aborting any oversized active session) when no worker is
/// running or the channel is closed.
pub async fn dispatch_or_persist_eviction(
    ctx: &crate::handlers::HandlerContext,
    eviction: GlobalEviction,
) {
    if let Some(ev) = ctx.router.dispatch_eviction(eviction) {
        handle_eviction_batch(ctx, ev).await;
    }
}

async fn handle_eviction_batch(ctx: &crate::handlers::HandlerContext, ev: GlobalEviction) {
    if !ev.hibernated.is_empty() {
        let mut accounts: Vec<BareJid> =
            ev.hibernated.iter().map(|s| s.owner().to_bare()).collect();
        accounts.sort();
        accounts.dedup();
        let _persist_guards: Vec<crate::router::PersistGuard<'_>> = accounts
            .into_iter()
            .map(|bare| crate::router::PersistGuard::for_account(ctx.router.as_ref(), bare))
            .collect();

        let mut presence_broadcasts = Vec::new();
        for s in &ev.hibernated {
            if (s.initial_presence_sent || s.inherited_presence)
                && !ctx.router.has_full_jid(s.owner())
            {
                let mut st = crate::handlers::SessionState::new(s.owner().clone(), 0);
                st.initial_presence_sent = s.initial_presence_sent;
                st.inherited_presence = s.inherited_presence;
                presence_broadcasts.push(st);
            }
        }
        let (_saved, failed) = persist_sessions_to_offline(
            ctx.store.as_ref(),
            ev.hibernated,
            ctx.muc_domain.as_deref(),
        )
        .await;
        if !failed.is_empty() {
            let dropped: usize = failed.iter().map(SmSession::total_queued_len).sum();
            tracing::error!(
                unpersisted_messages = dropped,
                failed_sessions = failed.len(),
                "SM eviction persistence failed for one or more sessions"
            );
        }
        for st in &presence_broadcasts {
            if !ctx.router.has_full_jid(&st.full_jid) {
                crate::handlers::presence::broadcast_unavailable(ctx, st).await;
            }
        }
    }
    if let Some(ref sm_id) = ev.active_session_id {
        ctx.router.abort_active_sm(sm_id);
    }
}

/// Hibernated sessions paired with an O(1) `FullJid` index.
#[derive(Debug, Default)]
struct HibernatedMap {
    sessions: HashMap<String, SmSession>,
    by_full_jid: HashMap<FullJid, Vec<String>>,
}

impl HibernatedMap {
    fn insert(&mut self, session: SmSession) {
        let id = session.id.clone();
        let owner = session.owner.clone();
        self.sessions.insert(id.clone(), session);
        self.by_full_jid.entry(owner).or_default().push(id);
    }

    fn remove(&mut self, id: &str) -> Option<SmSession> {
        let session = self.sessions.remove(id)?;
        let owner = &session.owner;
        if let Some(ids) = self.by_full_jid.get_mut(owner) {
            ids.retain(|x| x != id);
            if ids.is_empty() {
                self.by_full_jid.remove(owner);
            }
        }
        Some(session)
    }

    fn get(&self, id: &str) -> Option<&SmSession> {
        self.sessions.get(id)
    }

    fn get_mut(&mut self, id: &str) -> Option<&mut SmSession> {
        self.sessions.get_mut(id)
    }

    fn first_id_for_full_jid(&self, jid: &FullJid) -> Option<String> {
        self.by_full_jid
            .get(jid)
            .and_then(|ids| ids.first())
            .cloned()
    }

    fn ids_for_full_jid(&self, jid: &FullJid) -> Vec<String> {
        self.by_full_jid.get(jid).cloned().unwrap_or_default()
    }

    fn has_full_jid(&self, jid: &FullJid) -> bool {
        self.by_full_jid.get(jid).is_some_and(|v| !v.is_empty())
    }

    fn len(&self) -> usize {
        self.sessions.len()
    }

    fn total_bytes(&self) -> usize {
        self.sessions.values().map(SmSession::unacked_bytes).sum()
    }

    fn drain_all(&mut self) -> Vec<SmSession> {
        self.by_full_jid.clear();
        self.sessions.drain().map(|(_, s)| s).collect()
    }

    fn drain_expired(&mut self, now: Instant, evicted: &mut Vec<SmSession>) {
        let expired_keys: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_expired(now))
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_keys {
            if let Some(s) = self.remove(&key) {
                evicted.push(s);
            }
        }
    }

    fn remove_oldest(&mut self) -> Option<SmSession> {
        let oldest_key = self
            .sessions
            .iter()
            .min_by_key(|(_, s)| s.detached_at)
            .map(|(k, _)| k.clone())?;
        self.remove(&oldest_key)
    }
}

/// In-memory registry of detached (hibernated) XEP-0198 sessions awaiting resumption,
/// plus global byte accounting across active and hibernated sessions.
#[derive(Debug)]
pub struct SmRegistry {
    limits: SmLimits,
    state: Mutex<HibernatedMap>,
    active_bytes: Mutex<HashMap<String, usize>>,
}

impl Default for SmRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SmRegistry {
    pub fn new() -> Self {
        Self::with_limits(SmLimits::default())
    }

    pub fn with_limits(limits: SmLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(HibernatedMap::default()),
            active_bytes: Mutex::new(HashMap::new()),
        }
    }

    pub fn limits(&self) -> SmLimits {
        self.limits
    }

    /// Single enforcement helper for `max_global_bytes`.
    /// Evicts oldest hibernated sessions first; if total bytes STILL exceed
    /// `max_global_bytes` (even after all hibernated sessions are evicted),
    /// selects the active session with the largest byte usage.
    fn enforce_global_cap_locked(
        &self,
        map: &mut HibernatedMap,
        active_map: &HashMap<String, usize>,
    ) -> GlobalEviction {
        let mut eviction = GlobalEviction::default();
        let active_total: usize = active_map.values().sum();
        let mut hib_total = map.total_bytes();
        while hib_total.saturating_add(active_total) > self.limits.max_global_bytes {
            if let Some(removed) = map.remove_oldest() {
                hib_total = hib_total.saturating_sub(removed.unacked_bytes);
                eviction.hibernated.push(removed);
            } else {
                break;
            }
        }
        if hib_total.saturating_add(active_total) > self.limits.max_global_bytes {
            eviction.active_session_id = active_map
                .iter()
                .max_by_key(|(_, bytes)| *bytes)
                .map(|(id, _)| id.clone());
        }
        eviction
    }

    /// Updates tracked unacknowledged byte usage for an active (online) SM
    /// session and enforces `max_global_bytes`.
    pub fn record_active_bytes(&self, session_id: &str, bytes: usize) -> GlobalEviction {
        let mut active_map = self.active_bytes.lock();
        active_map.insert(session_id.to_string(), bytes);
        let mut map = self.state.lock();
        self.enforce_global_cap_locked(&mut map, &active_map)
    }

    /// Removes byte tracking for an active session when it disconnects or hibernates.
    pub fn remove_active_bytes(&self, session_id: &str) {
        self.active_bytes.lock().remove(session_id);
    }

    /// Total unacknowledged + pending + presence bytes across active and hibernated sessions.
    pub fn total_bytes(&self) -> usize {
        let active: usize = self.active_bytes.lock().values().sum();
        let hib: usize = self.state.lock().total_bytes();
        hib.saturating_add(active)
    }

    /// Checks whether global byte usage exceeds `max_global_bytes` and returns
    /// any hibernated sessions and/or the largest active session to evict.
    pub fn enforce_global_cap(&self) -> GlobalEviction {
        let active_map = self.active_bytes.lock();
        let mut map = self.state.lock();
        self.enforce_global_cap_locked(&mut map, &active_map)
    }

    /// Stores a resumable session after an abnormal transport disconnect.
    ///
    /// Returns any sessions that MUST be persisted to offline storage immediately
    /// (including `session` itself when `resume_enabled` is false, expired
    /// sessions, per-account overflow, global count overflow, and global byte
    /// cap evictions).
    #[must_use]
    pub fn hibernate(&self, mut session: SmSession, now: Instant) -> Vec<SmSession> {
        self.remove_active_bytes(&session.id);
        if !session.resume_enabled {
            return vec![session];
        }
        let mut evicted = Vec::new();
        session.detached_at = Some(now);
        let owner_bare = session.owner.to_bare();

        let active_map = self.active_bytes.lock();
        let mut map = self.state.lock();
        map.drain_expired(now, &mut evicted);
        map.insert(session);

        // Enforce per-account hibernated session cap.
        loop {
            let mut acct_sessions: Vec<(String, Option<Instant>)> = map
                .sessions
                .iter()
                .filter(|(_, s)| s.owner.to_bare() == owner_bare)
                .map(|(k, s)| (k.clone(), s.detached_at))
                .collect();
            if acct_sessions.len() <= self.limits.max_resumed_per_account {
                break;
            }
            acct_sessions.sort_by_key(|(_, at)| *at);
            if let Some((oldest_key, _)) = acct_sessions.first()
                && let Some(removed) = map.remove(oldest_key)
            {
                evicted.push(removed);
            } else {
                break;
            }
        }

        // Enforce global hibernated session count cap.
        while map.len() > self.limits.max_resumed_sessions {
            if let Some(removed) = map.remove_oldest() {
                evicted.push(removed);
            } else {
                break;
            }
        }

        let global_ev = self.enforce_global_cap_locked(&mut map, &active_map);
        evicted.extend(global_ev.hibernated);
        evicted
    }

    /// Attempts to resume a hibernated session matching `previd` and `expected_bare`.
    /// Validates `client_h` with exact modular `u32` arithmetic and returns any
    /// expired/evicted sessions so callers can persist them.
    pub fn resume_checked(
        &self,
        previd: &str,
        expected_bare: &BareJid,
        client_h: u32,
        now: Instant,
    ) -> ResumeOutcome {
        let mut eviction = GlobalEviction::default();
        let mut session = {
            let mut map = self.state.lock();
            map.drain_expired(now, &mut eviction.hibernated);
            match map.get(previd) {
                Some(s) if s.owner.to_bare() == *expected_bare => match map.remove(previd) {
                    Some(removed) => removed,
                    None => {
                        return ResumeOutcome::Failed {
                            failed_xml: SmSession::build_failed("item-not-found", None),
                            eviction,
                        };
                    }
                },
                // Do not remove, disclose, or disturb another user's session.
                _ => {
                    return ResumeOutcome::Failed {
                        failed_xml: SmSession::build_failed("item-not-found", None),
                        eviction,
                    };
                }
            }
        };

        if session.is_expired(now) {
            let h = session.inbound_h;
            eviction.hibernated.push(session);
            return ResumeOutcome::Failed {
                failed_xml: SmSession::build_failed("item-not-found", Some(h)),
                eviction,
            };
        }

        let acked_offline_ids = match session.handle_ack_checked(client_h) {
            Ok(ids) => ids,
            Err(error_xml) => {
                return ResumeOutcome::HandledCountTooHigh {
                    error_xml,
                    session: Box::new(session),
                    eviction,
                };
            }
        };

        session.detached_at = None;
        let replay = session.replay_entries();
        let pending = session.drain_pending();
        let pending_presence = session.drain_pending_presence();
        let resumed_xml = session.build_resumed();
        let active_ev = self.record_active_bytes(&session.id, session.unacked_bytes);
        eviction.hibernated.extend(active_ev.hibernated);
        if eviction.active_session_id.is_none() {
            eviction.active_session_id = active_ev.active_session_id;
        }
        ResumeOutcome::Resumed {
            session: Box::new(session),
            replay,
            pending,
            pending_presence,
            acked_offline_ids,
            resumed_xml,
            eviction,
        }
    }

    /// Removes and returns all hibernated sessions matching `jid` (used when a
    /// client re-binds the same full JID so they are persisted immediately).
    #[must_use]
    pub fn take_hibernated_for_full_jid(&self, jid: &FullJid) -> Vec<SmSession> {
        let mut map = self.state.lock();
        let keys = map.ids_for_full_jid(jid);
        let mut taken = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(s) = map.remove(&key) {
                taken.push(s);
            }
        }
        taken
    }

    /// Removes and returns ALL hibernated sessions belonging to account `bare`
    /// (used on `user_passwd` to invalidate all sessions without losing messages).
    #[must_use]
    pub fn take_hibernated_for_account(&self, bare: &BareJid) -> Vec<SmSession> {
        let mut map = self.state.lock();
        let keys: Vec<String> = map
            .sessions
            .iter()
            .filter(|(_, s)| s.owner().to_bare() == *bare)
            .map(|(k, _)| k.clone())
            .collect();
        let mut taken = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(s) = map.remove(&key) {
                taken.push(s);
            }
        }
        taken
    }

    /// Returns true if a hibernated session currently exists for `jid`.
    pub fn has_hibernated_for_full_jid(&self, jid: &FullJid) -> bool {
        self.state.lock().has_full_jid(jid)
    }

    /// Buffers an outbound stanza into the hibernated session for `jid` without
    /// incrementing `outbound_h`. Checks expiry and enforces both per-session
    /// and global byte caps.
    pub fn enqueue_pending_for_full_jid(
        &self,
        jid: &FullJid,
        entry: SmOutboundEntry,
    ) -> PendingEnqueueResult {
        let now = Instant::now();
        let active_map = self.active_bytes.lock();
        let mut map = self.state.lock();
        let mut expired = Vec::new();
        map.drain_expired(now, &mut expired);
        let Some(key) = map.first_id_for_full_jid(jid) else {
            if !expired.is_empty() {
                let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
                eviction.hibernated.extend(expired);
                if let Some(first) = eviction.hibernated.pop() {
                    return PendingEnqueueResult::OverflowEvicted {
                        session: Box::new(first),
                        entry,
                        eviction,
                    };
                }
            }
            return PendingEnqueueResult::NotHibernated(entry);
        };
        let will_overflow = map.get(&key).is_some_and(|session| {
            session.total_queued_len() >= session.limits.max_unacked
                || session.unacked_bytes.saturating_add(entry.byte_len())
                    > session.limits.max_unacked_bytes
        });
        if will_overflow {
            let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
            eviction.hibernated.extend(expired);
            return match map.remove(&key) {
                Some(removed) => PendingEnqueueResult::OverflowEvicted {
                    session: Box::new(removed),
                    entry,
                    eviction,
                },
                None => PendingEnqueueResult::NotHibernated(entry),
            };
        }
        if let Some(session) = map.get_mut(&key)
            && let Err(returned) = session.enqueue_pending(entry)
        {
            let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
            eviction.hibernated.extend(expired);
            return match map.remove(&key) {
                Some(removed) => PendingEnqueueResult::OverflowEvicted {
                    session: Box::new(removed),
                    entry: returned,
                    eviction,
                },
                None => PendingEnqueueResult::NotHibernated(returned),
            };
        }
        let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
        eviction.hibernated.extend(expired);
        PendingEnqueueResult::Enqueued(eviction)
    }

    /// Buffers an outbound stanza into all hibernated sessions belonging to `bare`
    /// without incrementing `outbound_h`. Checks expiry first and returns
    /// `(delivered_count, evicted)`.
    pub fn enqueue_pending_for_bare_jid(
        &self,
        bare: &BareJid,
        entry: SmOutboundEntry,
    ) -> (usize, GlobalEviction) {
        let now = Instant::now();
        let active_map = self.active_bytes.lock();
        let mut map = self.state.lock();
        let mut expired = Vec::new();
        map.drain_expired(now, &mut expired);
        let keys: Vec<String> = map
            .sessions
            .iter()
            .filter(|(_, s)| s.owner.to_bare() == *bare)
            .map(|(k, _)| k.clone())
            .collect();
        if keys.is_empty() {
            let mut eviction = GlobalEviction::default();
            eviction.hibernated.extend(expired);
            return (0, eviction);
        }
        let mut delivered = 0_usize;
        let mut overflowed_keys = Vec::new();
        for key in keys {
            let will_overflow = map.get(&key).is_some_and(|session| {
                session.total_queued_len() >= session.limits.max_unacked
                    || session.unacked_bytes.saturating_add(entry.byte_len())
                        > session.limits.max_unacked_bytes
            });
            if will_overflow {
                overflowed_keys.push(key);
            } else if let Some(session) = map.get_mut(&key) {
                if session.enqueue_pending(entry.clone()).is_ok() {
                    delivered += 1;
                } else {
                    overflowed_keys.push(key);
                }
            }
        }
        let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
        eviction.hibernated.extend(expired);
        for key in overflowed_keys {
            if let Some(removed) = map.remove(&key) {
                eviction.hibernated.push(removed);
            }
        }
        (delivered, eviction)
    }

    /// Buffers a contact presence stanza into all hibernated sessions belonging to `bare`,
    /// coalesced by `from` ([`Jid`]) and accounted in global byte caps.
    pub fn enqueue_pending_presence_for_bare_jid(
        &self,
        bare: &BareJid,
        from: Jid,
        xml: String,
    ) -> (usize, GlobalEviction) {
        let now = Instant::now();
        let active_map = self.active_bytes.lock();
        let mut map = self.state.lock();
        let mut expired = Vec::new();
        map.drain_expired(now, &mut expired);
        let keys: Vec<String> = map
            .sessions
            .iter()
            .filter(|(_, s)| s.owner.to_bare() == *bare)
            .map(|(k, _)| k.clone())
            .collect();
        if keys.is_empty() {
            let mut eviction = GlobalEviction::default();
            eviction.hibernated.extend(expired);
            return (0, eviction);
        }
        let mut delivered = 0_usize;
        let mut overflowed_keys = Vec::new();
        for key in keys {
            if let Some(session) = map.get_mut(&key) {
                match session.enqueue_pending_presence(from.clone(), xml.clone()) {
                    Ok(()) => delivered += 1,
                    Err(_) => overflowed_keys.push(key),
                }
            }
        }
        let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
        eviction.hibernated.extend(expired);
        for key in overflowed_keys {
            if let Some(removed) = map.remove(&key) {
                eviction.hibernated.push(removed);
            }
        }
        (delivered, eviction)
    }

    /// Buffers a contact presence stanza into all hibernated sessions for `jid`,
    /// coalesced by `from` ([`Jid`]) and accounted in global byte caps.
    pub fn enqueue_pending_presence_for_full_jid(
        &self,
        jid: &FullJid,
        from: Jid,
        xml: String,
    ) -> (bool, GlobalEviction) {
        let now = Instant::now();
        let active_map = self.active_bytes.lock();
        let mut map = self.state.lock();
        let mut expired = Vec::new();
        map.drain_expired(now, &mut expired);
        let keys = map.ids_for_full_jid(jid);
        if keys.is_empty() {
            let mut eviction = GlobalEviction::default();
            eviction.hibernated.extend(expired);
            return (false, eviction);
        }
        let mut overflowed_keys = Vec::new();
        for key in keys {
            if let Some(session) = map.get_mut(&key)
                && session
                    .enqueue_pending_presence(from.clone(), xml.clone())
                    .is_err()
            {
                overflowed_keys.push(key);
            }
        }
        let mut eviction = self.enforce_global_cap_locked(&mut map, &active_map);
        eviction.hibernated.extend(expired);
        for key in overflowed_keys {
            if let Some(removed) = map.remove(&key) {
                eviction.hibernated.push(removed);
            }
        }
        (true, eviction)
    }

    /// Removes and returns all hibernated sessions (used during graceful shutdown).
    #[must_use]
    pub fn drain_all_hibernated(&self) -> Vec<SmSession> {
        self.state.lock().drain_all()
    }

    /// Removes and returns all expired hibernated sessions so callers can persist them.
    #[must_use]
    pub fn prune_expired_sessions(&self, now: Instant) -> Vec<SmSession> {
        let mut evicted = Vec::new();
        let mut map = self.state.lock();
        map.drain_expired(now, &mut evicted);
        evicted
    }

    /// Returns all hibernated `FullJid`s belonging to `bare` with Message Carbons enabled.
    pub fn hibernated_carbon_jids(&self, bare: &BareJid) -> Vec<FullJid> {
        self.state
            .lock()
            .sessions
            .values()
            .filter(|s| s.carbons_enabled && s.owner.to_bare() == *bare)
            .map(|s| s.owner.clone())
            .collect()
    }

    pub fn hibernated_count(&self) -> usize {
        self.state.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;
    use crate::test_support::{Must, MustErr};

    #[test]
    fn resume_replays_only_unacked_outbound_stanzas() -> Result<(), String> {
        let registry = SmRegistry::new();
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let bare = jid.to_bare();
        let t0 = Instant::now();

        let (mut session, enabled) =
            SmSession::enable(jid, true, Duration::from_secs(60)).must()?;
        assert!(enabled.contains("resume=\"true\""));
        let sm_id = session.id().to_string();

        session.record_inbound();
        assert_eq!(
            session.record_outbound("<m id='1'/>".to_string()).must()?,
            1
        );
        assert_eq!(
            session.record_outbound("<m id='2'/>".to_string()).must()?,
            2
        );
        assert_eq!(
            session.record_outbound("<m id='3'/>".to_string()).must()?,
            3
        );

        let evicted = registry.hibernate(session, t0);
        assert!(evicted.is_empty());
        assert_eq!(registry.hibernated_count(), 1);

        let (mut resumed, replay, resumed_xml) =
            match registry.resume_checked(&sm_id, &bare, 1, t0 + Duration::from_secs(10)) {
                ResumeOutcome::Resumed {
                    session,
                    replay,
                    resumed_xml,
                    ..
                } => (*session, replay, resumed_xml),
                other => return Err(format!("expected Resumed, got {other:?}")),
            };
        assert!(resumed_xml.contains("<resumed"));
        assert!(resumed_xml.contains("h=\"1\""));
        let replay_xml: Vec<String> = replay.into_iter().map(|(_, e)| e.stanza_xml).collect();
        assert_eq!(
            replay_xml,
            vec!["<m id='2'/>".to_string(), "<m id='3'/>".to_string()]
        );
        assert_eq!(resumed.outbound_h(), 3);

        resumed.handle_ack_checked(3).must()?;
        assert_eq!(resumed.unacked_len(), 0);
        assert_eq!(resumed.unacked_bytes(), 0);
        Ok(())
    }

    #[test]
    fn expired_or_wrong_user_resume_returns_failed() -> Result<(), String> {
        let registry = SmRegistry::new();
        let alice = FullJid::parse("alice@example.com/phone").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let t0 = Instant::now();

        let (session, _) =
            SmSession::enable(alice.clone(), true, Duration::from_secs(30)).must()?;
        let sm_id = session.id().to_string();
        assert!(registry.hibernate(session, t0).is_empty());

        match registry.resume_checked(&sm_id, &bob, 0, t0 + Duration::from_secs(5)) {
            ResumeOutcome::Failed { failed_xml, .. } => {
                assert!(failed_xml.contains("<failed"));
                assert!(failed_xml.contains("item-not-found"));
            }
            other => return Err(format!("expected Failed for wrong user, got {other:?}")),
        }

        match registry.resume_checked(&sm_id, &alice.to_bare(), 0, t0 + Duration::from_secs(31)) {
            ResumeOutcome::Failed {
                failed_xml,
                eviction,
            } => {
                assert!(failed_xml.contains("<failed"));
                assert_eq!(eviction.hibernated.len(), 1);
            }
            other => return Err(format!("expected Failed with evicted, got {other:?}")),
        }
        assert_eq!(registry.hibernated_count(), 0);
        Ok(())
    }

    #[test]
    fn bounded_queue_rejects_overflow() -> Result<(), String> {
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let limits = SmLimits {
            max_unacked: 4,
            ..SmLimits::default()
        };
        let (mut session, _) = SmSession::enable_with_limits(jid, true, limits).must()?;
        for i in 0..4 {
            session.record_outbound(format!("<m id='{i}'/>")).must()?;
        }
        let err = session
            .record_outbound("<m id='overflow'/>".to_string())
            .must_err()?;
        assert_eq!(err, SmError::QueueFull);
        Ok(())
    }

    #[test]
    fn pending_does_not_increment_outbound_h_and_counts_toward_limits() -> Result<(), String> {
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let sender = BareJid::parse("bob@example.com").must()?;
        let limits = SmLimits {
            max_unacked: 2,
            ..SmLimits::default()
        };
        let (mut session, _) = SmSession::enable_with_limits(jid, true, limits).must()?;
        assert_eq!(
            session
                .record_outbound_entry(SmOutboundEntry::new(
                    "<message><body>1</body></message>".to_string(),
                    sender.clone(),
                    1000,
                    None
                ))
                .must()?,
            1
        );
        // Enqueue pending while hibernated: outbound_h must stay 1.
        session
            .enqueue_pending(SmOutboundEntry::new(
                "<message><body>2</body></message>".to_string(),
                sender.clone(),
                2000,
                None,
            ))
            .must()?;
        assert_eq!(session.outbound_h(), 1);
        assert_eq!(session.unacked_len(), 1);
        assert_eq!(session.pending_len(), 1);
        assert_eq!(session.total_queued_len(), 2);

        // Queue is now at max_unacked=2, so another pending entry returns Err(entry).
        let overflow_entry = SmOutboundEntry::new(
            "<message><body>3</body></message>".to_string(),
            sender,
            3000,
            None,
        );
        let returned = session
            .enqueue_pending(overflow_entry.clone())
            .err()
            .ok_or_else(|| "expected Err(entry) when pending queue is full".to_string())?;
        assert_eq!(returned, overflow_entry);

        // Acking h=2 MUST fail with handled-count-too-high because pending was never written.
        let ack_err = session.handle_ack_checked(2).must_err()?;
        assert!(ack_err.contains("undefined-condition"));
        assert!(ack_err.contains("handled-count-too-high"));
        assert_eq!(session.pending_len(), 1);
        Ok(())
    }

    #[test]
    fn u32_wraparound_and_handled_count_too_high() -> Result<(), String> {
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let sender = BareJid::parse("bob@example.com").must()?;
        let (mut session, _) = SmSession::enable(jid, true, DEFAULT_SM_TTL).must()?;
        session.set_outbound_counters_for_test(u32::MAX - 1, u32::MAX - 1);

        let s1 = session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message><body>w1</body></message>".to_string(),
                sender.clone(),
                1,
                Some(101),
            ))
            .must()?;
        let s2 = session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message><body>w2</body></message>".to_string(),
                sender.clone(),
                2,
                Some(102),
            ))
            .must()?;
        let s3 = session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message><body>w3</body></message>".to_string(),
                sender,
                3,
                Some(103),
            ))
            .must()?;
        assert_eq!((s1, s2, s3), (u32::MAX, 0, 1));

        // Acking 2 is beyond outbound_h=1 and must fail.
        let err = session.handle_ack_checked(2).must_err()?;
        assert!(err.contains("handled-count-too-high"));
        assert_eq!(session.unacked_len(), 3);

        // Acking 0 acknowledges u32::MAX and 0 (offline IDs 101 and 102), leaving seq=1.
        let acked = session.handle_ack_checked(0).must()?;
        assert_eq!(acked, vec![101, 102]);
        assert_eq!(session.unacked_len(), 1);
        assert_eq!(session.replay_entries()[0].0, 1);

        // Acking 1 clears the final stanza.
        let acked2 = session.handle_ack_checked(1).must()?;
        assert_eq!(acked2, vec![103]);
        assert_eq!(session.unacked_len(), 0);
        Ok(())
    }

    #[test]
    fn consecutive_resumes_do_not_recount_replay() -> Result<(), String> {
        let registry = SmRegistry::new();
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let bare = jid.to_bare();
        let t0 = Instant::now();

        let (mut session, _) = SmSession::enable(jid, true, DEFAULT_SM_TTL).must()?;
        let id = session.id().to_string();
        session
            .record_outbound("<message><body>a</body></message>".to_string())
            .must()?;
        session
            .record_outbound("<message><body>b</body></message>".to_string())
            .must()?;
        assert!(registry.hibernate(session, t0).is_empty());

        let (s1, replay1) = match registry.resume_checked(&id, &bare, 0, t0) {
            ResumeOutcome::Resumed {
                session, replay, ..
            } => (*session, replay),
            other => return Err(format!("expected Resumed, got {other:?}")),
        };
        assert_eq!(s1.outbound_h(), 2);
        assert_eq!(replay1.len(), 2);
        assert_eq!((replay1[0].0, replay1[1].0), (1, 2));

        // Hibernate again without acking or re-recording replay.
        assert!(
            registry
                .hibernate(s1, t0 + Duration::from_secs(1))
                .is_empty()
        );
        let (s2, replay2) =
            match registry.resume_checked(&id, &bare, 1, t0 + Duration::from_secs(2)) {
                ResumeOutcome::Resumed {
                    session, replay, ..
                } => (*session, replay),
                other => return Err(format!("expected Resumed, got {other:?}")),
            };
        assert_eq!(s2.outbound_h(), 2);
        assert_eq!(replay2.len(), 1);
        assert_eq!(replay2[0].0, 2);
        Ok(())
    }

    #[test]
    fn offline_persistable_filters_non_chat_stanzas() {
        let muc = Some("conference.example.com");
        assert!(is_offline_persistable(
            "<message from='bob@example.com/web' to='alice@example.com' type='chat'><body>hi</body></message>",
            muc
        ));
        assert!(!is_offline_persistable("<presence/>", muc));
        assert!(!is_offline_persistable("<iq type='result'/>", muc));
        assert!(!is_offline_persistable(
            "<message type='error'><body>err</body></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message type='headline'><body>news</body></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message type='groupchat' from='room@conference.example.com/bob'><body>hi</body></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message from='room@conference.example.com/bob'><body>hi</body></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message><result xmlns='urn:xmpp:mam:2' id='1'/></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message><sent xmlns='urn:xmpp:carbons:2'/></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message><received xmlns='urn:xmpp:carbons:2'/></message>",
            muc
        ));
        assert!(!is_offline_persistable(
            "<message><event xmlns='http://jabber.org/protocol/pubsub#event'/></message>",
            muc
        ));
    }

    #[test]
    fn eviction_caps_return_sessions_instead_of_dropping() -> Result<(), String> {
        let limits = SmLimits {
            max_resumed_per_account: 2,
            max_resumed_sessions: 3,
            max_global_bytes: 200,
            ..SmLimits::default()
        };
        let registry = SmRegistry::with_limits(limits);
        let alice = FullJid::parse("alice@example.com/a").must()?;
        let t0 = Instant::now();

        let (s1, _) = SmSession::enable_with_limits(alice.clone(), true, limits).must()?;
        let (s2, _) = SmSession::enable_with_limits(alice.clone(), true, limits).must()?;
        let (s3, _) = SmSession::enable_with_limits(alice, true, limits).must()?;
        let s1_id = s1.id().to_string();

        assert!(registry.hibernate(s1, t0).is_empty());
        assert!(
            registry
                .hibernate(s2, t0 + Duration::from_secs(1))
                .is_empty()
        );
        let evicted = registry.hibernate(s3, t0 + Duration::from_secs(2));
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].id(), s1_id);
        assert_eq!(registry.hibernated_count(), 2);

        // Non-resumable session is immediately returned for offline persistence.
        let bob = FullJid::parse("bob@example.com/b").must()?;
        let (s_no_resume, _) = SmSession::enable_with_limits(bob, false, limits).must()?;
        let nr_evicted = registry.hibernate(s_no_resume, t0 + Duration::from_secs(3));
        assert_eq!(nr_evicted.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn persist_session_preserves_sender_and_timestamp_and_skips_existing_offline_id()
    -> Result<(), String> {
        let store = MemoryStore::new();
        let alice = FullJid::parse("alice@example.com/phone").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let carol = BareJid::parse("carol@example.com").must()?;
        let (mut session, _) = SmSession::enable(alice.clone(), true, DEFAULT_SM_TTL).must()?;

        // Already persisted offline message (offline_id = Some) must be skipped.
        session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message type='chat'><body>already-in-db</body></message>".to_string(),
                bob.clone(),
                1_000,
                Some(42),
            ))
            .must()?;
        // Live message must be persisted with original sender & timestamp.
        session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message type='chat'><body>live</body></message>".to_string(),
                bob.clone(),
                2_000,
                None,
            ))
            .must()?;
        // Pending message received during hibernation.
        session
            .enqueue_pending(SmOutboundEntry::new(
                "<message type='chat'><body>pending</body></message>".to_string(),
                carol.clone(),
                3_000,
                None,
            ))
            .must()?;
        // Headline must be excluded.
        session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message type='headline'><body>skip</body></message>".to_string(),
                bob.clone(),
                4_000,
                None,
            ))
            .must()?;

        let saved = persist_session_to_offline(&store, &mut session, None)
            .await
            .must()?;
        assert_eq!(saved, 2);
        assert_eq!(session.total_queued_len(), 0);
        assert_eq!(session.unacked_bytes(), 0);

        let rows = store.list_offline(&alice.to_bare()).await.must()?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].sender_jid, bob);
        assert_eq!(rows[0].created_at_ms, 2_000);
        assert_eq!(rows[1].sender_jid, carol);
        assert_eq!(rows[1].created_at_ms, 3_000);
        Ok(())
    }

    #[tokio::test]
    async fn persist_session_retains_in_memory_items_on_store_error() -> Result<(), String> {
        struct FailingStore;
        impl Store for FailingStore {
            fn create_account<'a>(
                &'a self,
                _: &'a BareJid,
                _: crate::sasl::ScramCredential,
                _: i64,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn get_account<'a>(
                &'a self,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Option<crate::store::AccountRecord>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn update_password<'a>(
                &'a self,
                _: &'a BareJid,
                _: crate::sasl::ScramCredential,
                _: i64,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn upsert_roster_item<'a>(
                &'a self,
                _: &'a BareJid,
                _: crate::store::RosterItem,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn list_roster<'a>(
                &'a self,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::RosterItem>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn delete_roster_item<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, bool> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn enqueue_offline<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a BareJid,
                _: String,
                _: i64,
            ) -> crate::store::StoreFuture<'a, i64> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn enqueue_offline_batch<'a>(
                &'a self,
                _: &'a [OfflineEnqueueItem],
            ) -> crate::store::StoreFuture<'a, Vec<i64>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn drain_offline<'a>(
                &'a self,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::OfflineMessage>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn list_offline<'a>(
                &'a self,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::OfflineMessage>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn list_offline_page<'a>(
                &'a self,
                _: &'a BareJid,
                _: i64,
                _: usize,
                _: usize,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::OfflineMessage>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn delete_offline_ids<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a [i64],
            ) -> crate::store::StoreFuture<'a, usize> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn append_mam_batch<'a>(
                &'a self,
                _: Vec<crate::store::MamMessage>,
            ) -> crate::store::StoreFuture<'a, Vec<i64>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn query_mam<'a>(
                &'a self,
                _: &'a crate::store::MamQuery,
            ) -> crate::store::StoreFuture<'a, crate::store::MamPage> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn store_fast_token<'a>(
                &'a self,
                _: crate::store::FastTokenRecord,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn list_fast_tokens<'a>(
                &'a self,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::FastTokenRecord>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn delete_fast_token<'a>(
                &'a self,
                _: &'a [u8; 32],
            ) -> crate::store::StoreFuture<'a, bool> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn prune_expired_fast_tokens<'a>(
                &'a self,
                _: i64,
            ) -> crate::store::StoreFuture<'a, usize> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn upsert_muc_room<'a>(
                &'a self,
                _: crate::store::MucRoom,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn get_muc_room<'a>(
                &'a self,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Option<crate::store::MucRoom>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn set_muc_affiliation<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a BareJid,
                _: crate::store::MucAffiliation,
                _: i64,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn get_muc_affiliation<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, crate::store::MucAffiliation> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn append_muc_history<'a>(
                &'a self,
                _: crate::store::MucHistoryEntry,
            ) -> crate::store::StoreFuture<'a, i64> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn load_muc_history<'a>(
                &'a self,
                _: &'a BareJid,
                _: usize,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::MucHistoryEntry>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn put_pep_item<'a>(
                &'a self,
                _: crate::store::PepItem,
            ) -> crate::store::StoreFuture<'a, ()> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn get_pep_item<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a str,
                _: &'a str,
            ) -> crate::store::StoreFuture<'a, Option<crate::store::PepItem>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
            fn list_pep_items<'a>(
                &'a self,
                _: &'a BareJid,
                _: &'a str,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::PepItem>> {
                Box::pin(std::future::ready(Err(StoreError::Backend("down".into()))))
            }
        }

        let alice = FullJid::parse("alice@example.com/phone").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let (mut session, _) = SmSession::enable(alice, true, DEFAULT_SM_TTL).must()?;
        session
            .record_outbound_entry(SmOutboundEntry::new(
                "<message type='chat'><body>keep-me</body></message>".to_string(),
                bob,
                5_000,
                None,
            ))
            .must()?;

        let err = persist_session_to_offline(&FailingStore, &mut session, None)
            .await
            .must_err()?;
        assert!(matches!(err, StoreError::Backend(_)));
        // Crucial: in-memory entry MUST NOT be cleared on DB failure.
        assert_eq!(session.unacked_len(), 1);
        assert_eq!(session.unacked_bytes(), 51);
        Ok(())
    }

    #[test]
    fn global_cap_enforced_in_pending_and_active_eviction() -> Result<(), String> {
        let limits = SmLimits {
            max_unacked: 100,
            max_unacked_bytes: 100_000,
            max_global_bytes: 1000,
            max_resumed_per_account: 8,
            max_resumed_sessions: 10,
            ..SmLimits::default()
        };
        let registry = SmRegistry::with_limits(limits);
        let alice = FullJid::parse("alice@example.com/phone").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let t0 = Instant::now();

        let (hib_sess, _) = SmSession::enable_with_limits(alice.clone(), true, limits).must()?;
        assert!(registry.hibernate(hib_sess, t0).is_empty());

        // Pushing 50 x 100-byte pending messages exceeds max_global_bytes=1000
        // and must evict the hibernated session once exceeded.
        let mut evicted_any = false;
        let payload = format!(
            "<message type='chat'><body>{}</body></message>",
            "x".repeat(60)
        );
        for i in 0..50 {
            let entry = SmOutboundEntry::new(payload.clone(), bob.clone(), i, None);
            match registry.enqueue_pending_for_full_jid(&alice, entry) {
                PendingEnqueueResult::Enqueued(ev) if !ev.hibernated.is_empty() => {
                    evicted_any = true;
                    break;
                }
                PendingEnqueueResult::OverflowEvicted { .. } => {
                    evicted_any = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(
            evicted_any,
            "enqueue_pending_for_full_jid must enforce max_global_bytes (total was {})",
            registry.total_bytes()
        );
        assert!(registry.total_bytes() <= limits.max_global_bytes);

        // Even with an empty hibernated session present, active_bytes=50000 > 1000
        // must evict the hibernated session AND select the largest active session
        // (including when it is the only active session!).
        let (empty_hib, _) = SmSession::enable_with_limits(alice, true, limits).must()?;
        assert!(registry.hibernate(empty_hib, t0).is_empty());
        let ev = registry.record_active_bytes("big-active", 50_000);
        assert_eq!(ev.hibernated.len(), 1);
        assert_eq!(ev.active_session_id.as_deref(), Some("big-active"));
        Ok(())
    }

    #[test]
    fn pending_presence_coalesces_by_full_jid_preserves_subs_and_counts_bytes() -> Result<(), String>
    {
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let bob_desk = Jid::Full(FullJid::parse("bob@example.com/desk").must()?);
        let bob_phone = Jid::Full(FullJid::parse("bob@example.com/phone").must()?);
        let bob_bare = Jid::Bare(BareJid::parse("bob@example.com").must()?);
        let (mut session, _) = SmSession::enable(jid, true, DEFAULT_SM_TTL).must()?;

        for i in 0..5 {
            session
                .enqueue_pending_presence(
                    bob_desk.clone(),
                    format!(
                        "<presence from='bob@example.com/desk'><status>s{i}</status></presence>"
                    ),
                )
                .must()?;
        }
        // Different resource from same contact must NOT overwrite desk.
        session
            .enqueue_pending_presence(
                bob_phone.clone(),
                "<presence from='bob@example.com/phone' type='unavailable'/>".to_string(),
            )
            .must()?;
        // Subscription stanza with bare JID must NOT be overwritten by normal presence.
        session
            .enqueue_pending_presence(
                bob_bare,
                "<presence from='bob@example.com' type='unsubscribed'/>".to_string(),
            )
            .must()?;
        session
            .enqueue_pending_presence(
                bob_desk,
                "<presence from='bob@example.com/desk'><show>away</show></presence>".to_string(),
            )
            .must()?;

        assert!(session.unacked_bytes() > 0);
        let drained = session.drain_pending_presence();
        assert_eq!(drained.len(), 3);
        assert!(drained.iter().any(|p| p.contains("type='unsubscribed'")));
        assert!(drained.iter().any(|p| p.contains("bob@example.com/phone")));
        assert!(drained.iter().any(|p| p.contains("<show>away</show>")));
        assert_eq!(session.unacked_bytes(), 0);

        // clear_all_entries must also clear pending presence and bytes.
        session
            .enqueue_pending_presence(
                bob_phone,
                "<presence from='bob@example.com/phone'><status>hi</status></presence>".to_string(),
            )
            .must()?;
        assert!(session.unacked_bytes() > 0);
        session.clear_all_entries();
        assert_eq!(session.unacked_bytes(), 0);
        assert!(session.drain_pending_presence().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn partial_batch_persist_failure_does_not_duplicate_on_retry() -> Result<(), String> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct FailSecondBatchStore {
            inner: MemoryStore,
            calls: AtomicUsize,
            fail_on_call: usize,
        }
        impl Store for FailSecondBatchStore {
            fn create_account<'a>(
                &'a self,
                j: &'a BareJid,
                c: crate::sasl::ScramCredential,
                t: i64,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.create_account(j, c, t)
            }
            fn get_account<'a>(
                &'a self,
                j: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Option<crate::store::AccountRecord>> {
                self.inner.get_account(j)
            }
            fn update_password<'a>(
                &'a self,
                j: &'a BareJid,
                c: crate::sasl::ScramCredential,
                t: i64,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.update_password(j, c, t)
            }
            fn upsert_roster_item<'a>(
                &'a self,
                o: &'a BareJid,
                i: crate::store::RosterItem,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.upsert_roster_item(o, i)
            }
            fn list_roster<'a>(
                &'a self,
                o: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::RosterItem>> {
                self.inner.list_roster(o)
            }
            fn delete_roster_item<'a>(
                &'a self,
                o: &'a BareJid,
                c: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, bool> {
                self.inner.delete_roster_item(o, c)
            }
            fn enqueue_offline<'a>(
                &'a self,
                r: &'a BareJid,
                s: &'a BareJid,
                x: String,
                t: i64,
            ) -> crate::store::StoreFuture<'a, i64> {
                self.inner.enqueue_offline(r, s, x, t)
            }
            fn enqueue_offline_batch<'a>(
                &'a self,
                items: &'a [OfflineEnqueueItem],
            ) -> crate::store::StoreFuture<'a, Vec<i64>> {
                let n = self.calls.fetch_add(1, Ordering::AcqRel);
                if (self.fail_on_call..=self.fail_on_call + 2).contains(&n) {
                    Box::pin(std::future::ready(Err(StoreError::Backend(
                        "simulated chunk 2 failure".into(),
                    ))))
                } else {
                    self.inner.enqueue_offline_batch(items)
                }
            }
            fn drain_offline<'a>(
                &'a self,
                r: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::OfflineMessage>> {
                self.inner.drain_offline(r)
            }
            fn list_offline<'a>(
                &'a self,
                r: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::OfflineMessage>> {
                self.inner.list_offline(r)
            }
            fn list_offline_page<'a>(
                &'a self,
                r: &'a BareJid,
                after_id: i64,
                max_count: usize,
                max_bytes: usize,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::OfflineMessage>> {
                self.inner
                    .list_offline_page(r, after_id, max_count, max_bytes)
            }
            fn delete_offline_ids<'a>(
                &'a self,
                r: &'a BareJid,
                ids: &'a [i64],
            ) -> crate::store::StoreFuture<'a, usize> {
                self.inner.delete_offline_ids(r, ids)
            }
            fn append_mam_batch<'a>(
                &'a self,
                m: Vec<crate::store::MamMessage>,
            ) -> crate::store::StoreFuture<'a, Vec<i64>> {
                self.inner.append_mam_batch(m)
            }
            fn query_mam<'a>(
                &'a self,
                q: &'a crate::store::MamQuery,
            ) -> crate::store::StoreFuture<'a, crate::store::MamPage> {
                self.inner.query_mam(q)
            }
            fn store_fast_token<'a>(
                &'a self,
                r: crate::store::FastTokenRecord,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.store_fast_token(r)
            }
            fn list_fast_tokens<'a>(
                &'a self,
                j: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::FastTokenRecord>> {
                self.inner.list_fast_tokens(j)
            }
            fn delete_fast_token<'a>(
                &'a self,
                h: &'a [u8; 32],
            ) -> crate::store::StoreFuture<'a, bool> {
                self.inner.delete_fast_token(h)
            }
            fn prune_expired_fast_tokens<'a>(
                &'a self,
                n: i64,
            ) -> crate::store::StoreFuture<'a, usize> {
                self.inner.prune_expired_fast_tokens(n)
            }
            fn upsert_muc_room<'a>(
                &'a self,
                r: crate::store::MucRoom,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.upsert_muc_room(r)
            }
            fn get_muc_room<'a>(
                &'a self,
                r: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, Option<crate::store::MucRoom>> {
                self.inner.get_muc_room(r)
            }
            fn set_muc_affiliation<'a>(
                &'a self,
                r: &'a BareJid,
                b: &'a BareJid,
                a: crate::store::MucAffiliation,
                t: i64,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.set_muc_affiliation(r, b, a, t)
            }
            fn get_muc_affiliation<'a>(
                &'a self,
                r: &'a BareJid,
                b: &'a BareJid,
            ) -> crate::store::StoreFuture<'a, crate::store::MucAffiliation> {
                self.inner.get_muc_affiliation(r, b)
            }
            fn append_muc_history<'a>(
                &'a self,
                e: crate::store::MucHistoryEntry,
            ) -> crate::store::StoreFuture<'a, i64> {
                self.inner.append_muc_history(e)
            }
            fn load_muc_history<'a>(
                &'a self,
                r: &'a BareJid,
                m: usize,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::MucHistoryEntry>> {
                self.inner.load_muc_history(r, m)
            }
            fn put_pep_item<'a>(
                &'a self,
                i: crate::store::PepItem,
            ) -> crate::store::StoreFuture<'a, ()> {
                self.inner.put_pep_item(i)
            }
            fn get_pep_item<'a>(
                &'a self,
                o: &'a BareJid,
                n: &'a str,
                i: &'a str,
            ) -> crate::store::StoreFuture<'a, Option<crate::store::PepItem>> {
                self.inner.get_pep_item(o, n, i)
            }
            fn list_pep_items<'a>(
                &'a self,
                o: &'a BareJid,
                n: &'a str,
            ) -> crate::store::StoreFuture<'a, Vec<crate::store::PepItem>> {
                self.inner.list_pep_items(o, n)
            }
        }

        let store = FailSecondBatchStore {
            inner: MemoryStore::new(),
            calls: AtomicUsize::new(0),
            fail_on_call: 1,
        };
        let alice = FullJid::parse("alice@example.com/phone").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let (mut session, _) = SmSession::enable(alice.clone(), true, DEFAULT_SM_TTL).must()?;

        // Enqueue 510 entries (chunk 1 = 500, chunk 2 = 10).
        for i in 0..510_i64 {
            session
                .record_outbound_entry(SmOutboundEntry::new(
                    format!("<message type='chat'><body>m{i}</body></message>"),
                    bob.clone(),
                    10_000 + i,
                    None,
                ))
                .must()?;
        }

        // First attempt: chunk 1 (500) succeeds, chunk 2 (10) fails.
        let err = persist_session_to_offline(&store, &mut session, None)
            .await
            .must_err()?;
        assert!(matches!(err, StoreError::Backend(_)));
        assert_eq!(session.unacked_len(), 10);
        assert_eq!(
            store.list_offline(&alice.to_bare()).await.must()?.len(),
            500
        );

        // Retry: only the remaining 10 are written -> total 510, zero duplicates, exact order.
        let saved = persist_session_to_offline(&store, &mut session, None)
            .await
            .must()?;
        assert_eq!(saved, 10);
        assert_eq!(session.unacked_len(), 0);

        let all = store.list_offline(&alice.to_bare()).await.must()?;
        assert_eq!(all.len(), 510);
        for (idx, row) in all.iter().enumerate() {
            let expected = format!("<message type='chat'><body>m{idx}</body></message>");
            assert_eq!(row.stanza_xml, expected);
            assert_eq!(row.created_at_ms, 10_000 + i64::try_from(idx).unwrap_or(0));
        }
        Ok(())
    }

    #[test]
    fn merge_offline_and_pending_same_ms_both_directions_and_interleaved() -> Result<(), String> {
        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let same_ms = 1_700_000_000_500_i64;

        let mk_off = |id: i64, label: &str, seq: i64| OfflineMessage {
            id,
            recipient_jid: alice.clone(),
            sender_jid: bob.clone(),
            stanza_xml: format!("<message><body>{label}</body></message>"),
            created_at_ms: same_ms,
            receive_seq: seq,
        };
        let mk_pend = |label: &str, seq: i64| {
            SmOutboundEntry::with_seq(
                format!("<message><body>{label}</body></message>"),
                bob.clone(),
                same_ms,
                seq,
                None,
            )
        };

        // Direction 1: offline earlier than pending in the exact same millisecond (m-189 -> m-190).
        let merged1 = merge_offline_and_pending(
            vec![mk_off(1, "m-189", 1_000_001)],
            vec![mk_pend("m-190", 1_000_002)],
        );
        let bodies1: Vec<&str> = merged1.iter().map(|e| e.stanza_xml.as_str()).collect();
        assert_eq!(
            bodies1,
            vec![
                "<message><body>m-189</body></message>",
                "<message><body>m-190</body></message>",
            ],
            "same-ms offline before pending must preserve receipt order"
        );

        // Direction 2: pending earlier than offline in the exact same millisecond (m-133, m-134 -> m-135).
        let merged2 = merge_offline_and_pending(
            vec![mk_off(2, "m-135", 2_000_003)],
            vec![mk_pend("m-133", 2_000_001), mk_pend("m-134", 2_000_002)],
        );
        let bodies2: Vec<&str> = merged2.iter().map(|e| e.stanza_xml.as_str()).collect();
        assert_eq!(
            bodies2,
            vec![
                "<message><body>m-133</body></message>",
                "<message><body>m-134</body></message>",
                "<message><body>m-135</body></message>",
            ],
            "same-ms pending before offline must preserve receipt order"
        );

        // Direction 3: interleaved offline and pending in the exact same millisecond.
        let merged3 = merge_offline_and_pending(
            vec![
                mk_off(10, "m-0", 3_000_000),
                mk_off(11, "m-2", 3_000_002),
                mk_off(12, "m-4", 3_000_004),
            ],
            vec![
                mk_pend("m-1", 3_000_001),
                mk_pend("m-3", 3_000_003),
                mk_pend("m-5", 3_000_005),
            ],
        );
        let bodies3: Vec<&str> = merged3.iter().map(|e| e.stanza_xml.as_str()).collect();
        assert_eq!(
            bodies3,
            vec![
                "<message><body>m-0</body></message>",
                "<message><body>m-1</body></message>",
                "<message><body>m-2</body></message>",
                "<message><body>m-3</body></message>",
                "<message><body>m-4</body></message>",
                "<message><body>m-5</body></message>",
            ],
            "same-ms interleaved offline and pending must preserve exact receipt order"
        );
        Ok(())
    }
}
