//! Bounded in-memory stanza router using short read locks never held across `.await`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use parking_lot::{Mutex, RwLock};
use smallvec::SmallVec;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::cluster::ClusterForwarder;
use crate::handlers::sm::{
    GlobalEviction, PendingEnqueueResult, ResumeOutcome, SmOutboundEntry, SmRegistry, SmSession,
};
use crate::jid::{BareJid, FullJid, Jid};
use crate::store::now_epoch_ms;

/// Maximum number of outbound frames buffered per active C2S session.
pub const OUTBOUND_QUEUE_CAPACITY: usize = 256;

/// Frame delivered to a session's outbound writer task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundFrame {
    /// Serialized XML stanza to write directly to the stream.
    Stanza(String),
    /// Serialized XML stanza carrying original sender and server receipt time
    /// so offline persistence never loses attribution or timestamps.
    StanzaWithMeta {
        xml: String,
        sender_bare: BareJid,
        received_at_ms: i64,
        receive_seq: i64,
    },
    /// Graceful shutdown directive requesting `</stream:stream>` + flush + close.
    CloseStream,
}

/// Shared completion sender notified when a kicked active session finishes draining.
pub type EvictionDoneTx = Arc<Mutex<Option<oneshot::Sender<Result<(), String>>>>>;

/// Completion receiver awaited by admin kick callers.
pub type EvictionDoneRx = oneshot::Receiver<Result<(), String>>;

/// Handle stored inside the router for one bound C2S session.
#[derive(Debug, Clone)]
pub struct SessionHandle {
    id: u64,
    jid: FullJid,
    tx: mpsc::Sender<OutboundFrame>,
    evicted: Arc<Notify>,
    presence_sent: Arc<AtomicBool>,
    inherited_presence: bool,
    replaced_by_bind: Arc<AtomicBool>,
    eviction_done_tx: EvictionDoneTx,
    evicted_persist: Arc<AtomicBool>,
}

impl SessionHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn jid(&self) -> &FullJid {
        &self.jid
    }

    /// Returns `true` if this handle replaced an older session with the same
    /// full JID that had already sent initial presence.
    pub fn has_inherited_presence(&self) -> bool {
        self.inherited_presence
    }

    /// Returns `true` if this session was evicted by a new resource bind with
    /// the exact same full JID (must persist directly instead of hibernating).
    pub fn was_replaced_by_bind(&self) -> bool {
        self.replaced_by_bind.load(Ordering::Acquire)
    }

    /// Returns a notifier that is woken immediately if the router evicts this
    /// session (e.g. due to a full outbound queue on a slow consumer).
    pub fn eviction_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.evicted)
    }

    /// Non-blocking enqueue into the session's bounded outbound channel.
    pub fn try_send(&self, frame: OutboundFrame) -> Result<(), TrySendError<OutboundFrame>> {
        self.tx.try_send(frame)
    }

    /// Signals completion (and offline persistence result) to an admin kick
    /// caller awaiting this session's drain. No-op if not kicked by admin.
    pub fn notify_eviction_done(&self, res: Result<(), String>) {
        if let Some(tx) = self.eviction_done_tx.lock().take() {
            let _ = tx.send(res);
        }
    }

    /// Returns a cloned handle to the eviction completion sender so callers can
    /// drop `SessionHandle` (closing `tx`) before awaiting writer drain.
    pub fn eviction_done_sender(&self) -> EvictionDoneTx {
        Arc::clone(&self.eviction_done_tx)
    }

    /// Returns the shared flag set atomically by `Router::evict_session` when
    /// it increments `pending_persists_for` prior to removing the session from
    /// the router, so the session task can release it via `EvictedPersistGuard`
    /// once offline persistence completes.
    pub fn evicted_persist_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.evicted_persist)
    }
}

/// Outcome of routing a `<message>` stanza with optional SM hibernation support.
#[must_use]
#[derive(Debug)]
pub enum DeliveryOutcome {
    /// Delivered to `count` live online sessions (may also carry `eviction` from
    /// overflowing hibernated sessions belonging to the same bare JID).
    Live {
        count: usize,
        eviction: GlobalEviction,
    },
    /// Buffered into at least one hibernated session's `pending` queue with no
    /// live online session receiving it (caller SHOULD trigger push).
    HibernatedOnly { eviction: GlobalEviction },
    /// No live or hibernated session matched (caller should store offline + push).
    Offline { eviction: GlobalEviction },
}

/// Payload handed back by an active session when a new connection takes over
/// its XEP-0198 stream via `<resume>`.
pub struct TakeoverPayload {
    pub sm_session: SmSession,
    pub unsent_frames: Vec<OutboundFrame>,
    pub initial_presence_sent: bool,
    pub inherited_presence: bool,
    pub carbons_enabled: bool,
}

/// Handle registered for an active SM-enabled session to support live takeover
/// (aborting stalled writes) and global memory eviction.
pub struct ActiveSmHandle {
    pub owner: FullJid,
    pub session_id: u64,
    pub abort_write: Arc<Notify>,
    pub takeover_tx: Mutex<Option<oneshot::Sender<oneshot::Sender<TakeoverPayload>>>>,
    pub unwritten_count: Arc<AtomicUsize>,
}

type RebindWaiterList = Vec<(u64, oneshot::Receiver<()>)>;

/// RAII guard tracking an in-flight offline persistence operation in [`Router`].
pub struct PersistGuard<'a> {
    router: &'a Router,
    bare: Option<BareJid>,
}

impl<'a> PersistGuard<'a> {
    /// Begins tracking an in-flight persistence job for a specific account.
    pub fn for_account(router: &'a Router, bare: BareJid) -> Self {
        router.begin_persist_for(&bare);
        Self {
            router,
            bare: Some(bare),
        }
    }

    /// Begins tracking an unattributed global persistence job.
    pub fn global(router: &'a Router) -> Self {
        router.begin_persist();
        Self { router, bare: None }
    }
}

impl Drop for PersistGuard<'_> {
    fn drop(&mut self) {
        if let Some(ref bare) = self.bare {
            self.router.end_persist_for(bare);
        } else {
            self.router.end_persist();
        }
    }
}

/// RAII guard that releases the per-account `pending_persists` slot acquired
/// atomically by `Router::evict_session` when a session exits (including on
/// panic). No-op if the session was never evicted via `evict_session`.
pub struct EvictedPersistGuard<'a> {
    router: &'a Router,
    bare: BareJid,
    flag: Arc<AtomicBool>,
}

impl<'a> EvictedPersistGuard<'a> {
    pub fn new(router: &'a Router, bare: BareJid, flag: Arc<AtomicBool>) -> Self {
        Self { router, bare, flag }
    }
}

impl Drop for EvictedPersistGuard<'_> {
    fn drop(&mut self) {
        if self.flag.swap(false, Ordering::AcqRel) {
            self.router.end_persist_for(&self.bare);
        }
    }
}

/// Error returned when `register_with_epoch` or `complete_takeover_register_with_epoch`
/// detects that `user_passwd` advanced the account's `auth_epoch` after login began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthEpochMismatch;

/// Concurrent in-memory map from `BareJid` to all online `SessionHandle`s.
pub struct Router {
    inner: RwLock<HashMap<BareJid, SmallVec<[SessionHandle; 4]>>>,
    /// Tracks pending outbound subscription requests as `(requester, target)`.
    pending_subscriptions: Mutex<HashSet<(BareJid, BareJid)>>,
    /// Tracks sessions that have enabled XEP-0280 Message Carbons.
    carbons_enabled: Mutex<HashSet<(BareJid, u64)>>,
    /// Optional SM registry synchronized with `self.inner` so online <-> hibernated
    /// transitions never leave a message-delivery gap.
    sm_registry: RwLock<Option<Arc<SmRegistry>>>,
    /// Single background channel handling evicted/expired SM sessions
    /// (persists eligible messages, broadcasts `unavailable`, aborts oversized active).
    eviction_tx: RwLock<Option<mpsc::UnboundedSender<GlobalEviction>>>,
    /// Active SM sessions indexed by SM stream ID for live `<resume>` takeover.
    active_sm: RwLock<HashMap<String, Arc<ActiveSmHandle>>>,
    /// SM IDs currently transitioning from active (`unregister_active_sm`) to
    /// hibernated (`hibernate_session`), so concurrent `<resume>` waits with zero gap.
    hibernating: Mutex<HashMap<String, Arc<Notify>>>,
    /// Persisted-done waiters for full JIDs being replaced by a new bind,
    /// tagged with `session_id` so normal disconnects remove their own entry.
    rebind_persist_waiters: Mutex<HashMap<FullJid, RebindWaiterList>>,
    /// Per-account authentication epoch incremented on `user_passwd`.
    /// Checked atomically under `self.inner.write()` during bind/resume so
    /// racing logins with old credentials cannot complete registration.
    auth_epochs: Mutex<HashMap<BareJid, u64>>,
    /// Per-account count of in-flight offline persistence operations.
    pending_persists_by_account: Mutex<HashMap<BareJid, usize>>,
    /// Global sum of in-flight offline persistence operations (shutdown waits for 0).
    pending_persists: AtomicUsize,
    next_id: AtomicU64,
    active_count: AtomicUsize,
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            pending_subscriptions: Mutex::new(HashSet::new()),
            carbons_enabled: Mutex::new(HashSet::new()),
            sm_registry: RwLock::new(None),
            eviction_tx: RwLock::new(None),
            active_sm: RwLock::new(HashMap::new()),
            hibernating: Mutex::new(HashMap::new()),
            rebind_persist_waiters: Mutex::new(HashMap::new()),
            auth_epochs: Mutex::new(HashMap::new()),
            pending_persists_by_account: Mutex::new(HashMap::new()),
            pending_persists: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
        }
    }

    /// Attaches the background eviction channel so any evicted or expired SM
    /// session is persisted and marked unavailable by a single worker.
    pub fn set_eviction_sender(&self, tx: mpsc::UnboundedSender<GlobalEviction>) {
        *self.eviction_tx.write() = Some(tx);
    }

    /// Forwards a [`GlobalEviction`] to the background worker if configured.
    /// Returns `Some(ev)` if no worker is attached or the worker channel is
    /// closed, so the caller can persist it directly without dropping data.
    pub fn dispatch_eviction(&self, ev: GlobalEviction) -> Option<GlobalEviction> {
        if ev.is_empty() {
            return None;
        }
        if let Some(ref tx) = *self.eviction_tx.read() {
            return match tx.send(ev) {
                Ok(()) => None,
                Err(send_err) => Some(send_err.0),
            };
        }
        Some(ev)
    }

    /// Increments the count of in-flight session offline persistence jobs.
    pub fn begin_persist(&self) {
        self.pending_persists.fetch_add(1, Ordering::AcqRel);
    }

    /// Decrements the count of in-flight session offline persistence jobs.
    pub fn end_persist(&self) {
        self.pending_persists.fetch_sub(1, Ordering::AcqRel);
    }

    /// Returns the number of in-flight session offline persistence jobs.
    pub fn pending_persists(&self) -> usize {
        self.pending_persists.load(Ordering::Acquire)
    }

    /// Increments the in-flight persistence count for `bare` (and global total).
    pub fn begin_persist_for(&self, bare: &BareJid) {
        self.pending_persists.fetch_add(1, Ordering::AcqRel);
        let mut map = self.pending_persists_by_account.lock();
        *map.entry(bare.clone()).or_insert(0) += 1;
    }

    /// Decrements the in-flight persistence count for `bare` (and global total).
    pub fn end_persist_for(&self, bare: &BareJid) {
        {
            let mut map = self.pending_persists_by_account.lock();
            if let Some(count) = map.get_mut(bare) {
                if *count <= 1 {
                    map.remove(bare);
                } else {
                    *count -= 1;
                }
            }
        }
        self.pending_persists.fetch_sub(1, Ordering::AcqRel);
    }

    /// Returns the number of in-flight offline persistence jobs for `bare`.
    pub fn pending_persists_for(&self, bare: &BareJid) -> usize {
        self.pending_persists_by_account
            .lock()
            .get(bare)
            .copied()
            .unwrap_or(0)
    }

    /// Returns total unwritten/unacked message count across all active SM sessions.
    pub fn active_sm_unwritten_count(&self) -> usize {
        self.active_sm
            .read()
            .values()
            .map(|h| h.unwritten_count.load(Ordering::Acquire))
            .sum()
    }

    /// Attaches the shared [`SmRegistry`] so online <-> hibernated transitions
    /// are synchronized under the router lock with zero gap.
    pub fn set_sm_registry(&self, registry: Arc<SmRegistry>) {
        *self.sm_registry.write() = Some(registry);
    }

    /// Returns the attached [`SmRegistry`], if configured.
    pub fn sm_registry(&self) -> Option<Arc<SmRegistry>> {
        self.sm_registry.read().clone()
    }

    /// Registers an active SM session handle for live `<resume>` takeover.
    pub fn register_active_sm(&self, sm_id: String, handle: Arc<ActiveSmHandle>) {
        self.active_sm.write().insert(sm_id, handle);
    }

    /// Unregisters an active SM session handle by SM ID.
    pub fn unregister_active_sm(&self, sm_id: &str) {
        self.active_sm.write().remove(sm_id);
    }

    /// Marks `sm_id` as transitioning from active to hibernated so concurrent
    /// `<resume>` calls wait instead of falsely returning `item-not-found`.
    pub fn begin_hibernating(&self, sm_id: &str) {
        self.hibernating
            .lock()
            .entry(sm_id.to_owned())
            .or_insert_with(|| Arc::new(Notify::new()));
    }

    /// Marks `sm_id`'s transition to hibernated complete and wakes all waiters.
    pub fn finish_hibernating(&self, sm_id: &str) {
        if let Some(notify) = self.hibernating.lock().remove(sm_id) {
            notify.notify_waiters();
        }
    }

    /// Waits up to `timeout` if `sm_id` is currently transitioning to hibernated.
    ///
    /// Returns `true` if a transition was observed and completed before timeout,
    /// or `false` if no transition was active or the wait timed out.
    pub async fn wait_hibernating(&self, sm_id: &str, timeout: std::time::Duration) -> bool {
        let notified = {
            let map = self.hibernating.lock();
            map.get(sm_id).map(|n| Arc::clone(n).notified_owned())
        };
        let Some(fut) = notified else {
            return false;
        };
        tokio::time::timeout(timeout, fut).await.is_ok()
    }

    /// Removes and returns the active SM handle if it exists and belongs to `bare`.
    pub fn take_active_sm(&self, sm_id: &str, bare: &BareJid) -> Option<Arc<ActiveSmHandle>> {
        let mut map = self.active_sm.write();
        match map.get(sm_id) {
            Some(h) if h.owner.to_bare() == *bare => map.remove(sm_id),
            _ => None,
        }
    }

    /// Evicts an active SM session by SM ID (used when global byte cap selects
    /// the largest active session).
    pub fn abort_active_sm(&self, sm_id: &str) -> bool {
        let handle = self.active_sm.read().get(sm_id).cloned();
        if let Some(h) = handle {
            let bare = h.owner.to_bare();
            self.evict_session(&bare, h.session_id);
            h.abort_write.notify_one();
            true
        } else {
            false
        }
    }

    /// Registers a completion signal that a re-bind to the same `FullJid` must
    /// wait on before replying bind success (ensuring old session offline writes finish).
    pub fn register_rebind_waiter(&self, jid: FullJid, session_id: u64) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        self.rebind_persist_waiters
            .lock()
            .entry(jid)
            .or_default()
            .push((session_id, rx));
        tx
    }

    /// Removes the waiter registered by `session_id` on normal session exit so
    /// random-resource sessions never leak map entries.
    pub fn remove_rebind_waiter(&self, jid: &FullJid, session_id: u64) {
        let mut map = self.rebind_persist_waiters.lock();
        if let Some(list) = map.get_mut(jid) {
            list.retain(|(id, _)| *id != session_id);
            if list.is_empty() {
                map.remove(jid);
            }
        }
    }

    /// Returns the total number of pending re-bind persistence waiters across
    /// all full JIDs (used to verify random-resource disconnects do not leak).
    pub fn rebind_persist_waiters_len(&self) -> usize {
        self.rebind_persist_waiters
            .lock()
            .values()
            .map(Vec::len)
            .sum()
    }

    /// Takes all pending re-bind persistence waiters for `jid` (excluding `exclude_session_id`).
    pub fn take_rebind_waiters(
        &self,
        jid: &FullJid,
        exclude_session_id: u64,
    ) -> Vec<oneshot::Receiver<()>> {
        let mut map = self.rebind_persist_waiters.lock();
        let Some(list) = map.get_mut(jid) else {
            return Vec::new();
        };
        let mut taken = Vec::new();
        let mut kept = Vec::new();
        for (id, rx) in list.drain(..) {
            if id == exclude_session_id {
                kept.push((id, rx));
            } else {
                taken.push(rx);
            }
        }
        if kept.is_empty() {
            map.remove(jid);
        } else {
            *list = kept;
        }
        taken
    }

    /// Returns the current authentication epoch for `bare`.
    /// Callers MUST record this BEFORE reading credentials/tokens for login.
    pub fn current_auth_epoch(&self, bare: &BareJid) -> u64 {
        self.auth_epochs.lock().get(bare).copied().unwrap_or(0)
    }

    /// Atomically increments `bare`'s `auth_epoch`, evicts ALL active sessions
    /// for `bare` (marking `replaced_by_bind = true` so SM sessions persist
    /// offline instead of hibernating), and removes ALL hibernated SM sessions
    /// for `bare` under the same `self.inner.write()` lock.
    ///
    /// Returns `(new_epoch, kicked_active_count, removed_hibernated_sessions, eviction_done_rxs)`.
    #[must_use]
    pub fn bump_auth_epoch_and_kick_account(
        &self,
        bare: &BareJid,
    ) -> (u64, usize, Vec<SmSession>, Vec<EvictionDoneRx>) {
        let sm_reg = self.sm_registry.read().clone();
        let (new_epoch, evicted_notifies, done_rxs, hibernated) = {
            let mut map = self.inner.write();
            let new_epoch = {
                let mut epochs = self.auth_epochs.lock();
                let e = epochs.entry(bare.clone()).or_insert(0);
                *e = e.saturating_add(1);
                *e
            };
            let mut notifies = Vec::new();
            let mut rxs = Vec::new();
            if let Some(sessions) = map.remove(bare) {
                let mut carbons = self.carbons_enabled.lock();
                for old in sessions {
                    carbons.remove(&(bare.clone(), old.id));
                    self.active_count.fetch_sub(1, Ordering::AcqRel);
                    old.replaced_by_bind.store(true, Ordering::Release);
                    let (tx, rx) = oneshot::channel();
                    *old.eviction_done_tx.lock() = Some(tx);
                    rxs.push(rx);
                    notifies.push(old.evicted);
                }
            }
            let hib = sm_reg
                .as_ref()
                .map(|r| r.take_hibernated_for_account(bare))
                .unwrap_or_default();
            (new_epoch, notifies, rxs, hib)
        };
        let kicked = evicted_notifies.len();
        for n in evicted_notifies {
            n.notify_one();
        }
        (new_epoch, kicked, hibernated, done_rxs)
    }

    /// Atomically replaces an older active session handle with a new handle for
    /// the exact same `FullJid` during live SM `<resume>` takeover.
    /// Zero gap: concurrent messages always hit either the old or new `tx`.
    pub fn complete_takeover_register(
        &self,
        old_session_id: u64,
        jid: FullJid,
        carbons_enabled: bool,
        initial_presence_sent: bool,
        inherited_presence: bool,
    ) -> (SessionHandle, mpsc::Receiver<OutboundFrame>) {
        let bare = jid.to_bare();
        let expected_epoch = self.current_auth_epoch(&bare);
        match self.complete_takeover_register_with_epoch(
            old_session_id,
            jid,
            carbons_enabled,
            initial_presence_sent,
            inherited_presence,
            expected_epoch,
        ) {
            Ok(pair) => pair,
            Err(AuthEpochMismatch) => unreachable!("current_auth_epoch matched"),
        }
    }

    /// Same as [`Self::complete_takeover_register`], but atomically verifies
    /// `auth_epoch == expected_epoch` under `self.inner.write()` before
    /// registering the new session.
    pub fn complete_takeover_register_with_epoch(
        &self,
        old_session_id: u64,
        jid: FullJid,
        carbons_enabled: bool,
        initial_presence_sent: bool,
        inherited_presence: bool,
        expected_epoch: u64,
    ) -> Result<(SessionHandle, mpsc::Receiver<OutboundFrame>), AuthEpochMismatch> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
        let bare = jid.to_bare();
        let handle = SessionHandle {
            id,
            jid,
            tx,
            evicted: Arc::new(Notify::new()),
            presence_sent: Arc::new(AtomicBool::new(initial_presence_sent)),
            inherited_presence,
            replaced_by_bind: Arc::new(AtomicBool::new(false)),
            eviction_done_tx: Arc::new(Mutex::new(None)),
            evicted_persist: Arc::new(AtomicBool::new(false)),
        };
        {
            let mut map = self.inner.write();
            let cur_epoch = self.auth_epochs.lock().get(&bare).copied().unwrap_or(0);
            if cur_epoch != expected_epoch {
                if let Some(sessions) = map.get_mut(&bare) {
                    if let Some(pos) = sessions.iter().position(|s| s.id == old_session_id) {
                        sessions.swap_remove(pos);
                        self.active_count.fetch_sub(1, Ordering::AcqRel);
                    }
                    if sessions.is_empty() {
                        map.remove(&bare);
                    }
                }
                self.carbons_enabled
                    .lock()
                    .remove(&(bare.clone(), old_session_id));
                return Err(AuthEpochMismatch);
            }
            let sessions = map.entry(bare.clone()).or_default();
            if let Some(pos) = sessions.iter().position(|s| s.id == old_session_id) {
                sessions.swap_remove(pos);
                self.active_count.fetch_sub(1, Ordering::AcqRel);
            }
            sessions.push(handle.clone());
            self.active_count.fetch_add(1, Ordering::AcqRel);
        }
        let mut carbons = self.carbons_enabled.lock();
        carbons.remove(&(bare.clone(), old_session_id));
        if carbons_enabled {
            carbons.insert((bare, id));
        }
        Ok((handle, rx))
    }

    /// Atomically unregisters an active session and moves its [`SmSession`] into
    /// the hibernated registry while holding `self.inner.write()` so concurrent
    /// senders always see it in either online OR hibernated (never neither).
    #[must_use]
    pub fn hibernate_session(
        &self,
        bare: &BareJid,
        session_id: u64,
        sm_session: SmSession,
        now: Instant,
    ) -> Vec<SmSession> {
        let sm_reg = self.sm_registry.read().clone();
        let (evicted_notify, evicted_sessions) = {
            let mut map = self.inner.write();
            let mut found_notify = None;
            let mut remove_key = false;
            if let Some(sessions) = map.get_mut(bare) {
                if let Some(pos) = sessions.iter().position(|s| s.id == session_id) {
                    let removed = sessions.swap_remove(pos);
                    found_notify = Some(removed.evicted);
                }
                if sessions.is_empty() {
                    remove_key = true;
                }
            }
            if remove_key {
                map.remove(bare);
            }
            let ev = if let Some(ref reg) = sm_reg {
                reg.hibernate(sm_session, now)
            } else {
                vec![sm_session]
            };
            (found_notify, ev)
        };
        if evicted_notify.is_some() {
            self.carbons_enabled
                .lock()
                .remove(&(bare.clone(), session_id));
            self.active_count.fetch_sub(1, Ordering::AcqRel);
        }
        evicted_sessions
    }

    /// Atomically resumes a hibernated SM session and registers its new live
    /// [`SessionHandle`] while holding `self.inner.write()` so concurrent senders
    /// never fall into a gap or duplicate.
    pub fn resume_session(
        &self,
        previd: &str,
        expected_bare: &BareJid,
        client_h: u32,
        now: Instant,
    ) -> (
        ResumeOutcome,
        Option<(SessionHandle, mpsc::Receiver<OutboundFrame>)>,
    ) {
        self.resume_session_with_epoch(previd, expected_bare, client_h, now, None)
    }

    /// Same as [`Self::resume_session`], optionally verifying `auth_epoch == expected_epoch`
    /// atomically under `self.inner.write()` before resuming and registering.
    pub fn resume_session_with_epoch(
        &self,
        previd: &str,
        expected_bare: &BareJid,
        client_h: u32,
        now: Instant,
        expected_epoch: Option<u64>,
    ) -> (
        ResumeOutcome,
        Option<(SessionHandle, mpsc::Receiver<OutboundFrame>)>,
    ) {
        let Some(sm_reg) = self.sm_registry.read().clone() else {
            return (
                ResumeOutcome::Failed {
                    failed_xml: SmSession::build_failed("feature-not-implemented", None),
                    eviction: GlobalEviction::default(),
                },
                None,
            );
        };
        let mut map = self.inner.write();
        if let Some(exp) = expected_epoch {
            let cur = self
                .auth_epochs
                .lock()
                .get(expected_bare)
                .copied()
                .unwrap_or(0);
            if cur != exp {
                return (
                    ResumeOutcome::Failed {
                        failed_xml: SmSession::build_failed("not-authorized", None),
                        eviction: GlobalEviction::default(),
                    },
                    None,
                );
            }
        }
        let outcome = sm_reg.resume_checked(previd, expected_bare, client_h, now);
        match outcome {
            ResumeOutcome::Resumed { ref session, .. } => {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
                let handle = SessionHandle {
                    id,
                    jid: session.owner().clone(),
                    tx,
                    evicted: Arc::new(Notify::new()),
                    presence_sent: Arc::new(AtomicBool::new(session.initial_presence_sent)),
                    inherited_presence: session.inherited_presence,
                    replaced_by_bind: Arc::new(AtomicBool::new(false)),
                    eviction_done_tx: Arc::new(Mutex::new(None)),
                    evicted_persist: Arc::new(AtomicBool::new(false)),
                };
                if session.carbons_enabled {
                    self.carbons_enabled
                        .lock()
                        .insert((expected_bare.clone(), id));
                }
                map.entry(expected_bare.clone())
                    .or_default()
                    .push(handle.clone());
                self.active_count.fetch_add(1, Ordering::AcqRel);
                (outcome, Some((handle, rx)))
            }
            other => (other, None),
        }
    }

    /// Delivers a message stanza to a `FullJid` or `BareJid`, falling back to
    /// any hibernated SM session's `pending` queue under the same read lock.
    pub fn send_message_or_pending(
        &self,
        target: &Jid,
        sender_bare: &BareJid,
        stanza: String,
        received_at_ms: i64,
        receive_seq: i64,
    ) -> DeliveryOutcome {
        let bare = target.to_bare();
        let meta_frame = OutboundFrame::StanzaWithMeta {
            xml: stanza.clone(),
            sender_bare: sender_bare.clone(),
            received_at_ms,
            receive_seq,
        };
        let sm_reg = self.sm_registry.read().clone();
        let mut eviction = GlobalEviction::default();
        let mut hibernated_delivered = false;

        let (delivered, stale) = {
            let map = self.inner.read();
            let mut delivered = 0_usize;
            let mut stale: SmallVec<[u64; 4]> = SmallVec::new();
            match target {
                Jid::Full(full) => {
                    if let Some(handle) = map
                        .get(&bare)
                        .and_then(|sessions| sessions.iter().find(|s| s.jid == *full))
                    {
                        match handle.tx.try_send(meta_frame) {
                            Ok(()) => delivered += 1,
                            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                                stale.push(handle.id);
                            }
                        }
                    } else if let Some(ref reg) = sm_reg {
                        let entry = SmOutboundEntry::with_seq(
                            stanza.clone(),
                            sender_bare.clone(),
                            received_at_ms,
                            receive_seq,
                            None,
                        );
                        match reg.enqueue_pending_for_full_jid(full, entry) {
                            PendingEnqueueResult::Enqueued(ev) => {
                                hibernated_delivered = true;
                                eviction.hibernated.extend(ev.hibernated);
                                if eviction.active_session_id.is_none() {
                                    eviction.active_session_id = ev.active_session_id;
                                }
                            }
                            PendingEnqueueResult::OverflowEvicted {
                                session,
                                entry,
                                eviction: ev,
                            } => {
                                eviction.hibernated.push(*session);
                                eviction.hibernated.extend(ev.hibernated);
                                if eviction.active_session_id.is_none() {
                                    eviction.active_session_id = ev.active_session_id;
                                }
                                let _ = entry;
                            }
                            PendingEnqueueResult::NotHibernated(_) => {}
                        }
                    }
                }
                Jid::Bare(b) => {
                    if let Some(sessions) = map.get(b) {
                        for s in sessions {
                            match s.tx.try_send(meta_frame.clone()) {
                                Ok(()) => delivered += 1,
                                Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                                    stale.push(s.id);
                                }
                            }
                        }
                    }
                    if let Some(ref reg) = sm_reg {
                        let entry = SmOutboundEntry::with_seq(
                            stanza.clone(),
                            sender_bare.clone(),
                            received_at_ms,
                            receive_seq,
                            None,
                        );
                        let (hib_count, ev) = reg.enqueue_pending_for_bare_jid(b, entry);
                        if hib_count > 0 {
                            hibernated_delivered = true;
                        }
                        eviction.hibernated.extend(ev.hibernated);
                        if eviction.active_session_id.is_none() {
                            eviction.active_session_id = ev.active_session_id;
                        }
                    }
                }
            }
            (delivered, stale)
        };

        for id in stale {
            self.evict_session(&bare, id);
        }

        if delivered > 0 {
            DeliveryOutcome::Live {
                count: delivered,
                eviction,
            }
        } else if hibernated_delivered {
            DeliveryOutcome::HibernatedOnly { eviction }
        } else {
            DeliveryOutcome::Offline { eviction }
        }
    }

    /// Enables or disables XEP-0280 Message Carbons for a specific session.
    pub fn set_carbons_enabled(&self, bare: &BareJid, session_id: u64, enabled: bool) {
        let mut set = self.carbons_enabled.lock();
        if enabled {
            set.insert((bare.clone(), session_id));
        } else {
            set.remove(&(bare.clone(), session_id));
        }
    }

    /// Returns `true` if XEP-0280 Message Carbons is enabled for a session.
    pub fn is_carbons_enabled(&self, bare: &BareJid, session_id: u64) -> bool {
        self.carbons_enabled
            .lock()
            .contains(&(bare.clone(), session_id))
    }

    /// Returns all online carbon-enabled `FullJid`s for `bare`, excluding
    /// `exclude_session_id` and/or `exclude_full`.
    pub fn carbon_sessions_except(
        &self,
        bare: &BareJid,
        exclude_session_id: Option<u64>,
        exclude_full: Option<&FullJid>,
    ) -> SmallVec<[FullJid; 4]> {
        let enabled = self.carbons_enabled.lock().clone();
        let mut out: SmallVec<[FullJid; 4]> = {
            let map = self.inner.read();
            map.get(bare)
                .map(|sessions| {
                    sessions
                        .iter()
                        .filter(|s| exclude_session_id.is_none_or(|id| s.id != id))
                        .filter(|s| exclude_full.is_none_or(|f| &s.jid != f))
                        .filter(|s| enabled.contains(&(bare.clone(), s.id)))
                        .map(|s| s.jid.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        if let Some(ref reg) = *self.sm_registry.read() {
            for jid in reg.hibernated_carbon_jids(bare) {
                if exclude_full.is_none_or(|f| &jid != f) && !out.contains(&jid) {
                    out.push(jid);
                }
            }
        }
        out
    }

    /// Records a pending `subscribe` request from `requester` to `target`.
    pub fn record_subscribe_request(&self, requester: &BareJid, target: &BareJid) {
        self.pending_subscriptions
            .lock()
            .insert((requester.clone(), target.clone()));
    }

    /// Consumes a pending `subscribe` request from `requester` to `target`.
    /// Returns `true` if a matching pending request existed.
    pub fn take_subscribe_request(&self, requester: &BareJid, target: &BareJid) -> bool {
        self.pending_subscriptions
            .lock()
            .remove(&(requester.clone(), target.clone()))
    }

    /// Marks a bound session as having broadcast its initial presence.
    pub fn mark_presence_sent(&self, bare: &BareJid, session_id: u64) {
        let map = self.inner.read();
        if let Some(sessions) = map.get(bare)
            && let Some(handle) = sessions.iter().find(|s| s.id == session_id)
        {
            handle.presence_sent.store(true, Ordering::Release);
        }
    }

    /// Registers a newly bound session and returns its handle and bounded receiver.
    /// If another session is already bound to the exact same `FullJid`, the older
    /// session is evicted (resource conflict replacement) and its presence state is
    /// inherited by the new handle.
    pub fn register(&self, jid: FullJid) -> (SessionHandle, mpsc::Receiver<OutboundFrame>) {
        match self.register_inner(jid, None) {
            Ok(pair) => pair,
            Err(AuthEpochMismatch) => unreachable!("register without epoch check never fails"),
        }
    }

    /// Atomically verifies `auth_epoch == expected_epoch` and registers `jid`
    /// under the same `self.inner.write()` lock so a login that raced with
    /// `user_passwd` cannot complete bind.
    pub fn register_with_epoch(
        &self,
        jid: FullJid,
        expected_epoch: u64,
    ) -> Result<(SessionHandle, mpsc::Receiver<OutboundFrame>), AuthEpochMismatch> {
        self.register_inner(jid, Some(expected_epoch))
    }

    fn register_inner(
        &self,
        jid: FullJid,
        expected_epoch: Option<u64>,
    ) -> Result<(SessionHandle, mpsc::Receiver<OutboundFrame>), AuthEpochMismatch> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
        let bare = jid.to_bare();

        let (handle, replaced): (SessionHandle, Vec<Arc<Notify>>) = {
            let mut map = self.inner.write();
            if let Some(exp) = expected_epoch {
                let cur = self.auth_epochs.lock().get(&bare).copied().unwrap_or(0);
                if cur != exp {
                    return Err(AuthEpochMismatch);
                }
            }
            let sessions = map.entry(bare.clone()).or_default();
            let mut evicted_old = Vec::new();
            let mut had_presence = false;
            let mut idx = 0;
            while idx < sessions.len() {
                if sessions[idx].jid == jid {
                    let old = sessions.swap_remove(idx);
                    if old.presence_sent.load(Ordering::Acquire) || old.inherited_presence {
                        had_presence = true;
                    }
                    self.carbons_enabled.lock().remove(&(bare.clone(), old.id));
                    self.active_count.fetch_sub(1, Ordering::AcqRel);
                    old.replaced_by_bind.store(true, Ordering::Release);
                    evicted_old.push(old.evicted);
                } else {
                    idx += 1;
                }
            }
            let handle = SessionHandle {
                id,
                jid,
                tx,
                evicted: Arc::new(Notify::new()),
                presence_sent: Arc::new(AtomicBool::new(false)),
                inherited_presence: had_presence,
                replaced_by_bind: Arc::new(AtomicBool::new(false)),
                eviction_done_tx: Arc::new(Mutex::new(None)),
                evicted_persist: Arc::new(AtomicBool::new(false)),
            };
            sessions.push(handle.clone());
            (handle, evicted_old)
        };
        self.active_count.fetch_add(1, Ordering::AcqRel);
        for notify in replaced {
            notify.notify_one();
        }
        Ok((handle, rx))
    }

    /// Unregisters a session by its `BareJid` and unique session id.
    pub fn unregister(&self, bare: &BareJid, session_id: u64) {
        let _ = self.remove_session_inner(bare, session_id, false);
    }

    fn evict_session(&self, bare: &BareJid, session_id: u64) {
        if let Some(evicted) = self.remove_session_inner(bare, session_id, true) {
            evicted.notify_one();
        }
    }

    fn remove_session_inner(
        &self,
        bare: &BareJid,
        session_id: u64,
        mark_evicted_persist: bool,
    ) -> Option<Arc<Notify>> {
        let evicted = {
            let mut map = self.inner.write();
            let mut found_notify = None;
            let mut remove_key = false;
            if let Some(sessions) = map.get_mut(bare) {
                if let Some(pos) = sessions.iter().position(|s| s.id == session_id) {
                    let removed = sessions.swap_remove(pos);
                    if mark_evicted_persist && !removed.evicted_persist.swap(true, Ordering::AcqRel)
                    {
                        self.begin_persist_for(bare);
                    }
                    found_notify = Some(removed.evicted);
                }
                if sessions.is_empty() {
                    remove_key = true;
                }
            }
            if remove_key {
                map.remove(bare);
            }
            found_notify
        };

        if evicted.is_some() {
            self.carbons_enabled
                .lock()
                .remove(&(bare.clone(), session_id));
            self.active_count.fetch_sub(1, Ordering::AcqRel);
        }
        evicted
    }

    /// Delivers a stanza to the specific `FullJid` (or its hibernated SM
    /// `pending` queue if detached). Disconnects the target handle immediately
    /// if its bounded queue is full or closed.
    pub fn send_to_full(&self, target: &FullJid, stanza: String) -> bool {
        let bare = target.to_bare();
        let sm_reg = self.sm_registry.read().clone();
        let mut eviction = GlobalEviction::default();
        let (candidate, hib_ok) = {
            let map = self.inner.read();
            let cand = map
                .get(&bare)
                .and_then(|sessions| sessions.iter().find(|s| s.jid == *target))
                .map(|s| (s.id, s.tx.clone()));
            let mut hib_ok = false;
            if cand.is_none()
                && let Some(ref reg) = sm_reg
            {
                let trimmed = stanza.trim_start();
                if trimmed.starts_with("<presence") {
                    if let Some(el) = crate::handlers::parse_single_xml_element(&stanza)
                        && let Some(from_raw) = el.attr("from")
                        && let Ok(from_jid) = Jid::parse(from_raw)
                    {
                        let (ok, ev) = reg.enqueue_pending_presence_for_full_jid(
                            target,
                            from_jid,
                            stanza.clone(),
                        );
                        hib_ok = ok;
                        eviction = ev;
                    }
                } else {
                    let sender_bare = crate::handlers::parse_single_xml_element(&stanza)
                        .and_then(|el| el.attr("from").map(str::to_owned))
                        .and_then(|f| Jid::parse(&f).ok())
                        .map_or_else(|| bare.clone(), |j| j.to_bare());
                    let entry =
                        SmOutboundEntry::new(stanza.clone(), sender_bare, now_epoch_ms(), None);
                    match reg.enqueue_pending_for_full_jid(target, entry) {
                        PendingEnqueueResult::Enqueued(ev) => {
                            hib_ok = true;
                            eviction = ev;
                        }
                        PendingEnqueueResult::OverflowEvicted {
                            session,
                            eviction: mut ev,
                            ..
                        } => {
                            ev.hibernated.push(*session);
                            eviction = ev;
                        }
                        PendingEnqueueResult::NotHibernated(_) => {}
                    }
                }
            }
            (cand, hib_ok)
        };
        let _ = self.dispatch_eviction(eviction);

        let Some((id, tx)) = candidate else {
            return hib_ok;
        };

        match tx.try_send(OutboundFrame::Stanza(stanza)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                self.evict_session(&bare, id);
                false
            }
        }
    }

    /// Delivers a stanza to every online (and hibernated) session belonging to `target`.
    /// Disconnects any slow consumer whose outbound channel is full.
    /// Returns the count of live sessions that accepted the stanza.
    pub fn send_to_bare(&self, target: &BareJid, stanza: String) -> usize {
        let sm_reg = self.sm_registry.read().clone();
        let mut eviction = GlobalEviction::default();
        let candidates: SmallVec<[(u64, mpsc::Sender<OutboundFrame>); 4]> = {
            let map = self.inner.read();
            let cands = map
                .get(target)
                .map(|sessions| sessions.iter().map(|s| (s.id, s.tx.clone())).collect())
                .unwrap_or_default();
            if let Some(ref reg) = sm_reg {
                let trimmed = stanza.trim_start();
                if trimmed.starts_with("<presence") {
                    if let Some(el) = crate::handlers::parse_single_xml_element(&stanza)
                        && let Some(from_raw) = el.attr("from")
                        && let Ok(from_jid) = Jid::parse(from_raw)
                    {
                        let (_, ev) = reg.enqueue_pending_presence_for_bare_jid(
                            target,
                            from_jid,
                            stanza.clone(),
                        );
                        eviction = ev;
                    }
                } else {
                    let sender_bare = crate::handlers::parse_single_xml_element(&stanza)
                        .and_then(|el| el.attr("from").map(str::to_owned))
                        .and_then(|f| Jid::parse(&f).ok())
                        .map_or_else(|| target.clone(), |j| j.to_bare());
                    let entry =
                        SmOutboundEntry::new(stanza.clone(), sender_bare, now_epoch_ms(), None);
                    let (_, ev) = reg.enqueue_pending_for_bare_jid(target, entry);
                    eviction = ev;
                }
            }
            cands
        };
        let _ = self.dispatch_eviction(eviction);

        let mut delivered = 0_usize;
        let mut stale: SmallVec<[u64; 4]> = SmallVec::new();
        for (id, tx) in candidates {
            match tx.try_send(OutboundFrame::Stanza(stanza.clone())) {
                Ok(()) => delivered += 1,
                Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                    stale.push(id);
                }
            }
        }

        for id in stale {
            self.evict_session(target, id);
        }
        delivered
    }

    /// Delivers a stanza to every online (and hibernated) session of `target`
    /// except `exclude_id`.
    pub fn send_to_bare_except(&self, target: &BareJid, exclude_id: u64, stanza: String) -> usize {
        let sm_reg = self.sm_registry.read().clone();
        let mut eviction = GlobalEviction::default();
        let candidates: SmallVec<[(u64, mpsc::Sender<OutboundFrame>); 4]> = {
            let map = self.inner.read();
            let cands = map
                .get(target)
                .map(|sessions| {
                    sessions
                        .iter()
                        .filter(|s| s.id != exclude_id)
                        .map(|s| (s.id, s.tx.clone()))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(ref reg) = sm_reg {
                let sender_bare = crate::handlers::parse_single_xml_element(&stanza)
                    .and_then(|el| el.attr("from").map(str::to_owned))
                    .and_then(|f| Jid::parse(&f).ok())
                    .map_or_else(|| target.clone(), |j| j.to_bare());
                let entry = SmOutboundEntry::new(stanza.clone(), sender_bare, now_epoch_ms(), None);
                let (_, ev) = reg.enqueue_pending_for_bare_jid(target, entry);
                eviction = ev;
            }
            cands
        };
        let _ = self.dispatch_eviction(eviction);

        let mut delivered = 0_usize;
        let mut stale: SmallVec<[u64; 4]> = SmallVec::new();
        for (id, tx) in candidates {
            match tx.try_send(OutboundFrame::Stanza(stanza.clone())) {
                Ok(()) => delivered += 1,
                Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                    stale.push(id);
                }
            }
        }

        for id in stale {
            self.evict_session(target, id);
        }
        delivered
    }

    /// Attempts local delivery first; if no local session is online and a
    /// [`ClusterForwarder`] is configured, forwards over mTLS to peer nodes.
    /// Returns `(delivered_count, delivered_full_jid)`.
    pub async fn route_or_forward(
        &self,
        target: &Jid,
        stanza: String,
        cluster: Option<&ClusterForwarder>,
    ) -> (usize, Option<FullJid>) {
        let target_bare = target.to_bare();
        let (delivered, delivered_full) = match target {
            Jid::Full(full) => {
                if self.send_to_full(full, stanza.clone()) {
                    (1, Some(full.clone()))
                } else {
                    (self.send_to_bare(&target_bare, stanza.clone()), None)
                }
            }
            Jid::Bare(bare) => (self.send_to_bare(bare, stanza.clone()), None),
        };

        if delivered > 0 {
            return (delivered, delivered_full);
        }
        if let Some(forwarder) = cluster {
            let remote = forwarder.forward(&target_bare, &stanza).await;
            return (remote, None);
        }
        (0, None)
    }

    /// Returns all currently online `FullJid`s for `bare`.
    pub fn online_jids(&self, bare: &BareJid) -> SmallVec<[FullJid; 4]> {
        let map = self.inner.read();
        map.get(bare)
            .map(|sessions| sessions.iter().map(|s| s.jid.clone()).collect())
            .unwrap_or_default()
    }

    /// Returns `true` if any active session is currently bound to the exact `FullJid`.
    pub fn has_full_jid(&self, full: &FullJid) -> bool {
        let bare = full.to_bare();
        let map = self.inner.read();
        map.get(&bare)
            .is_some_and(|sessions| sessions.iter().any(|s| s.jid == *full))
    }

    /// Returns whether `bare` has at least one registered session.
    pub fn is_online(&self, bare: &BareJid) -> bool {
        let map = self.inner.read();
        map.get(bare).is_some_and(|s| !s.is_empty())
    }

    /// Returns the total number of registered active sessions.
    pub fn active_sessions(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Broadcasts `OutboundFrame::CloseStream` to every registered session
    /// without holding any lock across send calls.
    pub fn broadcast_close_stream(&self) -> usize {
        let senders: Vec<mpsc::Sender<OutboundFrame>> = {
            let map = self.inner.read();
            map.values()
                .flat_map(|sessions| sessions.iter().map(|s| s.tx.clone()))
                .collect()
        };

        let mut notified = 0_usize;
        for tx in senders {
            if tx.try_send(OutboundFrame::CloseStream).is_ok() {
                notified += 1;
            }
        }
        notified
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    #[test]
    fn routes_to_multiple_devices_and_disconnects_slow_consumer() -> Result<(), String> {
        let router = Router::new();
        let bare = BareJid::parse("alice@example.com").must()?;
        let phone = bare.with_resource("phone").must()?;
        let laptop = bare.with_resource("laptop").must()?;

        let (phone_h, _phone_rx) = router.register(phone.clone());
        let (_laptop_h, mut laptop_rx) = router.register(laptop.clone());
        assert_eq!(router.active_sessions(), 2);

        // Fill phone's bounded queue to capacity (256) without reading.
        for i in 0..OUTBOUND_QUEUE_CAPACITY {
            let ok = router.send_to_full(&phone, format!("<message id='{i}'/>"));
            assert!(ok);
        }

        // Next stanza to bare delivers to laptop and disconnects slow phone.
        let count = router.send_to_bare(&bare, "<message id='overflow'/>".to_string());
        assert_eq!(count, 1);
        assert_eq!(router.active_sessions(), 1);
        assert_eq!(router.online_jids(&bare).as_slice(), &[laptop]);

        let frame = laptop_rx.try_recv().must()?;
        assert_eq!(
            frame,
            OutboundFrame::Stanza("<message id='overflow'/>".to_string())
        );

        // Unregistering an already removed session is a no-op.
        router.unregister(&bare, phone_h.id());
        assert_eq!(router.active_sessions(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn slow_consumer_eviction_signals_close_notifier() -> Result<(), String> {
        let router = Router::new();
        let bare = BareJid::parse("alice@example.com").must()?;
        let phone = bare.with_resource("phone").must()?;
        let (handle, _rx) = router.register(phone.clone());
        let evicted = handle.eviction_notifier();
        let waiter = tokio::spawn(async move {
            evicted.notified().await;
        });
        tokio::task::yield_now().await;

        for i in 0..OUTBOUND_QUEUE_CAPACITY {
            assert!(router.send_to_full(&phone, format!("<message id='{i}'/>")));
        }
        assert!(!router.send_to_full(&phone, "<message id='drop'/>".to_string()));
        assert_eq!(router.active_sessions(), 0);

        tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .must()?
            .must()?;
        Ok(())
    }

    #[test]
    fn broadcast_close_stream_reaches_all_sessions() -> Result<(), String> {
        let router = Router::new();
        let alice = FullJid::parse("alice@example.com/1").must()?;
        let bob = FullJid::parse("bob@example.com/1").must()?;
        let (_h1, mut rx1) = router.register(alice);
        let (_h2, mut rx2) = router.register(bob);

        let notified = router.broadcast_close_stream();
        assert_eq!(notified, 2);
        assert_eq!(rx1.try_recv().must()?, OutboundFrame::CloseStream);
        assert_eq!(rx2.try_recv().must()?, OutboundFrame::CloseStream);
        Ok(())
    }

    #[test]
    fn evict_session_holds_pending_persist_until_guard_drops() -> Result<(), String> {
        let router = Router::new();
        let bare = BareJid::parse("alice@example.com").must()?;
        let phone = bare.with_resource("phone").must()?;
        let laptop = bare.with_resource("laptop").must()?;

        let (phone_h, phone_rx) = router.register(phone.clone());
        let phone_guard =
            EvictedPersistGuard::new(&router, bare.clone(), phone_h.evicted_persist_flag());

        // Drop rx and send a stanza to deterministically trigger `evict_session`.
        drop(phone_rx);
        assert!(!router.send_to_full(&phone, "<message id='m1'/>".to_string()));
        assert!(
            !router.has_full_jid(&phone),
            "evicted session must be removed from router"
        );
        assert_eq!(
            router.pending_persists_for(&bare),
            1,
            "evict_session must atomically acquire pending_persists_for before removal"
        );
        assert_eq!(router.pending_persists(), 1);

        // A non-evicted session dropping its guard must NOT decrement another
        // session's in-flight persist count.
        let (laptop_h, _laptop_rx) = router.register(laptop.clone());
        let laptop_guard =
            EvictedPersistGuard::new(&router, bare.clone(), laptop_h.evicted_persist_flag());
        router.unregister(&bare, laptop_h.id());
        drop(laptop_guard);
        assert_eq!(
            router.pending_persists_for(&bare),
            1,
            "dropping EvictedPersistGuard for a non-evicted session must be a no-op"
        );
        assert_eq!(router.pending_persists(), 1);

        // Releasing the evicted session's guard brings both counters back to zero.
        drop(phone_guard);
        assert_eq!(router.pending_persists_for(&bare), 0);
        assert_eq!(router.pending_persists(), 0);
        Ok(())
    }
}
