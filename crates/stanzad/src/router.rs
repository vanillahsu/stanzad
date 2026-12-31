//! Bounded in-memory stanza router using short read locks never held across `.await`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use parking_lot::{Mutex, RwLock};
use smallvec::SmallVec;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc};

use crate::cluster::ClusterForwarder;
use crate::jid::{BareJid, FullJid, Jid};

/// Maximum number of outbound frames buffered per active C2S session.
pub const OUTBOUND_QUEUE_CAPACITY: usize = 256;

/// Frame delivered to a session's outbound writer task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundFrame {
    /// Serialized XML stanza to write directly to the stream.
    Stanza(String),
    /// Graceful shutdown directive requesting `</stream:stream>` + flush + close.
    CloseStream,
}

/// Handle stored inside the router for one bound C2S session.
#[derive(Debug, Clone)]
pub struct SessionHandle {
    id: u64,
    jid: FullJid,
    tx: mpsc::Sender<OutboundFrame>,
    evicted: Arc<Notify>,
}

impl SessionHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn jid(&self) -> &FullJid {
        &self.jid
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
}

/// Concurrent in-memory map from `BareJid` to all online `SessionHandle`s.
pub struct Router {
    inner: RwLock<HashMap<BareJid, SmallVec<[SessionHandle; 4]>>>,
    /// Tracks pending outbound subscription requests as `(requester, target)`.
    pending_subscriptions: Mutex<HashSet<(BareJid, BareJid)>>,
    /// Tracks sessions that have enabled XEP-0280 Message Carbons.
    carbons_enabled: Mutex<HashSet<(BareJid, u64)>>,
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
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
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

    /// Returns all online carbon-enabled `FullJid`s for `bare`, excluding
    /// `exclude_session_id` and/or `exclude_full`.
    pub fn carbon_sessions_except(
        &self,
        bare: &BareJid,
        exclude_session_id: Option<u64>,
        exclude_full: Option<&FullJid>,
    ) -> SmallVec<[FullJid; 4]> {
        let enabled = self.carbons_enabled.lock().clone();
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

    /// Registers a newly bound session and returns its handle and bounded receiver.
    pub fn register(&self, jid: FullJid) -> (SessionHandle, mpsc::Receiver<OutboundFrame>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE_CAPACITY);
        let handle = SessionHandle {
            id,
            jid: jid.clone(),
            tx,
            evicted: Arc::new(Notify::new()),
        };
        let bare = jid.to_bare();

        {
            let mut map = self.inner.write();
            map.entry(bare).or_default().push(handle.clone());
        }
        self.active_count.fetch_add(1, Ordering::AcqRel);
        (handle, rx)
    }

    /// Unregisters a session by its `BareJid` and unique session id.
    pub fn unregister(&self, bare: &BareJid, session_id: u64) {
        let _ = self.remove_session(bare, session_id);
    }

    fn evict_session(&self, bare: &BareJid, session_id: u64) {
        if let Some(evicted) = self.remove_session(bare, session_id) {
            evicted.notify_waiters();
        }
    }

    fn remove_session(&self, bare: &BareJid, session_id: u64) -> Option<Arc<Notify>> {
        let evicted = {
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

    /// Delivers a stanza to the specific `FullJid`. Disconnects (unregisters)
    /// the target handle immediately if its bounded queue is full or closed.
    pub fn send_to_full(&self, target: &FullJid, stanza: String) -> bool {
        let bare = target.to_bare();
        let candidate = {
            let map = self.inner.read();
            map.get(&bare)
                .and_then(|sessions| sessions.iter().find(|s| s.jid == *target))
                .map(|s| (s.id, s.tx.clone()))
        };

        let Some((id, tx)) = candidate else {
            return false;
        };

        match tx.try_send(OutboundFrame::Stanza(stanza)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                self.evict_session(&bare, id);
                false
            }
        }
    }

    /// Delivers a stanza to every online session belonging to `target`.
    /// Disconnects any slow consumer whose outbound channel is full.
    /// Returns the count of sessions that accepted the stanza.
    pub fn send_to_bare(&self, target: &BareJid, stanza: String) -> usize {
        let candidates: SmallVec<[(u64, mpsc::Sender<OutboundFrame>); 4]> = {
            let map = self.inner.read();
            map.get(target)
                .map(|sessions| sessions.iter().map(|s| (s.id, s.tx.clone())).collect())
                .unwrap_or_default()
        };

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

    /// Delivers a stanza to every online session of `target` except `exclude_id`.
    pub fn send_to_bare_except(&self, target: &BareJid, exclude_id: u64, stanza: String) -> usize {
        let candidates: SmallVec<[(u64, mpsc::Sender<OutboundFrame>); 4]> = {
            let map = self.inner.read();
            map.get(target)
                .map(|sessions| {
                    sessions
                        .iter()
                        .filter(|s| s.id != exclude_id)
                        .map(|s| (s.id, s.tx.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };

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
}
