//! XEP-0198 Stream Management with bounded in-memory unacknowledged queues.
//!
//! Resumption state is strictly ephemeral and never persisted into Raft/`hiqlite`.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use parking_lot::Mutex;

use crate::handlers::{NS_STANZAS_ERR, XmlElement};
use crate::jid::{BareJid, FullJid};
use crate::xml::XmlWriter;

pub const NS_SM: &str = "urn:xmpp:sm:3";
pub const SM_QUEUE_CAPACITY: usize = 256;
pub const SM_MAX_RESUMED_SESSIONS: usize = 4096;
pub const DEFAULT_SM_TTL: Duration = Duration::from_secs(300);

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

/// Returns `true` when sequence `seq` is acknowledged by `ack` using wrapping
/// 32-bit modular arithmetic (RFC/XEP-0198 `h` counter wraps at `2^32`).
fn is_acked(seq: u32, ack: u32) -> bool {
    ack.wrapping_sub(seq) < (1_u32 << 31)
}

/// Ephemeral XEP-0198 state for a single bound C2S session.
#[derive(Debug, Clone)]
pub struct SmSession {
    id: String,
    owner: FullJid,
    inbound_h: u32,
    outbound_h: u32,
    unacked: VecDeque<(u32, String)>,
    resume_enabled: bool,
    ttl: Duration,
    detached_at: Option<Instant>,
}

impl SmSession {
    /// Enables XEP-0198 on a session and returns `(session, <enabled .../>)`.
    pub fn enable(owner: FullJid, resume: bool, ttl: Duration) -> Result<(Self, String), SmError> {
        let id = generate_sm_id()?;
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
                unacked: VecDeque::new(),
                resume_enabled: resume,
                ttl,
                detached_at: None,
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

    pub fn resume_enabled(&self) -> bool {
        self.resume_enabled
    }

    pub fn unacked_len(&self) -> usize {
        self.unacked.len()
    }

    /// Increments the server's count of handled inbound stanzas.
    pub fn record_inbound(&mut self) {
        self.inbound_h = self.inbound_h.wrapping_add(1);
    }

    /// Buffers an outbound stanza in the bounded unacknowledged queue.
    pub fn record_outbound(&mut self, xml: String) -> Result<u32, SmError> {
        if self.unacked.len() >= SM_QUEUE_CAPACITY {
            return Err(SmError::QueueFull);
        }
        let next_h = self.outbound_h.wrapping_add(1);
        self.outbound_h = next_h;
        self.unacked.push_back((next_h, xml));
        Ok(next_h)
    }

    /// Processes an `<a h='...'/>` ack from the client and drops acknowledged stanzas.
    pub fn handle_ack(&mut self, client_h: u32) {
        while let Some((seq, _)) = self.unacked.front() {
            if is_acked(*seq, client_h) {
                self.unacked.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns `<r xmlns='urn:xmpp:sm:3'/>`.
    pub fn build_request() -> String {
        format!("<r xmlns='{NS_SM}'/>")
    }

    /// Returns `<a xmlns='urn:xmpp:sm:3' h='...'/>`.
    pub fn build_ack(&self) -> String {
        format!("<a xmlns='{NS_SM}' h='{}'/>", self.inbound_h)
    }

    /// Handles an SM nonza (`<r/>` or `<a/>`) and returns any immediate reply.
    pub fn handle_nonza(&mut self, el: &XmlElement) -> Option<String> {
        if el.namespace != NS_SM {
            return None;
        }
        match el.name.as_str() {
            "r" => Some(self.build_ack()),
            "a" => {
                if let Some(h) = el.attr("h").and_then(|v| v.parse::<u32>().ok()) {
                    self.handle_ack(h);
                }
                None
            }
            _ => None,
        }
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

    fn unacked_stanzas(&self) -> Vec<String> {
        self.unacked.iter().map(|(_, xml)| xml.clone()).collect()
    }
}

/// In-memory registry of detached (hibernated) XEP-0198 sessions awaiting resumption.
#[derive(Debug, Default)]
pub struct SmRegistry {
    sessions: Mutex<HashMap<String, SmSession>>,
}

impl SmRegistry {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Stores a resumable session after its TCP connection drops.
    pub fn hibernate(&self, mut session: SmSession, now: Instant) {
        if !session.resume_enabled {
            return;
        }
        session.detached_at = Some(now);
        let mut map = self.sessions.lock();
        map.retain(|_, s| !s.is_expired(now));
        if map.len() >= SM_MAX_RESUMED_SESSIONS
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, s)| s.detached_at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(session.id.clone(), session);
    }

    /// Attempts to resume a hibernated session matching `previd` and `expected_bare`.
    /// On success, returns `(session, unacked_stanzas_to_replay, <resumed .../>)`.
    /// On failure (unknown ID, expired TTL, or JID mismatch), returns `<failed .../>`.
    pub fn resume(
        &self,
        previd: &str,
        expected_bare: &BareJid,
        client_h: u32,
        now: Instant,
    ) -> Result<(SmSession, Vec<String>, String), String> {
        let mut session = {
            let mut map = self.sessions.lock();
            map.retain(|_, s| !s.is_expired(now));
            match map.get(previd) {
                Some(s) if s.owner.to_bare() == *expected_bare => match map.remove(previd) {
                    Some(removed) => removed,
                    None => return Err(SmSession::build_failed("item-not-found", None)),
                },
                // Do not remove, disclose, or disturb another user's session (avoids TOCTOU).
                _ => return Err(SmSession::build_failed("item-not-found", None)),
            }
        };

        if session.is_expired(now) {
            return Err(SmSession::build_failed(
                "item-not-found",
                Some(session.inbound_h),
            ));
        }

        session.detached_at = None;
        session.handle_ack(client_h);
        let replay = session.unacked_stanzas();
        let resumed_xml = session.build_resumed();
        Ok((session, replay, resumed_xml))
    }

    /// Removes all expired hibernated sessions and returns how many were removed.
    pub fn prune_expired(&self, now: Instant) -> usize {
        let mut map = self.sessions.lock();
        let before = map.len();
        map.retain(|_, s| !s.is_expired(now));
        before.saturating_sub(map.len())
    }

    pub fn hibernated_count(&self) -> usize {
        self.sessions.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

        // Client acknowledges h=1 before disconnecting; 2 and 3 remain unacked.
        registry.hibernate(session, t0);
        assert_eq!(registry.hibernated_count(), 1);

        let (mut resumed, replay, resumed_xml) = registry
            .resume(&sm_id, &bare, 1, t0 + Duration::from_secs(10))
            .must()?;
        assert!(resumed_xml.contains("<resumed"));
        assert!(resumed_xml.contains("h=\"1\""));
        assert_eq!(
            replay,
            vec!["<m id='2'/>".to_string(), "<m id='3'/>".to_string()]
        );
        assert_eq!(resumed.outbound_h(), 3);

        // Acknowledging h=3 empties the queue.
        resumed.handle_ack(3);
        assert_eq!(resumed.unacked_len(), 0);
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
        registry.hibernate(session, t0);

        // Wrong user cannot steal session.
        let err_xml = registry
            .resume(&sm_id, &bob, 0, t0 + Duration::from_secs(5))
            .must_err()?;
        assert!(err_xml.contains("<failed"));
        assert!(err_xml.contains("item-not-found"));

        // Expired TTL returns <failed/>.
        let expired_xml = registry
            .resume(&sm_id, &alice.to_bare(), 0, t0 + Duration::from_secs(31))
            .must_err()?;
        assert!(expired_xml.contains("<failed"));
        assert_eq!(registry.hibernated_count(), 0);
        Ok(())
    }

    #[test]
    fn bounded_queue_rejects_overflow() -> Result<(), String> {
        let jid = FullJid::parse("alice@example.com/phone").must()?;
        let (mut session, _) = SmSession::enable(jid, true, DEFAULT_SM_TTL).must()?;
        for i in 0..SM_QUEUE_CAPACITY {
            session.record_outbound(format!("<m id='{i}'/>")).must()?;
        }
        let err = session
            .record_outbound("<m id='overflow'/>".to_string())
            .must_err()?;
        assert_eq!(err, SmError::QueueFull);
        Ok(())
    }
}
