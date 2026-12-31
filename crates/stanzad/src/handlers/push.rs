//! XEP-0357 privacy-preserving push notification dispatcher.
//!
//! Push notifications are dispatched asynchronously over a bounded queue and
//! strictly omit plaintext message bodies, subjects, and sender previews.

use std::collections::HashMap;

use parking_lot::RwLock;
use tokio::sync::mpsc;

use crate::jid::BareJid;
use crate::xml::{XmlError, XmlWriter};

/// XEP-0357 namespace.
pub const NS_PUSH: &str = "urn:xmpp:push:0";

/// Default bounded capacity for pending wake-up push events.
pub const PUSH_QUEUE_CAPACITY: usize = 256;

/// Push service registration associated with an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRegistration {
    pub service_jid: BareJid,
    pub node: String,
    pub enabled: bool,
}

/// Minimal privacy-preserving push event (strictly NO message body or preview).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushEvent {
    pub recipient: BareJid,
    pub service_jid: BareJid,
    pub node: String,
    pub pending_count: usize,
}

/// Formats a minimal XEP-0357 wake-up notification IQ containing only
/// `message-count` (no plaintext message content).
pub fn format_push_notification(event: &PushEvent) -> Result<String, XmlError> {
    let count_str = event.pending_count.to_string();
    let mut w = XmlWriter::new();
    w.start_element("iq", &[("type", "set"), ("to", event.service_jid.as_str())])?;
    w.start_element("pubsub", &[("xmlns", "http://jabber.org/protocol/pubsub")])?;
    w.start_element("publish", &[("node", event.node.as_str())])?;
    w.start_element("item", &[])?;
    w.start_element("notification", &[("xmlns", NS_PUSH)])?;
    w.start_element("x", &[("xmlns", "jabber:x:data"), ("type", "submit")])?;
    w.start_element("field", &[("var", "FORM_TYPE"), ("type", "hidden")])?;
    w.start_element("value", &[])?;
    w.text("urn:xmpp:push:summary")?;
    w.end_element()?;
    w.end_element()?;
    w.start_element("field", &[("var", "message-count")])?;
    w.start_element("value", &[])?;
    w.text(&count_str)?;
    w.end_element()?; // value
    w.end_element()?; // field
    w.end_element()?; // x
    w.end_element()?; // notification
    w.end_element()?; // item
    w.end_element()?; // publish
    w.end_element()?; // pubsub
    w.end_element()?; // iq
    w.finish()
}

/// Registry + bounded async queue for XEP-0357 push notifications.
pub struct PushDispatcher {
    registrations: RwLock<HashMap<BareJid, PushRegistration>>,
    tx: mpsc::Sender<PushEvent>,
}

impl PushDispatcher {
    /// Creates a new dispatcher and returns its bounded receiver for an async worker.
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<PushEvent>) {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        (
            Self {
                registrations: RwLock::new(HashMap::new()),
                tx,
            },
            rx,
        )
    }

    /// Registers or updates push settings for `account`.
    pub fn enable(&self, account: BareJid, service_jid: BareJid, node: String) {
        self.registrations.write().insert(
            account,
            PushRegistration {
                service_jid,
                node,
                enabled: true,
            },
        );
    }

    /// Disables push notifications for `account`.
    pub fn disable(&self, account: &BareJid) {
        self.registrations.write().remove(account);
    }

    /// Non-blocking enqueue of a privacy-preserving wake-up notification.
    /// Returns `true` if queued, `false` if unregistered or queue full.
    pub fn enqueue_wake_up(&self, recipient: &BareJid, pending_count: usize) -> bool {
        let reg = {
            let map = self.registrations.read();
            map.get(recipient).cloned()
        };
        let Some(reg) = reg else {
            return false;
        };
        if !reg.enabled {
            return false;
        }
        let event = PushEvent {
            recipient: recipient.clone(),
            service_jid: reg.service_jid,
            node: reg.node,
            pending_count,
        };
        self.tx.try_send(event).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    #[test]
    fn push_notification_omits_plaintext_message_body() -> Result<(), String> {
        let (dispatcher, mut rx) = PushDispatcher::new(PUSH_QUEUE_CAPACITY);
        let bob = BareJid::parse("bob@example.com").must()?;
        let push_svc = BareJid::parse("push.example.com").must()?;
        dispatcher.enable(bob.clone(), push_svc.clone(), "node-123".to_string());

        let secret_body = "TOP_SECRET_OTP_987654";
        let _unused = secret_body;

        assert!(dispatcher.enqueue_wake_up(&bob, 3));
        let event = rx.try_recv().must()?;
        assert_eq!(event.recipient, bob);
        assert_eq!(event.service_jid, push_svc);
        assert_eq!(event.node, "node-123");
        assert_eq!(event.pending_count, 3);

        let xml = format_push_notification(&event).must()?;
        assert!(xml.contains("urn:xmpp:push:0"));
        assert!(xml.contains("message-count"));
        assert!(xml.contains("<value>3</value>"));
        assert!(!xml.contains(secret_body));
        Ok(())
    }

    #[test]
    fn disabled_or_full_queue_does_not_block() -> Result<(), String> {
        let (dispatcher, _rx) = PushDispatcher::new(1);
        let alice = BareJid::parse("alice@example.com").must()?;
        assert!(!dispatcher.enqueue_wake_up(&alice, 1));

        let push_svc = BareJid::parse("push.example.com").must()?;
        dispatcher.enable(alice.clone(), push_svc, "n1".to_string());
        assert!(dispatcher.enqueue_wake_up(&alice, 1));
        assert!(!dispatcher.enqueue_wake_up(&alice, 2)); // bounded queue full
        Ok(())
    }
}
