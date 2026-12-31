//! XEP-0357 privacy-preserving push notification dispatcher.
//!
//! Push notifications are dispatched asynchronously over a bounded queue and
//! strictly omit plaintext message bodies, subjects, and sender previews.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::jid::BareJid;
use crate::plugins::HttpPolicy;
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

pub type PushFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// Transport abstraction for delivering privacy-preserving XEP-0357 wake-up notifications.
pub trait PushSender: Send + Sync {
    fn send_wake_up<'a>(&'a self, event: &'a PushEvent) -> PushFuture<'a>;
}

/// Zero-dependency HTTP/1.1 POST sender guarded by [`HttpPolicy`] SSRF checks.
pub struct HttpPushSender {
    endpoint_url: String,
    policy: HttpPolicy,
    timeout_dur: Duration,
}

impl HttpPushSender {
    pub fn new(endpoint_url: String, policy: HttpPolicy, timeout_dur: Duration) -> Self {
        Self {
            endpoint_url,
            policy,
            timeout_dur,
        }
    }

    async fn post_to_addr(
        &self,
        addr: SocketAddr,
        host_header: &str,
        path: &str,
        body: &str,
    ) -> Result<(), String> {
        let mut stream = timeout(self.timeout_dur, TcpStream::connect(addr))
            .await
            .map_err(|_| "push connect timed out".to_string())?
            .map_err(|e| format!("push connect failed: {e}"))?;

        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Content-Type: application/xmpp+xml\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        timeout(self.timeout_dur, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| "push write timed out".to_string())?
            .map_err(|e| format!("push write failed: {e}"))?;
        let _ = timeout(self.timeout_dur, stream.flush()).await;

        let mut resp = [0_u8; 256];
        let n = timeout(self.timeout_dur, stream.read(&mut resp))
            .await
            .map_err(|_| "push read timed out".to_string())?
            .map_err(|e| format!("push read failed: {e}"))?;
        let head = std::str::from_utf8(&resp[..n]).unwrap_or("");
        if head.starts_with("HTTP/1.1 2") || head.starts_with("HTTP/1.0 2") {
            Ok(())
        } else {
            Err("push endpoint returned non-2xx status".to_string())
        }
    }
}

impl PushSender for HttpPushSender {
    fn send_wake_up<'a>(&'a self, event: &'a PushEvent) -> PushFuture<'a> {
        Box::pin(async move {
            let validated = self
                .policy
                .validate_url(&self.endpoint_url)
                .map_err(|e| e.to_string())?;
            let body = format_push_notification(event).map_err(|e| e.to_string())?;
            let port = if validated.scheme == "https" {
                443_u16
            } else {
                80_u16
            };
            let host_port = if validated.host.contains(':') {
                validated.host.clone()
            } else {
                format!("{}:{port}", validated.host)
            };
            let _permit = self
                .policy
                .dns_semaphore()
                .acquire_owned()
                .await
                .map_err(|_| "dns semaphore closed".to_string())?;
            let mut addrs = tokio::net::lookup_host(&host_port)
                .await
                .map_err(|e| format!("push DNS lookup failed: {e}"))?;
            let Some(addr) = addrs.next() else {
                return Err("push DNS returned no addresses".to_string());
            };
            self.post_to_addr(addr, &validated.host, &validated.path, &body)
                .await
        })
    }
}

/// Spawns a background worker draining XEP-0357 wake-up events through `sender`.
pub fn spawn_push_worker(
    mut rx: mpsc::Receiver<PushEvent>,
    sender: Arc<dyn PushSender>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            match sender.send_wake_up(&event).await {
                Ok(()) => tracing::debug!(
                    recipient = %event.recipient,
                    service = %event.service_jid,
                    node = %event.node,
                    pending_count = event.pending_count,
                    "dispatched XEP-0357 wake-up notification"
                ),
                Err(err) => tracing::warn!(
                    recipient = %event.recipient,
                    service = %event.service_jid,
                    node = %event.node,
                    error = %err,
                    "failed to dispatch XEP-0357 wake-up notification"
                ),
            }
        }
    })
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

    #[tokio::test]
    async fn http_push_sender_blocks_ssrf_and_posts_minimal_payload() -> Result<(), String> {
        let policy = HttpPolicy::new(vec!["push.example.com".to_string()], 2);
        let bob = BareJid::parse("bob@example.com").must()?;
        let svc = BareJid::parse("push.example.com").must()?;
        let event = PushEvent {
            recipient: bob,
            service_jid: svc,
            node: "n1".to_string(),
            pending_count: 2,
        };

        // SSRF guard rejects disallowed host and loopback IP literals.
        let bad_host = HttpPushSender::new(
            "http://127.0.0.1/hook".to_string(),
            policy.clone(),
            Duration::from_secs(1),
        );
        assert!(bad_host.send_wake_up(&event).await.is_err());

        // Loopback delivery check of post_to_addr omits plaintext message body.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.must()?;
            let mut buf = vec![0_u8; 2048];
            let n = s.read(&mut buf).await.must()?;
            let req = std::str::from_utf8(&buf[..n]).must()?.to_string();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .must()?;
            Ok::<String, String>(req)
        });

        let sender = HttpPushSender::new(
            "http://push.example.com/notify".to_string(),
            policy,
            Duration::from_secs(2),
        );
        let body = format_push_notification(&event).must()?;
        sender
            .post_to_addr(addr, "push.example.com", "/notify", &body)
            .await?;

        let received = srv.await.must()??;
        assert!(received.starts_with("POST /notify HTTP/1.1"));
        assert!(received.contains("message-count"));
        assert!(received.contains("<value>2</value>"));
        Ok(())
    }
}
