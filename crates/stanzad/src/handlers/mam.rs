//! XEP-0313 Message Archive Management (MAM) with RSM pagination and batched writes.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::handlers::carbons::{NS_FORWARD, validate_single_root_element};
use crate::handlers::{HandlerContext, SessionState, XmlElement, iq_error, iq_result_empty};
use crate::jid::BareJid;
use crate::store::{MamMessage, MamQuery, Store};
use crate::xml::{XmlError, XmlWriter};

pub const NS_MAM: &str = "urn:xmpp:mam:2";
pub const NS_RSM: &str = "http://jabber.org/protocol/rsm";
pub const NS_DATA: &str = "jabber:x:data";
pub const NS_DELAY: &str = "urn:xmpp:delay";

pub const DEFAULT_MAM_MAX: usize = 50;
pub const MAX_MAM_PAGE_SIZE: usize = 200;
pub const DEFAULT_BATCH_SIZE: usize = 64;
pub const DEFAULT_BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(50);
pub const DEFAULT_BATCH_QUEUE_CAP: usize = 4096;

/// Bounded group-commit writer that batches MAM inserts into `Store::append_mam_batch`.
#[derive(Clone)]
pub struct MamBatcher {
    tx: mpsc::Sender<MamMessage>,
}

impl MamBatcher {
    /// Spawns a background group-commit task draining up to `max_batch` messages
    /// or flushing every `flush_interval`.
    pub fn spawn(
        store: Arc<dyn Store>,
        queue_cap: usize,
        max_batch: usize,
        flush_interval: Duration,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::channel::<MamMessage>(queue_cap);
        let handle = tokio::spawn(async move {
            let mut buf: Vec<MamMessage> = Vec::with_capacity(max_batch);
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    maybe_msg = rx.recv() => {
                        match maybe_msg {
                            Some(msg) => {
                                buf.push(msg);
                                if buf.len() >= max_batch {
                                    flush_batch(&store, &mut buf).await;
                                }
                            }
                            None => {
                                if !buf.is_empty() {
                                    flush_batch(&store, &mut buf).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buf.is_empty() {
                            flush_batch(&store, &mut buf).await;
                        }
                    }
                }
            }
        });
        (Self { tx }, handle)
    }

    /// Non-blocking enqueue into the bounded MAM batch queue.
    pub fn try_enqueue(&self, msg: MamMessage) -> bool {
        self.tx.try_send(msg).is_ok()
    }
}

async fn flush_batch(store: &Arc<dyn Store>, buf: &mut Vec<MamMessage>) {
    let batch = std::mem::take(buf);
    if let Err(err) = store.append_mam_batch(batch).await {
        tracing::error!(error = %err, "failed to flush MAM batch");
    }
}

/// Parses a XEP-0313 `<query xmlns='urn:xmpp:mam:2'>` element into `(queryid, MamQuery)`.
pub fn parse_mam_query(
    owner: BareJid,
    query_el: &XmlElement,
) -> Result<(Option<String>, MamQuery), &'static str> {
    let queryid = query_el.attr("queryid").map(str::to_owned);
    let mut with: Option<BareJid> = None;
    let mut start_ms: Option<i64> = None;
    let mut end_ms: Option<i64> = None;

    if let Some(form) = query_el.child_ns("x", NS_DATA) {
        for field in form.children_by_name("field") {
            let Some(var) = field.attr("var") else {
                continue;
            };
            let Some(val_el) = field.child("value") else {
                continue;
            };
            let val = val_el.text();
            if val.is_empty() {
                continue;
            }
            match var {
                "with" => {
                    with = Some(BareJid::parse(&val).map_err(|_| "invalid 'with' JID")?);
                }
                "start" => {
                    start_ms = Some(val.parse::<i64>().map_err(|_| "invalid 'start' epoch ms")?);
                }
                "end" => {
                    end_ms = Some(val.parse::<i64>().map_err(|_| "invalid 'end' epoch ms")?);
                }
                _ => {}
            }
        }
    }

    let mut after_id: Option<i64> = None;
    let mut before_id: Option<i64> = None;
    let mut before_last = false;
    let mut max = DEFAULT_MAM_MAX;

    if let Some(rsm) = query_el.child_ns("set", NS_RSM) {
        if let Some(max_el) = rsm.child("max") {
            let parsed = max_el
                .text()
                .parse::<usize>()
                .map_err(|_| "invalid RSM max")?;
            max = parsed.min(MAX_MAM_PAGE_SIZE);
        }
        if let Some(after_el) = rsm.child("after") {
            let text = after_el.text();
            if !text.is_empty() {
                after_id = Some(
                    text.parse::<i64>()
                        .map_err(|_| "invalid RSM after cursor")?,
                );
            }
        }
        if let Some(before_el) = rsm.child("before") {
            let text = before_el.text();
            if text.is_empty() {
                before_last = true;
            } else {
                before_id = Some(
                    text.parse::<i64>()
                        .map_err(|_| "invalid RSM before cursor")?,
                );
            }
        }
    }

    Ok((
        queryid,
        MamQuery {
            owner_jid: owner,
            with,
            start_ms,
            end_ms,
            after_id,
            before_id,
            before_last,
            max,
        },
    ))
}

/// Handles `<iq type='set'><query xmlns='urn:xmpp:mam:2'>...</query></iq>`.
pub async fn handle_mam_iq(
    ctx: &HandlerContext,
    state: &SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    let id = stanza.attr("id");
    let to_str = state.full_jid.as_str();
    let domain_str = ctx.domain.as_str();
    let owner = state.bare_jid();

    let Some(query_el) = stanza.child_ns("query", NS_MAM) else {
        return iq_error(id, Some(domain_str), Some(to_str), "modify", "bad-request")
            .ok()
            .into_iter()
            .collect();
    };

    let (queryid, query) = match parse_mam_query(owner, query_el) {
        Ok(parsed) => parsed,
        Err(_) => {
            return iq_error(id, Some(domain_str), Some(to_str), "modify", "bad-request")
                .ok()
                .into_iter()
                .collect();
        }
    };

    let page = match ctx.store.query_mam(&query).await {
        Ok(page) => page,
        Err(err) => {
            tracing::error!(error = %err, "MAM query failed");
            return iq_error(
                id,
                Some(domain_str),
                Some(to_str),
                "wait",
                "internal-server-error",
            )
            .ok()
            .into_iter()
            .collect();
        }
    };

    let mut out = Vec::with_capacity(page.messages.len() + 1);
    for msg in &page.messages {
        if let Ok(result_xml) = format_mam_result(to_str, queryid.as_deref(), msg) {
            out.push(result_xml);
        }
    }

    match format_mam_fin(id, domain_str, to_str, &page) {
        Ok(fin) => out.push(fin),
        Err(_) => {
            if let Ok(fallback) = iq_result_empty(id, Some(domain_str), Some(to_str)) {
                out.push(fallback);
            }
        }
    }
    out
}

fn format_mam_result(
    to: &str,
    queryid: Option<&str>,
    msg: &MamMessage,
) -> Result<String, XmlError> {
    validate_single_root_element(&msg.stanza_xml)?;
    let mut w = XmlWriter::new();
    w.start_element("message", &[("to", to)])?;
    let mut result_attrs: Vec<(&str, &str)> =
        vec![("xmlns", NS_MAM), ("id", msg.stanza_id.as_str())];
    if let Some(qid) = queryid {
        result_attrs.push(("queryid", qid));
    }
    w.start_element("result", &result_attrs)?;
    w.start_element("forwarded", &[("xmlns", NS_FORWARD)])?;
    let ts_str = msg.created_at_ms.to_string();
    w.empty_element("delay", &[("xmlns", NS_DELAY), ("stamp", &ts_str)])?;
    let mut out = w.as_str().to_string();
    out.push_str(&msg.stanza_xml);
    out.push_str("</forwarded></result></message>");
    Ok(out)
}

fn format_mam_fin(
    id: Option<&str>,
    from: &str,
    to: &str,
    page: &crate::store::MamPage,
) -> Result<String, XmlError> {
    let mut attrs: Vec<(&str, &str)> = vec![("type", "result"), ("from", from), ("to", to)];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    let complete_str = if page.complete { "true" } else { "false" };
    let mut w = XmlWriter::new();
    w.start_element("iq", &attrs)?;
    w.start_element("fin", &[("xmlns", NS_MAM), ("complete", complete_str)])?;
    w.start_element("set", &[("xmlns", NS_RSM)])?;
    if let Some(first) = page.first_id {
        w.start_element("first", &[])?;
        w.text(&first.to_string())?;
        w.end_element()?;
    }
    if let Some(last) = page.last_id {
        w.start_element("last", &[])?;
        w.text(&last.to_string())?;
        w.end_element()?;
    }
    w.start_element("count", &[])?;
    w.text(&page.count.to_string())?;
    w.end_element()?;
    w.end_element()?;
    w.end_element()?;
    w.end_element()?;
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::Router;
    use crate::store::MemoryStore;
    use crate::test_support::Must;

    #[tokio::test]
    async fn mam_batcher_commits_and_query_paginates() -> Result<(), String> {
        let store = Arc::new(MemoryStore::new());
        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;

        let (batcher, handle) = MamBatcher::spawn(store.clone(), 64, 2, Duration::from_millis(20));
        for i in 1..=5_i64 {
            assert!(batcher.try_enqueue(MamMessage {
                id: 0,
                stanza_id: format!("s-{i}"),
                owner_jid: alice.clone(),
                peer_jid: bob.clone(),
                direction: "in".to_string(),
                stanza_xml: format!("<message><body>hi-{i}</body></message>"),
                created_at_ms: 1_000 * i,
            }));
        }
        drop(batcher);
        handle.await.must()?;

        let ctx = HandlerContext {
            domain: BareJid::parse("example.com").must()?,
            store,
            router: Arc::new(Router::new()),
        };
        let state = SessionState {
            full_jid: alice.with_resource("laptop").must()?,
            session_id: 1,
            initial_presence_sent: true,
        };

        let query_xml = XmlElement {
            namespace: "jabber:client".to_string(),
            name: "iq".to_string(),
            attrs: vec![
                ("type".to_string(), "set".to_string()),
                ("id".to_string(), "q1".to_string()),
            ],
            children: vec![crate::handlers::XmlNode::Element(XmlElement {
                namespace: NS_MAM.to_string(),
                name: "query".to_string(),
                attrs: vec![("queryid".to_string(), "qid-1".to_string())],
                children: vec![
                    crate::handlers::XmlNode::Element(XmlElement {
                        namespace: NS_DATA.to_string(),
                        name: "x".to_string(),
                        attrs: vec![],
                        children: vec![crate::handlers::XmlNode::Element(XmlElement {
                            namespace: NS_DATA.to_string(),
                            name: "field".to_string(),
                            attrs: vec![("var".to_string(), "with".to_string())],
                            children: vec![crate::handlers::XmlNode::Element(XmlElement {
                                namespace: NS_DATA.to_string(),
                                name: "value".to_string(),
                                attrs: vec![],
                                children: vec![crate::handlers::XmlNode::Text(
                                    "bob@example.com".to_string(),
                                )],
                            })],
                        })],
                    }),
                    crate::handlers::XmlNode::Element(XmlElement {
                        namespace: NS_RSM.to_string(),
                        name: "set".to_string(),
                        attrs: vec![],
                        children: vec![crate::handlers::XmlNode::Element(XmlElement {
                            namespace: NS_RSM.to_string(),
                            name: "max".to_string(),
                            attrs: vec![],
                            children: vec![crate::handlers::XmlNode::Text("2".to_string())],
                        })],
                    }),
                ],
            })],
        };

        let replies = handle_mam_iq(&ctx, &state, &query_xml).await;
        assert_eq!(replies.len(), 3); // 2 results + 1 fin
        assert!(replies[0].contains("hi-1"));
        assert!(replies[1].contains("hi-2"));
        assert!(replies[2].contains("complete=\"false\""));
        assert!(replies[2].contains("<count>5</count>"));
        Ok(())
    }

    #[test]
    fn format_mam_result_rejects_closing_tag_injection() -> Result<(), String> {
        let msg = MamMessage {
            id: 1,
            stanza_id: "bad-1".to_string(),
            owner_jid: BareJid::parse("alice@example.com").must()?,
            peer_jid: BareJid::parse("bob@example.com").must()?,
            direction: "in".to_string(),
            stanza_xml: "<message/></forwarded></result></message><iq type='set'/>".to_string(),
            created_at_ms: 1_000,
        };
        assert!(format_mam_result("alice@example.com/phone", Some("q1"), &msg).is_err());
        Ok(())
    }
}
