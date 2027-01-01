//! XEP-0280 Message Carbons multi-device synchronization.

use crate::handlers::{HandlerContext, SessionState, XmlElement, iq_error, iq_result_empty};
use crate::jid::{BareJid, FullJid};
use crate::xml::{XmlError, XmlReader, XmlWriter};
use rxml::Event;

pub const NS_CARBONS: &str = "urn:xmpp:carbons:2";
pub const NS_FORWARD: &str = "urn:xmpp:forward:0";

/// Validates via [`XmlReader`] that `xml` is exactly one well-formed root XML
/// element with no trailing siblings, closing-tag breakout, or non-whitespace
/// text outside the root element.
pub(crate) fn validate_single_root_element(xml: &str) -> Result<(), XmlError> {
    let mut reader = XmlReader::new();
    let events = reader.feed(xml.as_bytes(), true)?;
    let mut depth = 0_usize;
    let mut root_count = 0_usize;
    for ev in events {
        match ev {
            Event::StartElement(..) => {
                if depth == 0 {
                    root_count += 1;
                    if root_count > 1 {
                        return Err(XmlError::MalformedXml(
                            "expected single root XML element".to_string(),
                        ));
                    }
                }
                depth += 1;
            }
            Event::EndElement(..) => {
                if depth == 0 {
                    return Err(XmlError::MalformedXml("unexpected closing tag".to_string()));
                }
                depth -= 1;
            }
            Event::Text(_, text) if depth == 0 && !text.trim().is_empty() => {
                return Err(XmlError::MalformedXml(
                    "unexpected text outside root XML element".to_string(),
                ));
            }
            _ => {}
        }
    }
    if root_count != 1 || depth != 0 {
        return Err(XmlError::MalformedXml(
            "expected exactly one closed root XML element".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarbonDirection {
    Sent,
    Received,
}

impl CarbonDirection {
    fn tag(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Received => "received",
        }
    }
}

/// Ensures a forwarded `<message ...>` stanza declares `xmlns="jabber:client"`
/// on its opening tag (required inside `<forwarded xmlns="urn:xmpp:forward:0">`
/// for both XEP-0280 Carbons and XEP-0313 MAM).
pub(crate) fn ensure_jabber_client_xmlns(stanza_xml: &str) -> String {
    let trimmed = stanza_xml.trim_start();
    if !trimmed.starts_with("<message") {
        return stanza_xml.to_string();
    }
    let Some(gt_rel) = trimmed.find('>') else {
        return stanza_xml.to_string();
    };
    let open_tag = &trimmed[..gt_rel];
    if open_tag.contains("xmlns=") {
        return stanza_xml.to_string();
    }
    let leading_ws = stanza_xml.len() - trimmed.len();
    let insert_at = leading_ws + "<message".len();
    let mut out = String::with_capacity(stanza_xml.len() + 22);
    out.push_str(&stanza_xml[..insert_at]);
    out.push_str(" xmlns=\"jabber:client\"");
    out.push_str(&stanza_xml[insert_at..]);
    out
}

/// Wraps a serialized message stanza in a XEP-0280 `<sent/>` or `<received/>` carbon.
pub fn wrap_carbon(
    direction: CarbonDirection,
    from_bare: &str,
    to_bare: &str,
    inner_stanza_xml: &str,
) -> Result<String, XmlError> {
    validate_single_root_element(inner_stanza_xml)?;
    let inner_with_ns = ensure_jabber_client_xmlns(inner_stanza_xml);
    let mut w = XmlWriter::new();
    w.start_element(
        "message",
        &[("from", from_bare), ("to", to_bare), ("type", "chat")],
    )?;
    w.start_element(direction.tag(), &[("xmlns", NS_CARBONS)])?;
    w.start_element("forwarded", &[("xmlns", NS_FORWARD)])?;
    let mut out = w.as_str().to_string();
    out.push_str(&inner_with_ns);
    out.push_str("</forwarded></");
    out.push_str(direction.tag());
    out.push_str("></message>");
    Ok(out)
}

/// Handles `<iq type='set'><enable|disable xmlns='urn:xmpp:carbons:2'/></iq>`.
pub fn handle_carbons_iq(
    ctx: &HandlerContext,
    state: &SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    let id = stanza.attr("id");
    let to_str = state.full_jid.as_str();
    let domain_str = ctx.domain.as_str();

    if stanza.child_ns("enable", NS_CARBONS).is_some() {
        ctx.router
            .set_carbons_enabled(&state.bare_jid(), state.session_id, true);
        return iq_result_empty(id, Some(domain_str), Some(to_str))
            .ok()
            .into_iter()
            .collect();
    }
    if stanza.child_ns("disable", NS_CARBONS).is_some() {
        ctx.router
            .set_carbons_enabled(&state.bare_jid(), state.session_id, false);
        return iq_result_empty(id, Some(domain_str), Some(to_str))
            .ok()
            .into_iter()
            .collect();
    }

    iq_error(id, Some(domain_str), Some(to_str), "modify", "bad-request")
        .ok()
        .into_iter()
        .collect()
}

/// Sends `<sent>` carbon copies to the sender's other carbon-enabled sessions.
pub fn fanout_sent_carbon(
    ctx: &HandlerContext,
    sender_bare: &BareJid,
    sender_session_id: u64,
    stanza_xml: &str,
) {
    let targets = ctx
        .router
        .carbon_sessions_except(sender_bare, Some(sender_session_id), None);
    for target in targets {
        if let Ok(carbon) = wrap_carbon(
            CarbonDirection::Sent,
            sender_bare.as_str(),
            target.as_str(),
            stanza_xml,
        ) {
            let _ = ctx.router.send_to_full(&target, carbon);
        }
    }
}

/// Sends `<received>` carbon copies to the recipient's other carbon-enabled sessions,
/// excluding `delivered_full` so the originally addressed device never gets a duplicate.
pub fn fanout_received_carbon(
    ctx: &HandlerContext,
    recipient_bare: &BareJid,
    delivered_full: Option<&FullJid>,
    stanza_xml: &str,
) {
    let targets = ctx
        .router
        .carbon_sessions_except(recipient_bare, None, delivered_full);
    for target in targets {
        if let Ok(carbon) = wrap_carbon(
            CarbonDirection::Received,
            recipient_bare.as_str(),
            target.as_str(),
            stanza_xml,
        ) {
            let _ = ctx.router.send_to_full(&target, carbon);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::handlers::message::handle_message;
    use crate::handlers::{NS_JABBER_CLIENT, XmlNode};
    use crate::router::{OutboundFrame, Router};
    use crate::store::MemoryStore;
    use crate::test_support::Must;

    #[tokio::test]
    async fn second_device_receives_sent_and_received_carbons_without_duplicate()
    -> Result<(), String> {
        let router = Arc::new(Router::new());
        let store = Arc::new(MemoryStore::new());
        let domain = BareJid::parse("example.com").must()?;
        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;

        let alice_phone = alice.with_resource("phone").must()?;
        let alice_laptop = alice.with_resource("laptop").must()?;
        let bob_phone = bob.with_resource("phone").must()?;
        let bob_laptop = bob.with_resource("laptop").must()?;

        let (a_phone_h, mut a_phone_rx) = router.register(alice_phone.clone());
        let (a_laptop_h, mut a_laptop_rx) = router.register(alice_laptop.clone());
        let (b_phone_h, mut b_phone_rx) = router.register(bob_phone.clone());
        let (b_laptop_h, mut b_laptop_rx) = router.register(bob_laptop.clone());

        for (bare, sid) in [
            (&alice, a_phone_h.id()),
            (&alice, a_laptop_h.id()),
            (&bob, b_phone_h.id()),
            (&bob, b_laptop_h.id()),
        ] {
            router.set_carbons_enabled(bare, sid, true);
        }

        let ctx = HandlerContext::new(domain, store, router);
        let mut state = SessionState::new(alice_phone, a_phone_h.id());
        state.initial_presence_sent = true;
        let msg = XmlElement {
            namespace: NS_JABBER_CLIENT.to_string(),
            name: "message".to_string(),
            attrs: vec![
                ("to".to_string(), bob_phone.as_str().to_string()),
                ("type".to_string(), "chat".to_string()),
            ],
            children: vec![XmlNode::Element(XmlElement {
                namespace: NS_JABBER_CLIENT.to_string(),
                name: "body".to_string(),
                attrs: vec![],
                children: vec![XmlNode::Text("hello".to_string())],
            })],
        };

        let replies = handle_message(&ctx, &state, &msg).await;
        assert!(replies.is_empty());

        // Sending device does NOT receive a duplicate carbon.
        assert!(a_phone_rx.try_recv().is_err());

        // Sender's second device receives <sent> carbon.
        let OutboundFrame::Stanza(sent_xml) = a_laptop_rx.try_recv().must()? else {
            return Err("expected stanza frame on alice/laptop".to_string());
        };
        assert!(sent_xml.contains("<sent"));
        assert!(sent_xml.contains("hello"));

        // Recipient's addressed device receives direct message once (no carbon dup).
        let OutboundFrame::Stanza(direct_xml) = b_phone_rx.try_recv().must()? else {
            return Err("expected stanza frame on bob/phone".to_string());
        };
        assert!(!direct_xml.contains("<received"));
        assert!(direct_xml.contains("hello"));
        assert!(b_phone_rx.try_recv().is_err());

        // Recipient's second device receives <received> carbon.
        let OutboundFrame::Stanza(recv_xml) = b_laptop_rx.try_recv().must()? else {
            return Err("expected stanza frame on bob/laptop".to_string());
        };
        assert!(recv_xml.contains("<received"));
        assert!(recv_xml.contains("hello"));

        Ok(())
    }

    #[test]
    fn wrap_carbon_rejects_closing_tag_injection() {
        let evil = "<message/> </forwarded></sent></message><iq type='set'/>";
        assert!(
            wrap_carbon(
                CarbonDirection::Sent,
                "alice@example.com",
                "alice@example.com/laptop",
                evil,
            )
            .is_err()
        );
    }
}
