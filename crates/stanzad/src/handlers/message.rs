//! Core 1-on-1 Message routing, cluster forwarding fallback, MAM batching,
//! XEP-0280 carbons fan-out, and XEP-0357 offline push wake-up.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::handlers::{HandlerContext, SessionState, XmlElement, carbons};
use crate::jid::Jid;
use crate::store::{MamMessage, now_epoch_ms};

/// Generates a unique hex-encoded MAM archive ID per row so the
/// `stanza_id TEXT NOT NULL UNIQUE` constraint never collides between sender/recipient
/// copies or when clients omit/reuse stanza `id` attributes.
fn next_mam_stanza_id() -> String {
    let mut raw = [0_u8; 16];
    let _ = SystemRandom::new().fill(&mut raw);
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0F));
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}

/// Handles an incoming `<message>` stanza from a bound session.
///
/// Delivers locally via [`crate::router::Router`], forwards over mTLS via
/// [`crate::cluster::ClusterForwarder`] on local miss when configured, and
/// falls back to [`crate::store::Store::enqueue_offline`] + XEP-0357 wake-up.
pub async fn handle_message(
    ctx: &HandlerContext,
    state: &SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    let Some(to_raw) = stanza.attr("to") else {
        return Vec::new();
    };
    let Ok(target) = Jid::parse(to_raw) else {
        return Vec::new();
    };

    let Ok(xml) = stanza.to_xml_with_from_to(Some(state.full_jid.as_str()), Some(target.as_str()))
    else {
        return Vec::new();
    };

    let sender_bare = state.bare_jid();
    let target_bare = target.to_bare();

    // XEP-0045 MUC groupchat routing + room history persistence.
    if stanza.attr("type") == Some("groupchat")
        && let Some(ref muc) = ctx.services.muc
    {
        let body = stanza
            .child("body")
            .map(XmlElement::text)
            .unwrap_or_default();
        match muc
            .broadcast_groupchat(ctx.store.as_ref(), &target_bare, &sender_bare, &body)
            .await
        {
            Ok(deliveries) => {
                for delivery in deliveries {
                    let _ = ctx
                        .router
                        .send_to_bare(&delivery.recipient, delivery.stanza_xml);
                }
            }
            Err(err) => {
                tracing::debug!(room = %target_bare, sender = %sender_bare, error = %err, "MUC groupchat rejected");
            }
        }
        return Vec::new();
    }

    let now_ms = now_epoch_ms();
    let is_chat = stanza.attr("type").is_none_or(|t| t == "chat");

    // Archive 1-on-1 chat messages asynchronously via bounded MamBatcher when enabled.
    // Each copy gets a distinct random `stanza_id` to satisfy the SQL UNIQUE constraint.
    if is_chat && let Some(ref batcher) = ctx.services.mam_batcher {
        let out_id = next_mam_stanza_id();
        let _ = batcher.try_enqueue(MamMessage {
            id: 0,
            stanza_id: out_id,
            owner_jid: sender_bare.clone(),
            peer_jid: target_bare.clone(),
            direction: "out".to_string(),
            stanza_xml: xml.clone(),
            created_at_ms: now_ms,
        });
        if target_bare != sender_bare {
            let in_id = next_mam_stanza_id();
            let _ = batcher.try_enqueue(MamMessage {
                id: 0,
                stanza_id: in_id,
                owner_jid: target_bare.clone(),
                peer_jid: sender_bare.clone(),
                direction: "in".to_string(),
                stanza_xml: xml.clone(),
                created_at_ms: now_ms,
            });
        }
    }

    let (delivered, delivered_full) = ctx
        .router
        .route_or_forward(&target, xml.clone(), ctx.services.cluster.as_ref())
        .await;

    if is_chat {
        carbons::fanout_sent_carbon(ctx, &sender_bare, state.session_id, &xml);
        if let Some(ref full) = delivered_full {
            carbons::fanout_received_carbon(ctx, &target_bare, Some(full), &xml);
        }
    }

    if delivered == 0 {
        if let Err(err) = ctx
            .store
            .enqueue_offline(&target_bare, &sender_bare, xml, now_ms)
            .await
        {
            tracing::error!(
                error = %err,
                to = %target_bare,
                from = %sender_bare,
                "failed to enqueue offline message"
            );
        } else if let Some(ref push_disp) = ctx.services.push {
            let _ = push_disp.enqueue_wake_up(&target_bare, 1);
        }
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::mam::{DEFAULT_BATCH_SIZE, MamBatcher};
    use crate::handlers::{
        HandlerContext, NS_JABBER_CLIENT, RuntimeServices, SessionState, XmlNode,
    };
    use crate::jid::{BareJid, FullJid};
    use crate::router::Router;
    use crate::store::{MamQuery, MemoryStore, Store};
    use crate::test_support::Must;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn mam_copies_receive_distinct_non_empty_stanza_ids() -> Result<(), String> {
        let store = Arc::new(MemoryStore::new());
        let router = Arc::new(Router::new());
        let (batcher, handle) = MamBatcher::spawn(
            Arc::clone(&store) as Arc<dyn Store>,
            16,
            DEFAULT_BATCH_SIZE,
            Duration::from_millis(10),
        );
        let ctx = HandlerContext {
            domain: BareJid::parse("example.com").must()?,
            store: Arc::clone(&store) as Arc<dyn Store>,
            router,
            services: RuntimeServices {
                mam_batcher: Some(batcher),
                ..RuntimeServices::default()
            },
        };
        let alice = FullJid::parse("alice@example.com/a1").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let state = SessionState::new(alice.clone(), 1);
        let msg = XmlElement {
            namespace: NS_JABBER_CLIENT.to_string(),
            name: "message".to_string(),
            attrs: vec![
                ("to".to_string(), bob.as_str().to_string()),
                ("type".to_string(), "chat".to_string()),
                ("id".to_string(), "shared-id".to_string()),
            ],
            children: vec![XmlNode::Element(XmlElement {
                namespace: NS_JABBER_CLIENT.to_string(),
                name: "body".to_string(),
                attrs: vec![],
                children: vec![XmlNode::Text("hello".to_string())],
            })],
        };

        let _ = handle_message(&ctx, &state, &msg).await;
        drop(ctx);
        handle.await.must()?;

        let alice_page = store
            .query_mam(&MamQuery {
                owner_jid: alice.to_bare(),
                with: None,
                start_ms: None,
                end_ms: None,
                after_id: None,
                before_id: None,
                before_last: false,
                max: 10,
            })
            .await
            .must()?;
        let bob_page = store
            .query_mam(&MamQuery {
                owner_jid: bob,
                with: None,
                start_ms: None,
                end_ms: None,
                after_id: None,
                before_id: None,
                before_last: false,
                max: 10,
            })
            .await
            .must()?;

        assert_eq!(alice_page.messages.len(), 1);
        assert_eq!(bob_page.messages.len(), 1);
        let id_out = &alice_page.messages[0].stanza_id;
        let id_in = &bob_page.messages[0].stanza_id;
        assert!(!id_out.is_empty());
        assert!(!id_in.is_empty());
        assert_ne!(id_out, id_in);
        Ok(())
    }
}
