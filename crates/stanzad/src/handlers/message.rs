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
        match muc
            .broadcast_groupchat(
                ctx.store.as_ref(),
                &target_bare,
                &sender_bare,
                stanza,
                ctx.services.muc_history_max_per_room,
            )
            .await
        {
            Ok(deliveries) => {
                for delivery in deliveries {
                    let _ = ctx
                        .router
                        .send_to_bare(&delivery.recipient, delivery.stanza_xml);
                }
            }
            Err(crate::handlers::muc::MucError::Forbidden) => {
                let mut w = crate::xml::XmlWriter::new();
                let mut attrs = vec![
                    ("type", "error"),
                    ("from", target_bare.as_str()),
                    ("to", state.full_jid.as_str()),
                ];
                if let Some(id) = stanza.attr("id") {
                    attrs.push(("id", id));
                }
                let built = (|| {
                    w.start_element("message", &attrs)?;
                    w.start_element("error", &[("type", "auth")])?;
                    w.empty_element(
                        "forbidden",
                        &[("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas")],
                    )?;
                    w.end_element()?;
                    w.end_element()?;
                    w.finish()
                })();
                return built.ok().into_iter().collect();
            }
            Err(err) => {
                tracing::debug!(room = %target_bare, sender = %sender_bare, error = %err, "MUC groupchat rejected");
            }
        }
        return Vec::new();
    }

    let now_ms = now_epoch_ms();
    let receive_seq = crate::store::next_receive_seq();
    let is_chat = stanza.attr("type").is_none_or(|t| t == "chat");
    let storage_policy =
        crate::handlers::sm::classify_message_storage(stanza, ctx.muc_domain.as_deref());

    // Archive sender's own `"out"` copy when permitted by shared storage policy.
    // Recipient's `"in"` copy is archived ONLY after delivery or offline enqueue
    // succeeds so rejected messages never appear in the recipient's MAM archive.
    if is_chat
        && storage_policy.mam_archive
        && let Some(ref batcher) = ctx.services.mam_batcher
    {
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
    }

    let mut hibernated_only = false;
    let (delivered, delivered_full) = if ctx.router.sm_registry().is_some() {
        match ctx.router.send_message_or_pending(
            &target,
            &sender_bare,
            xml.clone(),
            now_ms,
            receive_seq,
        ) {
            crate::router::DeliveryOutcome::Live { count, eviction } => {
                crate::handlers::sm::dispatch_or_persist_eviction(ctx, eviction).await;
                let df = match &target {
                    Jid::Full(full) if count == 1 => Some(full.clone()),
                    _ => None,
                };
                (count, df)
            }
            crate::router::DeliveryOutcome::HibernatedOnly { eviction } => {
                crate::handlers::sm::dispatch_or_persist_eviction(ctx, eviction).await;
                hibernated_only = true;
                (0, None)
            }
            crate::router::DeliveryOutcome::Offline { eviction } => {
                crate::handlers::sm::dispatch_or_persist_eviction(ctx, eviction).await;
                if let Some(ref forwarder) = ctx.services.cluster {
                    let remote = forwarder.forward(&target_bare, &xml).await;
                    (remote, None)
                } else {
                    (0, None)
                }
            }
        }
    } else {
        ctx.router
            .route_or_forward(&target, xml.clone(), ctx.services.cluster.as_ref())
            .await
    };

    if is_chat {
        carbons::fanout_sent_carbon(ctx, &sender_bare, state.session_id, &xml);
        if let Some(ref full) = delivered_full {
            carbons::fanout_received_carbon(ctx, &target_bare, Some(full), &xml);
        }
    }

    let allow_offline = storage_policy.offline != crate::handlers::sm::OfflinePolicy::Drop;
    let allow_push = storage_policy.offline == crate::handlers::sm::OfflinePolicy::StoreAndPush;
    // Receipts, chat markers, and error stanzas must never receive bounce errors.
    let allow_bounce_error = stanza.attr("type") != Some("error")
        && storage_policy.offline == crate::handlers::sm::OfflinePolicy::StoreAndPush;

    let mut recipient_accepted = delivered > 0 || hibernated_only;
    let mut error_replies = Vec::new();

    if hibernated_only {
        // Message is already buffered in the hibernated session's `pending` queue;
        // do NOT duplicate into offline DB; trigger wake-up push only when policy allows.
        if allow_push && let Some(ref push_disp) = ctx.services.push {
            let _ = push_disp.enqueue_wake_up(&target_bare, 1);
        }
    } else if delivered == 0 && allow_offline {
        // 1. Reject non-local domains when no S2S/cluster route delivered the stanza.
        if !target_bare
            .domainpart()
            .eq_ignore_ascii_case(ctx.domain.as_str())
        {
            if allow_bounce_error
                && let Ok(err_xml) = build_message_error(
                    stanza.attr("id"),
                    target.as_str(),
                    state.full_jid.as_str(),
                    "cancel",
                    "remote-server-not-found",
                )
            {
                error_replies.push(err_xml);
            }
        } else {
            // Increment per-account pending_persists and re-check Router so a concurrent
            // <resume> / fresh bind either sees this in-flight write in
            // load_offline_for_resume or receives the message directly here.
            let _persist_guard =
                crate::router::PersistGuard::for_account(&ctx.router, target_bare.clone());
            let recheck_delivered = if ctx.router.sm_registry().is_some() {
                match ctx.router.send_message_or_pending(
                    &target,
                    &sender_bare,
                    xml.clone(),
                    now_ms,
                    receive_seq,
                ) {
                    crate::router::DeliveryOutcome::Live { count, eviction } => {
                        crate::handlers::sm::dispatch_or_persist_eviction(ctx, eviction).await;
                        count
                    }
                    crate::router::DeliveryOutcome::HibernatedOnly { eviction } => {
                        crate::handlers::sm::dispatch_or_persist_eviction(ctx, eviction).await;
                        if allow_push && let Some(ref push_disp) = ctx.services.push {
                            let _ = push_disp.enqueue_wake_up(&target_bare, 1);
                        }
                        1
                    }
                    crate::router::DeliveryOutcome::Offline { eviction } => {
                        crate::handlers::sm::dispatch_or_persist_eviction(ctx, eviction).await;
                        0
                    }
                }
            } else {
                ctx.router.send_to_bare(&target_bare, xml.clone())
            };

            if recheck_delivered > 0 {
                recipient_accepted = true;
            } else {
                // 2. Verify recipient is an existing local account (only on offline path).
                enum OfflineCheck {
                    Ready,
                    Rejected,
                    BackendError,
                }
                let check = match ctx.store.get_account(&target_bare).await {
                    Ok(None) => OfflineCheck::Rejected,
                    Ok(Some(_)) => {
                        // 3. Enforce per-account offline quota (new inbound only; SM/drain bypasses).
                        if ctx.services.offline_max_per_user > 0 {
                            match ctx.store.count_offline(&target_bare).await {
                                Ok(c) if c < ctx.services.offline_max_per_user => {
                                    OfflineCheck::Ready
                                }
                                Ok(_) => OfflineCheck::Rejected,
                                Err(err) => {
                                    tracing::error!(
                                        error = %err,
                                        to = %target_bare,
                                        from = %sender_bare,
                                        "failed to count offline messages"
                                    );
                                    OfflineCheck::BackendError
                                }
                            }
                        } else {
                            OfflineCheck::Ready
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            to = %target_bare,
                            from = %sender_bare,
                            "failed to look up recipient account"
                        );
                        OfflineCheck::BackendError
                    }
                };

                match check {
                    OfflineCheck::Rejected => {
                        // Use the exact same `cancel` + `service-unavailable` for both
                        // nonexistent local accounts and full offline queues so existence
                        // cannot be enumerated.
                        if allow_bounce_error
                            && let Ok(err_xml) = build_message_error(
                                stanza.attr("id"),
                                target.as_str(),
                                state.full_jid.as_str(),
                                "cancel",
                                "service-unavailable",
                            )
                        {
                            error_replies.push(err_xml);
                        }
                    }
                    OfflineCheck::BackendError => {
                        if allow_bounce_error
                            && let Ok(err_xml) = build_message_error(
                                stanza.attr("id"),
                                target.as_str(),
                                state.full_jid.as_str(),
                                "wait",
                                "internal-server-error",
                            )
                        {
                            error_replies.push(err_xml);
                        }
                    }
                    OfflineCheck::Ready => {
                        if let Err(err) = ctx
                            .store
                            .enqueue_offline_with_seq(
                                &target_bare,
                                &sender_bare,
                                xml.clone(),
                                now_ms,
                                receive_seq,
                            )
                            .await
                        {
                            tracing::error!(
                                error = %err,
                                to = %target_bare,
                                from = %sender_bare,
                                "failed to enqueue offline message"
                            );
                            if allow_bounce_error
                                && let Ok(err_xml) = build_message_error(
                                    stanza.attr("id"),
                                    target.as_str(),
                                    state.full_jid.as_str(),
                                    "wait",
                                    "internal-server-error",
                                )
                            {
                                error_replies.push(err_xml);
                            }
                        } else {
                            recipient_accepted = true;
                            if allow_push && let Some(ref push_disp) = ctx.services.push {
                                let _ = push_disp.enqueue_wake_up(&target_bare, 1);
                            }
                        }
                    }
                }
            }
        }
    }

    // Archive recipient's `"in"` MAM copy strictly after acceptance.
    if recipient_accepted
        && is_chat
        && storage_policy.mam_archive
        && target_bare != sender_bare
        && let Some(ref batcher) = ctx.services.mam_batcher
    {
        let in_id = next_mam_stanza_id();
        let _ = batcher.try_enqueue(MamMessage {
            id: 0,
            stanza_id: in_id,
            owner_jid: target_bare,
            peer_jid: sender_bare,
            direction: "in".to_string(),
            stanza_xml: xml,
            created_at_ms: now_ms,
        });
    }

    error_replies
}

fn build_message_error(
    id: Option<&str>,
    from: &str,
    to: &str,
    err_type: &str,
    condition: &str,
) -> Result<String, crate::xml::XmlError> {
    let mut attrs = vec![("type", "error"), ("from", from), ("to", to)];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    let mut w = crate::xml::XmlWriter::new();
    w.start_element("message", &attrs)?;
    w.start_element("error", &[("type", err_type)])?;
    w.empty_element(
        condition,
        &[("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas")],
    )?;
    w.end_element()?;
    w.end_element()?;
    w.finish()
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
            write_timeout: crate::handlers::DEFAULT_WRITE_TIMEOUT,
            muc_domain: None,
        };
        let alice = FullJid::parse("alice@example.com/a1").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let cred = crate::sasl::derive_credential(b"pass", b"0123456789abcdef", 4096).must()?;
        store.create_account(&bob, cred, 1).await.must()?;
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
                after_stanza_id: None,
                before_stanza_id: None,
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
                after_stanza_id: None,
                before_stanza_id: None,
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
