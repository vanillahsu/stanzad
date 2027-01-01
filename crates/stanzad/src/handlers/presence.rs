//! Core Presence handler: initial presence broadcast, unavailable broadcast,
//! basic `subscribe` / `subscribed` / `unsubscribe`, and offline message catch-up.

use crate::handlers::iq::push_roster_item;
use crate::handlers::{HandlerContext, SessionState, XmlElement};
use crate::jid::BareJid;
use crate::store::{RosterItem, RosterSubscription, now_epoch_ms};
use crate::xml::XmlWriter;

/// Handles an incoming `<presence>` stanza from a bound session.
pub async fn handle_presence(
    ctx: &HandlerContext,
    state: &mut SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    let ptype = stanza.attr("type");

    // XEP-0045 MUC room join/leave when `to` is a full JID targeting a known room.
    if let (Some(muc), Some(to_raw)) = (ctx.services.muc.as_ref(), stanza.attr("to"))
        && let Ok(target_full) = crate::jid::FullJid::parse(to_raw)
    {
        let room_jid = target_full.to_bare();
        let nick = target_full.resourcepart();
        let sender_bare = state.bare_jid();
        if matches!(ctx.store.get_muc_room(&room_jid).await, Ok(Some(_))) {
            return match ptype {
                None => match muc
                    .join_room(ctx.store.as_ref(), &room_jid, &sender_bare, nick)
                    .await
                {
                    Ok(outcome) => {
                        let mut out = Vec::with_capacity(outcome.history_xml.len() + 1);
                        out.extend(outcome.history_xml);
                        if let Ok(echo) = build_simple_presence(
                            outcome.occupant_jid.as_str(),
                            state.full_jid.as_str(),
                            None,
                        ) {
                            out.push(echo);
                        }
                        out
                    }
                    Err(crate::handlers::muc::MucError::Forbidden) => {
                        crate::handlers::muc::MucManager::format_forbidden_error(
                            &room_jid,
                            nick,
                            &sender_bare,
                        )
                        .ok()
                        .into_iter()
                        .collect()
                    }
                    Err(crate::handlers::muc::MucError::Conflict) => {
                        crate::handlers::muc::MucManager::format_conflict_error(
                            &room_jid,
                            nick,
                            &sender_bare,
                        )
                        .ok()
                        .into_iter()
                        .collect()
                    }
                    Err(_) => Vec::new(),
                },
                Some("unavailable") => {
                    muc.leave_room(&room_jid, nick, &sender_bare);
                    Vec::new()
                }
                _ => Vec::new(),
            };
        }
    }

    match ptype {
        None => handle_available(ctx, state, stanza).await,
        Some("unavailable") => {
            broadcast_to_subscribers(ctx, state, stanza).await;
            Vec::new()
        }
        Some("subscribe") => {
            handle_subscribe(ctx, state, stanza).await;
            Vec::new()
        }
        Some("subscribed") => {
            handle_subscribed(ctx, state, stanza).await;
            Vec::new()
        }
        Some("unsubscribe") => {
            handle_unsubscribe(ctx, state, stanza).await;
            Vec::new()
        }
        Some("unsubscribed") => {
            handle_unsubscribed(ctx, state, stanza).await;
            Vec::new()
        }
        Some(_) => Vec::new(),
    }
}

async fn handle_available(
    ctx: &HandlerContext,
    state: &mut SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    let mut replies = Vec::new();
    let sender_bare = state.bare_jid();

    // Broadcast sender's presence to contacts with From/Both and sender's other sessions.
    broadcast_to_subscribers(ctx, state, stanza).await;

    if !state.initial_presence_sent {
        state.initial_presence_sent = true;
        ctx.router
            .mark_presence_sent(&sender_bare, state.session_id);

        // Send current online presence of contacts we subscribe to (To/Both).
        if let Ok(roster) = ctx.store.list_roster(&sender_bare).await {
            for item in roster {
                if matches!(
                    item.subscription,
                    RosterSubscription::To | RosterSubscription::Both
                ) {
                    for full_jid in ctx.router.online_jids(&item.jid) {
                        if let Ok(xml) =
                            build_simple_presence(full_jid.as_str(), state.full_jid.as_str(), None)
                        {
                            replies.push(xml);
                        }
                    }
                }
            }
        }

        // Load offline messages in FIFO order without deleting them yet. Attach
        // XEP-0203 <delay> with XEP-0082 UTC stamp so clients can order them
        // properly relative to live messages arriving during catch-up.
        if state.defer_offline_catchup {
            state.offline_catchup_requested = true;
        } else {
            match ctx.store.list_offline(&sender_bare).await {
                Ok(offline) => {
                    for msg in offline {
                        state.pending_offline_ids.push(msg.id);
                        replies.push(crate::handlers::inject_offline_delay(
                            &msg.stanza_xml,
                            ctx.domain.as_str(),
                            msg.created_at_ms,
                        ));
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, jid = %sender_bare, "failed to load offline messages");
                }
            }
        }
    }

    replies
}

/// Broadcasts an unavailable presence stanza when a session disconnects cleanly
/// or unexpectedly after having sent (or inherited) initial presence.
pub async fn broadcast_unavailable(ctx: &HandlerContext, state: &SessionState) {
    if !state.initial_presence_sent && !state.inherited_presence {
        return;
    }
    let sender_bare = state.bare_jid();
    if let Ok(roster) = ctx.store.list_roster(&sender_bare).await {
        for item in roster {
            if matches!(
                item.subscription,
                RosterSubscription::From | RosterSubscription::Both
            ) && let Ok(xml) = build_simple_presence(
                state.full_jid.as_str(),
                item.jid.as_str(),
                Some("unavailable"),
            ) {
                let _ = ctx.router.send_to_bare(&item.jid, xml);
            }
        }
    }
    if let Ok(xml) = build_simple_presence(
        state.full_jid.as_str(),
        sender_bare.as_str(),
        Some("unavailable"),
    ) {
        let _ = ctx
            .router
            .send_to_bare_except(&sender_bare, state.session_id, xml);
    }
}

async fn broadcast_to_subscribers(ctx: &HandlerContext, state: &SessionState, stanza: &XmlElement) {
    let sender_bare = state.bare_jid();
    let from = state.full_jid.as_str();

    if let Ok(roster) = ctx.store.list_roster(&sender_bare).await {
        for item in roster {
            if matches!(
                item.subscription,
                RosterSubscription::From | RosterSubscription::Both
            ) && let Ok(xml) = stanza.to_xml_with_from_to(Some(from), Some(item.jid.as_str()))
            {
                let _ = ctx.router.send_to_bare(&item.jid, xml);
            }
        }
    }

    if let Ok(xml) = stanza.to_xml_with_from_to(Some(from), Some(sender_bare.as_str())) {
        let _ = ctx
            .router
            .send_to_bare_except(&sender_bare, state.session_id, xml);
    }
}

async fn handle_subscribe(ctx: &HandlerContext, state: &SessionState, stanza: &XmlElement) {
    let Some(to_raw) = stanza.attr("to") else {
        return;
    };
    let Ok(target_bare) = parse_bare(to_raw) else {
        return;
    };
    let sender_bare = state.bare_jid();

    // Ensure contact exists in sender's roster.
    let existing = find_roster_item(ctx, &sender_bare, &target_bare).await;
    if existing.is_none() {
        let item = RosterItem {
            jid: target_bare.clone(),
            name: None,
            subscription: RosterSubscription::None,
            groups: Vec::new(),
            updated_at_ms: now_epoch_ms(),
        };
        if ctx
            .store
            .upsert_roster_item(&sender_bare, item.clone())
            .await
            .is_ok()
        {
            push_roster_item(ctx, &sender_bare, &item);
        }
    }

    // Record pending outbound subscribe request so unsolicited `subscribed` is ignored.
    ctx.router
        .record_subscribe_request(&sender_bare, &target_bare);

    if let Ok(xml) = build_simple_presence(
        sender_bare.as_str(),
        target_bare.as_str(),
        Some("subscribe"),
    ) {
        let _ = ctx.router.send_to_bare(&target_bare, xml);
    }
}

async fn handle_subscribed(ctx: &HandlerContext, state: &SessionState, stanza: &XmlElement) {
    let Some(to_raw) = stanza.attr("to") else {
        return;
    };
    let Ok(target_bare) = parse_bare(to_raw) else {
        return;
    };
    let sender_bare = state.bare_jid();

    // RFC 6121 §3.1.3: only grant subscription if a pending subscribe request exists.
    if !ctx
        .router
        .take_subscribe_request(&target_bare, &sender_bare)
    {
        tracing::debug!(
            sender = %sender_bare,
            target = %target_bare,
            "ignoring unsolicited presence subscribed without pending subscribe request"
        );
        return;
    }

    let now = now_epoch_ms();

    // Sender grants `from` (None->From, To->Both).
    let sender_item = find_roster_item(ctx, &sender_bare, &target_bare).await;
    let new_sender_sub = match sender_item.as_ref().map(|i| i.subscription) {
        Some(RosterSubscription::To) | Some(RosterSubscription::Both) => RosterSubscription::Both,
        _ => RosterSubscription::From,
    };
    let updated_sender = RosterItem {
        jid: target_bare.clone(),
        name: sender_item.as_ref().and_then(|i| i.name.clone()),
        subscription: new_sender_sub,
        groups: sender_item.map(|i| i.groups).unwrap_or_default(),
        updated_at_ms: now,
    };
    if ctx
        .store
        .upsert_roster_item(&sender_bare, updated_sender.clone())
        .await
        .is_ok()
    {
        push_roster_item(ctx, &sender_bare, &updated_sender);
    }

    // Target receives `to` (None->To, From->Both).
    let target_item = find_roster_item(ctx, &target_bare, &sender_bare).await;
    let new_target_sub = match target_item.as_ref().map(|i| i.subscription) {
        Some(RosterSubscription::From) | Some(RosterSubscription::Both) => RosterSubscription::Both,
        _ => RosterSubscription::To,
    };
    let updated_target = RosterItem {
        jid: sender_bare.clone(),
        name: target_item.as_ref().and_then(|i| i.name.clone()),
        subscription: new_target_sub,
        groups: target_item.map(|i| i.groups).unwrap_or_default(),
        updated_at_ms: now,
    };
    if ctx
        .store
        .upsert_roster_item(&target_bare, updated_target.clone())
        .await
        .is_ok()
    {
        push_roster_item(ctx, &target_bare, &updated_target);
    }

    if let Ok(xml) = build_simple_presence(
        sender_bare.as_str(),
        target_bare.as_str(),
        Some("subscribed"),
    ) {
        let _ = ctx.router.send_to_bare(&target_bare, xml);
    }

    // Send sender's current online presence to newly authorized subscriber.
    if state.initial_presence_sent
        && let Ok(xml) = build_simple_presence(state.full_jid.as_str(), target_bare.as_str(), None)
    {
        let _ = ctx.router.send_to_bare(&target_bare, xml);
    }
}

async fn handle_unsubscribe(ctx: &HandlerContext, state: &SessionState, stanza: &XmlElement) {
    let Some(to_raw) = stanza.attr("to") else {
        return;
    };
    let Ok(target_bare) = parse_bare(to_raw) else {
        return;
    };
    let sender_bare = state.bare_jid();
    let now = now_epoch_ms();

    if let Some(mut sender_item) = find_roster_item(ctx, &sender_bare, &target_bare).await {
        sender_item.subscription = match sender_item.subscription {
            RosterSubscription::Both => RosterSubscription::From,
            RosterSubscription::To => RosterSubscription::None,
            other => other,
        };
        sender_item.updated_at_ms = now;
        if ctx
            .store
            .upsert_roster_item(&sender_bare, sender_item.clone())
            .await
            .is_ok()
        {
            push_roster_item(ctx, &sender_bare, &sender_item);
        }
    }

    if let Some(mut target_item) = find_roster_item(ctx, &target_bare, &sender_bare).await {
        target_item.subscription = match target_item.subscription {
            RosterSubscription::Both => RosterSubscription::To,
            RosterSubscription::From => RosterSubscription::None,
            other => other,
        };
        target_item.updated_at_ms = now;
        if ctx
            .store
            .upsert_roster_item(&target_bare, target_item.clone())
            .await
            .is_ok()
        {
            push_roster_item(ctx, &target_bare, &target_item);
        }
    }

    if let Ok(xml) = build_simple_presence(
        sender_bare.as_str(),
        target_bare.as_str(),
        Some("unsubscribe"),
    ) {
        let _ = ctx.router.send_to_bare(&target_bare, xml);
    }
}

async fn handle_unsubscribed(ctx: &HandlerContext, state: &SessionState, stanza: &XmlElement) {
    let Some(to_raw) = stanza.attr("to") else {
        return;
    };
    let Ok(target_bare) = parse_bare(to_raw) else {
        return;
    };
    let sender_bare = state.bare_jid();
    if let Ok(xml) = build_simple_presence(
        sender_bare.as_str(),
        target_bare.as_str(),
        Some("unsubscribed"),
    ) {
        let _ = ctx.router.send_to_bare(&target_bare, xml);
    }
}

async fn find_roster_item(
    ctx: &HandlerContext,
    owner: &BareJid,
    contact: &BareJid,
) -> Option<RosterItem> {
    ctx.store
        .list_roster(owner)
        .await
        .ok()
        .and_then(|list| list.into_iter().find(|i| i.jid == *contact))
}

fn parse_bare(raw: &str) -> Result<BareJid, crate::jid::JidError> {
    if let Some((bare, _)) = raw.split_once('/') {
        BareJid::parse(bare)
    } else {
        BareJid::parse(raw)
    }
}

fn build_simple_presence(
    from: &str,
    to: &str,
    ptype: Option<&str>,
) -> Result<String, crate::xml::XmlError> {
    let mut attrs = vec![("from", from), ("to", to)];
    if let Some(t) = ptype {
        attrs.push(("type", t));
    }
    let mut w = XmlWriter::new();
    w.empty_element("presence", &attrs)?;
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jid::FullJid;
    use crate::router::Router;
    use crate::store::{MemoryStore, Store};
    use crate::test_support::Must;
    use std::sync::Arc;

    #[tokio::test]
    async fn unsolicited_subscribed_does_not_mutate_rosters() -> Result<(), String> {
        let store = Arc::new(MemoryStore::new());
        let router = Arc::new(Router::new());
        let ctx = HandlerContext::new(BareJid::parse("example.com").must()?, store.clone(), router);

        let mallory_full = FullJid::parse("mallory@example.com/x").must()?;
        let victim_bare = BareJid::parse("victim@example.com").must()?;
        let mallory_bare = mallory_full.to_bare();

        let mut state = SessionState::new(mallory_full, 1);
        state.initial_presence_sent = true;
        let unsolicited = XmlElement {
            namespace: crate::handlers::NS_JABBER_CLIENT.to_string(),
            name: "presence".to_string(),
            attrs: vec![
                ("to".to_string(), victim_bare.as_str().to_string()),
                ("type".to_string(), "subscribed".to_string()),
            ],
            children: Vec::new(),
        };

        let _ = handle_presence(&ctx, &mut state, &unsolicited).await;
        assert!(store.list_roster(&mallory_bare).await.must()?.is_empty());
        assert!(store.list_roster(&victim_bare).await.must()?.is_empty());
        Ok(())
    }
}
