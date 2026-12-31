//! Core 1-on-1 Message routing and offline message queueing.

use crate::handlers::{HandlerContext, SessionState, XmlElement, carbons};
use crate::jid::Jid;
use crate::store::now_epoch_ms;

/// Handles an incoming `<message>` stanza from a bound session.
///
/// Delivers to all online recipient sessions via [`crate::router::Router`], or
/// persists into [`crate::store::Store::enqueue_offline`] when no recipient
/// session is online. For 1-on-1 chat messages, forwards XEP-0280 `<sent>` and
/// `<received>` carbons to other carbon-enabled sessions without duplicating
/// delivery to the originally addressed full JID.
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
    let is_chat = stanza.attr("type").is_none_or(|t| t == "chat");

    let (delivered, delivered_full) = match &target {
        Jid::Full(full) => {
            if ctx.router.send_to_full(full, xml.clone()) {
                (1, Some(full))
            } else {
                (ctx.router.send_to_bare(&target_bare, xml.clone()), None)
            }
        }
        Jid::Bare(bare) => (ctx.router.send_to_bare(bare, xml.clone()), None),
    };

    if is_chat {
        carbons::fanout_sent_carbon(ctx, &sender_bare, state.session_id, &xml);
        if let Some(full) = delivered_full {
            carbons::fanout_received_carbon(ctx, &target_bare, Some(full), &xml);
        }
    }

    if delivered == 0
        && let Err(err) = ctx
            .store
            .enqueue_offline(&target_bare, &sender_bare, xml, now_epoch_ms())
            .await
    {
        tracing::error!(
            error = %err,
            to = %target_bare,
            from = %sender_bare,
            "failed to enqueue offline message"
        );
    }

    Vec::new()
}
