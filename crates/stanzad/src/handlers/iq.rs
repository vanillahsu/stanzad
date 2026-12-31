//! Core IQ handlers: `disco#info` (XEP-0030), `ping` (XEP-0199), `roster` (RFC 6121).

use crate::handlers::{
    HandlerContext, NS_DISCO_INFO, NS_PING, NS_ROSTER, NS_SESSION, SessionState, XmlElement,
    carbons, iq_error, iq_result_empty, mam,
};
use crate::jid::BareJid;
use crate::store::{RosterItem, RosterSubscription, now_epoch_ms};
use crate::xml::XmlWriter;

const DISCO_FEATURES: &[&str] = &[
    NS_DISCO_INFO,
    NS_PING,
    NS_ROSTER,
    "msgoffline",
    carbons::NS_CARBONS,
    mam::NS_MAM,
];

/// Handles an incoming `<iq>` stanza from a bound session.
pub async fn handle_iq(
    ctx: &HandlerContext,
    state: &SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    let iq_type = stanza.attr("type").unwrap_or("");
    let id = stanza.attr("id");
    let sender_bare = state.bare_jid();
    let domain_str = ctx.domain.as_str();
    let to_str = state.full_jid.as_str();

    if iq_type == "result" || iq_type == "error" {
        return Vec::new();
    }

    if iq_type == "get" {
        if stanza.child_ns("ping", NS_PING).is_some() {
            return iq_result_empty(id, Some(domain_str), Some(to_str))
                .ok()
                .into_iter()
                .collect();
        }
        if stanza.child_ns("query", NS_DISCO_INFO).is_some() {
            return build_disco_info_result(id, domain_str, to_str)
                .ok()
                .into_iter()
                .collect();
        }
        if stanza.child_ns("query", NS_ROSTER).is_some() {
            return handle_roster_get(ctx, &sender_bare, id, to_str).await;
        }
    }

    if iq_type == "set" {
        if let Some(query) = stanza.child_ns("query", NS_ROSTER) {
            return handle_roster_set(ctx, &sender_bare, id, to_str, query).await;
        }
        if stanza.child_ns("enable", carbons::NS_CARBONS).is_some()
            || stanza.child_ns("disable", carbons::NS_CARBONS).is_some()
        {
            return carbons::handle_carbons_iq(ctx, state, stanza);
        }
        if stanza.child_ns("query", mam::NS_MAM).is_some() {
            return mam::handle_mam_iq(ctx, state, stanza).await;
        }
        if stanza.child_ns("session", NS_SESSION).is_some() {
            return iq_result_empty(id, Some(domain_str), Some(to_str))
                .ok()
                .into_iter()
                .collect();
        }
    }

    iq_error(
        id,
        Some(domain_str),
        Some(to_str),
        "cancel",
        "service-unavailable",
    )
    .ok()
    .into_iter()
    .collect()
}

fn build_disco_info_result(
    id: Option<&str>,
    from: &str,
    to: &str,
) -> Result<String, crate::xml::XmlError> {
    let mut attrs: Vec<(&str, &str)> = vec![("type", "result"), ("from", from), ("to", to)];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    let mut w = XmlWriter::new();
    w.start_element("iq", &attrs)?;
    w.start_element("query", &[("xmlns", NS_DISCO_INFO)])?;
    w.empty_element(
        "identity",
        &[("category", "server"), ("type", "im"), ("name", "stanzad")],
    )?;
    for feat in DISCO_FEATURES {
        w.empty_element("feature", &[("var", feat)])?;
    }
    w.end_element()?;
    w.end_element()?;
    w.finish()
}

async fn handle_roster_get(
    ctx: &HandlerContext,
    owner: &BareJid,
    id: Option<&str>,
    to: &str,
) -> Vec<String> {
    let items = match ctx.store.list_roster(owner).await {
        Ok(items) => items,
        Err(err) => {
            tracing::error!(error = %err, jid = %owner, "failed to load roster");
            return iq_error(
                id,
                Some(ctx.domain.as_str()),
                Some(to),
                "wait",
                "internal-server-error",
            )
            .ok()
            .into_iter()
            .collect();
        }
    };

    let build = (|| -> Result<String, crate::xml::XmlError> {
        let mut attrs: Vec<(&str, &str)> = vec![("type", "result"), ("to", to)];
        if let Some(id) = id {
            attrs.push(("id", id));
        }
        let mut w = XmlWriter::new();
        w.start_element("iq", &attrs)?;
        w.start_element("query", &[("xmlns", NS_ROSTER)])?;
        for item in &items {
            write_roster_item(&mut w, item)?;
        }
        w.end_element()?;
        w.end_element()?;
        w.finish()
    })();

    build.ok().into_iter().collect()
}

async fn handle_roster_set(
    ctx: &HandlerContext,
    owner: &BareJid,
    id: Option<&str>,
    to: &str,
    query: &XmlElement,
) -> Vec<String> {
    let Some(item_el) = query.child("item") else {
        return iq_error(
            id,
            Some(ctx.domain.as_str()),
            Some(to),
            "modify",
            "bad-request",
        )
        .ok()
        .into_iter()
        .collect();
    };
    let Some(jid_raw) = item_el.attr("jid") else {
        return iq_error(
            id,
            Some(ctx.domain.as_str()),
            Some(to),
            "modify",
            "bad-request",
        )
        .ok()
        .into_iter()
        .collect();
    };
    let Ok(contact_jid) = BareJid::parse(jid_raw) else {
        return iq_error(
            id,
            Some(ctx.domain.as_str()),
            Some(to),
            "modify",
            "jid-malformed",
        )
        .ok()
        .into_iter()
        .collect();
    };

    if item_el.attr("subscription") == Some("remove") {
        if let Err(err) = ctx.store.delete_roster_item(owner, &contact_jid).await {
            tracing::error!(error = %err, jid = %owner, "failed to delete roster item");
            return iq_error(
                id,
                Some(ctx.domain.as_str()),
                Some(to),
                "wait",
                "internal-server-error",
            )
            .ok()
            .into_iter()
            .collect();
        }
        push_roster_remove(ctx, owner, &contact_jid);
        return iq_result_empty(id, None, Some(to))
            .ok()
            .into_iter()
            .collect();
    }

    let existing_sub = ctx
        .store
        .list_roster(owner)
        .await
        .ok()
        .and_then(|list| {
            list.into_iter()
                .find(|i| i.jid == contact_jid)
                .map(|i| i.subscription)
        })
        .unwrap_or(RosterSubscription::None);

    let name = item_el.attr("name").map(str::to_owned);
    let groups: Vec<String> = item_el
        .children_by_name("group")
        .map(|g| g.text())
        .filter(|g| !g.is_empty())
        .collect();

    let item = RosterItem {
        jid: contact_jid,
        name,
        subscription: existing_sub,
        groups,
        updated_at_ms: now_epoch_ms(),
    };

    if let Err(err) = ctx.store.upsert_roster_item(owner, item.clone()).await {
        tracing::error!(error = %err, jid = %owner, "failed to upsert roster item");
        return iq_error(
            id,
            Some(ctx.domain.as_str()),
            Some(to),
            "wait",
            "internal-server-error",
        )
        .ok()
        .into_iter()
        .collect();
    }

    push_roster_item(ctx, owner, &item);
    iq_result_empty(id, None, Some(to))
        .ok()
        .into_iter()
        .collect()
}

pub fn push_roster_item(ctx: &HandlerContext, owner: &BareJid, item: &RosterItem) {
    let build = (|| -> Result<String, crate::xml::XmlError> {
        let mut w = XmlWriter::new();
        w.start_element("iq", &[("type", "set"), ("to", owner.as_str())])?;
        w.start_element("query", &[("xmlns", NS_ROSTER)])?;
        write_roster_item(&mut w, item)?;
        w.end_element()?;
        w.end_element()?;
        w.finish()
    })();
    if let Ok(xml) = build {
        let _ = ctx.router.send_to_bare(owner, xml);
    }
}

fn push_roster_remove(ctx: &HandlerContext, owner: &BareJid, contact: &BareJid) {
    let build = (|| -> Result<String, crate::xml::XmlError> {
        let mut w = XmlWriter::new();
        w.start_element("iq", &[("type", "set"), ("to", owner.as_str())])?;
        w.start_element("query", &[("xmlns", NS_ROSTER)])?;
        w.empty_element(
            "item",
            &[("jid", contact.as_str()), ("subscription", "remove")],
        )?;
        w.end_element()?;
        w.end_element()?;
        w.finish()
    })();
    if let Ok(xml) = build {
        let _ = ctx.router.send_to_bare(owner, xml);
    }
}

fn write_roster_item(w: &mut XmlWriter, item: &RosterItem) -> Result<(), crate::xml::XmlError> {
    let mut attrs: Vec<(&str, &str)> = vec![
        ("jid", item.jid.as_str()),
        ("subscription", item.subscription.as_str()),
    ];
    if let Some(ref name) = item.name {
        attrs.push(("name", name.as_str()));
    }
    if item.groups.is_empty() {
        w.empty_element("item", &attrs)?;
    } else {
        w.start_element("item", &attrs)?;
        for group in &item.groups {
            w.start_element("group", &[])?;
            w.text(group)?;
            w.end_element()?;
        }
        w.end_element()?;
    }
    Ok(())
}
