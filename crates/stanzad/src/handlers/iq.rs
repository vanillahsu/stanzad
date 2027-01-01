//! Core IQ handlers: `disco#info` (XEP-0030), `ping` (XEP-0199), `roster` (RFC 6121).

use crate::handlers::{
    HandlerContext, NS_DISCO_INFO, NS_PING, NS_ROSTER, NS_SESSION, SessionState, XmlElement,
    carbons, extdisco, http_upload, iq_error, iq_result_empty, mam, pep, push,
};
use crate::jid::{BareJid, FullJid};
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

    // Client-to-client full-JID IQ routing (RFC 6120 §10.3.1, Jingle, etc.):
    // forward `get`, `set`, `result`, and `error` addressed to any user's full JID
    // (including hibernated SM resources), overwriting `from` with sender's full JID.
    if let Some(raw_to) = stanza.attr("to")
        && let Ok(target_full) = FullJid::parse(raw_to)
        && target_full.to_bare() != ctx.domain
    {
        if let Ok(forwarded_xml) =
            stanza.to_xml_with_from_to(Some(state.full_jid.as_str()), Some(target_full.as_str()))
            && ctx.router.send_to_full(&target_full, forwarded_xml)
        {
            return Vec::new();
        }
        // Target resource is offline: return `service-unavailable` for get/set;
        // silently drop result/error to prevent error loops.
        if iq_type == "get" || iq_type == "set" {
            return iq_error(
                id,
                Some(target_full.as_str()),
                Some(to_str),
                "cancel",
                "service-unavailable",
            )
            .ok()
            .into_iter()
            .collect();
        }
        return Vec::new();
    }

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
            return build_disco_info_result(id, domain_str, to_str, ctx)
                .ok()
                .into_iter()
                .collect();
        }
        if stanza.child_ns("query", NS_ROSTER).is_some() {
            return handle_roster_get(ctx, &sender_bare, id, to_str).await;
        }
        if stanza.child_ns("services", extdisco::NS_EXTDISCO).is_some() {
            if let Some(ref ext_cfg) = ctx.services.extdisco {
                let now_secs = u64::try_from(now_epoch_ms().max(0) / 1000).unwrap_or(0);
                let turn = extdisco::TurnConfig {
                    secret: &ext_cfg.turn_secret,
                    ttl_secs: ext_cfg.turn_ttl_secs,
                    now_epoch_secs: now_secs,
                };
                return extdisco::build_services_response(
                    id,
                    domain_str,
                    to_str,
                    sender_bare.as_str(),
                    &ext_cfg.services,
                    &turn,
                )
                .ok()
                .into_iter()
                .collect();
            }
            return iq_error(
                id,
                Some(domain_str),
                Some(to_str),
                "cancel",
                "service-unavailable",
            )
            .ok()
            .into_iter()
            .collect();
        }
        if stanza
            .child_ns("request", http_upload::NS_HTTP_UPLOAD)
            .is_some()
        {
            if let Some(ref upload_cfg) = ctx.services.http_upload {
                let (amz_date, date_stamp) = current_amz_timestamps();
                return http_upload::handle_upload_request(
                    upload_cfg,
                    id,
                    domain_str,
                    to_str,
                    stanza,
                    &amz_date,
                    &date_stamp,
                )
                .ok()
                .into_iter()
                .collect();
            }
            return iq_error(
                id,
                Some(domain_str),
                Some(to_str),
                "cancel",
                "service-unavailable",
            )
            .ok()
            .into_iter()
            .collect();
        }
        if let Some(pubsub) = stanza.child_ns("pubsub", pep::NS_PUBSUB)
            && let Some(items_el) = pubsub.child("items")
            && let Some(node) = items_el.attr("node")
        {
            let target_owner = stanza
                .attr("to")
                .and_then(|raw| BareJid::parse(raw).ok())
                .unwrap_or_else(|| sender_bare.clone());
            return match pep::list_items(ctx.store.as_ref(), &sender_bare, &target_owner, node)
                .await
            {
                Ok(items) => {
                    build_pep_items_result(id, target_owner.as_str(), to_str, node, &items)
                        .ok()
                        .into_iter()
                        .collect()
                }
                Err(pep::PepError::Forbidden) => {
                    iq_error(id, Some(domain_str), Some(to_str), "auth", "forbidden")
                        .ok()
                        .into_iter()
                        .collect()
                }
                Err(_) => iq_error(
                    id,
                    Some(domain_str),
                    Some(to_str),
                    "cancel",
                    "item-not-found",
                )
                .ok()
                .into_iter()
                .collect(),
            };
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
        if let Some(en) = stanza.child_ns("enable", push::NS_PUSH) {
            if let Some(ref push_disp) = ctx.services.push {
                let (Some(svc_raw), Some(node)) = (en.attr("jid"), en.attr("node")) else {
                    return iq_error(id, Some(domain_str), Some(to_str), "modify", "bad-request")
                        .ok()
                        .into_iter()
                        .collect();
                };
                let Ok(svc_jid) = BareJid::parse(svc_raw) else {
                    return iq_error(
                        id,
                        Some(domain_str),
                        Some(to_str),
                        "modify",
                        "jid-malformed",
                    )
                    .ok()
                    .into_iter()
                    .collect();
                };
                push_disp.enable(sender_bare.clone(), svc_jid, node.to_string());
                return iq_result_empty(id, Some(domain_str), Some(to_str))
                    .ok()
                    .into_iter()
                    .collect();
            }
            return iq_error(
                id,
                Some(domain_str),
                Some(to_str),
                "cancel",
                "service-unavailable",
            )
            .ok()
            .into_iter()
            .collect();
        }
        if stanza.child_ns("disable", push::NS_PUSH).is_some() {
            if let Some(ref push_disp) = ctx.services.push {
                push_disp.disable(&sender_bare);
                return iq_result_empty(id, Some(domain_str), Some(to_str))
                    .ok()
                    .into_iter()
                    .collect();
            }
            return iq_error(
                id,
                Some(domain_str),
                Some(to_str),
                "cancel",
                "service-unavailable",
            )
            .ok()
            .into_iter()
            .collect();
        }
        if let Some(pubsub) = stanza.child_ns("pubsub", pep::NS_PUBSUB)
            && let Some(publish_el) = pubsub.child("publish")
            && let Some(node) = publish_el.attr("node")
            && let Some(item_el) = publish_el.child("item")
        {
            let item_id = item_el.attr("id").unwrap_or("current");
            let payload_xml = item_el
                .children
                .iter()
                .find_map(|n| match n {
                    crate::handlers::XmlNode::Element(el) => el.to_xml().ok(),
                    _ => None,
                })
                .unwrap_or_default();
            if payload_xml.is_empty() {
                return iq_error(id, Some(domain_str), Some(to_str), "modify", "bad-request")
                    .ok()
                    .into_iter()
                    .collect();
            }
            return match pep::publish_item(
                ctx.store.as_ref(),
                &sender_bare,
                node,
                item_id,
                &payload_xml,
            )
            .await
            {
                Ok(notifications) => {
                    for note in notifications {
                        let _ = ctx.router.send_to_bare(&note.recipient, note.stanza_xml);
                    }
                    iq_result_empty(id, Some(domain_str), Some(to_str))
                        .ok()
                        .into_iter()
                        .collect()
                }
                Err(_) => iq_error(id, Some(domain_str), Some(to_str), "modify", "bad-request")
                    .ok()
                    .into_iter()
                    .collect(),
            };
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
    ctx: &HandlerContext,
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
    if ctx.services.extdisco.is_some() {
        w.empty_element("feature", &[("var", extdisco::NS_EXTDISCO)])?;
    }
    if ctx.services.http_upload.is_some() {
        w.empty_element("feature", &[("var", http_upload::NS_HTTP_UPLOAD)])?;
    }
    if ctx.services.push.is_some() {
        w.empty_element("feature", &[("var", push::NS_PUSH)])?;
    }
    w.empty_element("feature", &[("var", pep::NS_PUBSUB)])?;
    w.end_element()?;
    w.end_element()?;
    w.finish()
}

fn current_amz_timestamps() -> (String, String) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn build_pep_items_result(
    id: Option<&str>,
    from: &str,
    to: &str,
    node: &str,
    items: &[crate::store::PepItem],
) -> Result<String, crate::xml::XmlError> {
    let mut attrs: Vec<(&str, &str)> = vec![("type", "result"), ("from", from), ("to", to)];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    let mut w = XmlWriter::new();
    w.start_element("iq", &attrs)?;
    w.start_element("pubsub", &[("xmlns", pep::NS_PUBSUB)])?;
    w.start_element("items", &[("node", node)])?;
    w.end_element()?;
    w.end_element()?;
    w.end_element()?;
    let header = w.finish()?;

    // Splice validated single-root payload XML into each <item id="...">...</item>.
    let mut items_xml = String::new();
    for item in items {
        if crate::handlers::carbons::validate_single_root_element(&item.payload_xml).is_err() {
            continue;
        }
        let escaped_id = crate::xml::escape_attr(&item.item_id)?;
        items_xml.push_str("<item id=\"");
        items_xml.push_str(&escaped_id);
        items_xml.push_str("\">");
        items_xml.push_str(&item.payload_xml);
        items_xml.push_str("</item>");
    }
    if items_xml.is_empty() {
        return Ok(header);
    }
    let insert_at = header
        .find("</items>")
        .ok_or_else(|| crate::xml::XmlError::MalformedXml("missing </items>".to_string()))?;
    let mut out = String::with_capacity(header.len() + items_xml.len());
    out.push_str(&header[..insert_at]);
    out.push_str(&items_xml);
    out.push_str(&header[insert_at..]);
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::PepItem;
    use crate::test_support::Must;
    use crate::xml::XmlReader;

    #[test]
    fn build_pep_items_result_is_well_formed_xml() -> Result<(), String> {
        let items = vec![PepItem {
            owner_jid: BareJid::parse("alice@example.com").must()?,
            node: "urn:xmpp:omemo:2:devices".to_string(),
            item_id: "current".to_string(),
            payload_xml: "<devices xmlns=\"urn:xmpp:omemo:2\"><device id=\"1\"/></devices>"
                .to_string(),
            updated_at_ms: 1,
        }];
        let xml = build_pep_items_result(
            Some("pep-get-1"),
            "alice@example.com",
            "alice@example.com/phone",
            "urn:xmpp:omemo:2:devices",
            &items,
        )
        .must()?;
        assert!(xml.contains("<item id=\"current\">"));
        let mut reader = XmlReader::new();
        let events = reader.feed(xml.as_bytes(), true).must()?;
        assert!(!events.is_empty());
        Ok(())
    }
}
