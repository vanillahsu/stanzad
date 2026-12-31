//! XEP-0060 / XEP-0163 / XEP-0384 PEP storage for OMEMO device lists and
//! pre-key bundles.
//!
//! The server stores and distributes opaque encrypted key-bundle payloads
//! verbatim and never inspects or decrypts message plaintext.

use crate::jid::BareJid;
use crate::store::{PepItem, RosterSubscription, Store, StoreError, now_epoch_ms};
use crate::xml::{XmlReader, XmlWriter};
use rxml::Event;

/// PubSub / PEP namespaces.
pub const NS_PUBSUB: &str = "http://jabber.org/protocol/pubsub";
pub const NS_PUBSUB_EVENT: &str = "http://jabber.org/protocol/pubsub#event";
/// XEP-0384 OMEMO 2 device list node.
pub const OMEMO_DEVICELIST_NODE: &str = "urn:xmpp:omemo:2:devices";
/// XEP-0384 OMEMO 2 bundle node prefix.
pub const OMEMO_BUNDLES_PREFIX: &str = "urn:xmpp:omemo:2:bundles";

/// Errors returned by PEP operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PepError {
    Forbidden,
    NotFound,
    Store(StoreError),
    Xml(String),
}

impl std::fmt::Display for PepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden => f.write_str("PEP forbidden"),
            Self::NotFound => f.write_str("PEP item not found"),
            Self::Store(err) => write!(f, "PEP store error: {err}"),
            Self::Xml(msg) => write!(f, "PEP XML error: {msg}"),
        }
    }
}

impl std::error::Error for PepError {}

/// Notification event generated for subscribed contacts on PEP publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PepNotification {
    pub recipient: BareJid,
    pub stanza_xml: String,
}

/// Publishes a PEP item verbatim and generates event notifications for all
/// contacts subscribed to `owner`'s presence (`From` / `Both`).
pub async fn publish_item(
    store: &dyn Store,
    owner: &BareJid,
    node: &str,
    item_id: &str,
    payload_xml: &str,
) -> Result<Vec<PepNotification>, PepError> {
    validate_single_xml_element(payload_xml)?;
    store
        .put_pep_item(PepItem {
            owner_jid: owner.clone(),
            node: node.to_owned(),
            item_id: item_id.to_owned(),
            payload_xml: payload_xml.to_owned(),
            updated_at_ms: now_epoch_ms(),
        })
        .await
        .map_err(PepError::Store)?;

    let roster = store.list_roster(owner).await.map_err(PepError::Store)?;
    let mut notifications = Vec::new();
    for entry in roster {
        if matches!(
            entry.subscription,
            RosterSubscription::From | RosterSubscription::Both
        ) {
            let xml = format_pep_event(
                owner.as_str(),
                entry.jid.as_str(),
                node,
                item_id,
                payload_xml,
            )?;
            notifications.push(PepNotification {
                recipient: entry.jid,
                stanza_xml: xml,
            });
        }
    }
    Ok(notifications)
}

/// Retrieves a PEP item verbatim after verifying the requester is either the
/// owner or an authorized contact (`From` / `Both` on the owner's roster).
pub async fn retrieve_item(
    store: &dyn Store,
    requester: &BareJid,
    owner: &BareJid,
    node: &str,
    item_id: &str,
) -> Result<PepItem, PepError> {
    if !is_authorized(store, requester, owner).await? {
        return Err(PepError::Forbidden);
    }
    store
        .get_pep_item(owner, node, item_id)
        .await
        .map_err(PepError::Store)?
        .ok_or(PepError::NotFound)
}

/// Lists all PEP items for a node after verifying access control.
pub async fn list_items(
    store: &dyn Store,
    requester: &BareJid,
    owner: &BareJid,
    node: &str,
) -> Result<Vec<PepItem>, PepError> {
    if !is_authorized(store, requester, owner).await? {
        return Err(PepError::Forbidden);
    }
    store
        .list_pep_items(owner, node)
        .await
        .map_err(PepError::Store)
}

async fn is_authorized(
    store: &dyn Store,
    requester: &BareJid,
    owner: &BareJid,
) -> Result<bool, PepError> {
    if requester == owner {
        return Ok(true);
    }
    let roster = store.list_roster(owner).await.map_err(PepError::Store)?;
    Ok(roster.iter().any(|item| {
        &item.jid == requester
            && matches!(
                item.subscription,
                RosterSubscription::From | RosterSubscription::Both
            )
    }))
}

/// Validates that `xml` is a single well-formed root XML element with no
/// trailing content, XML declarations, or DTDs, preventing closing-tag breakout
/// injection when embedded inside `<item>...</item>`.
pub fn validate_single_xml_element(xml: &str) -> Result<(), PepError> {
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return Err(PepError::Xml("empty PEP payload XML".to_owned()));
    }
    let mut reader = XmlReader::new();
    let events = reader
        .feed(trimmed.as_bytes(), true)
        .map_err(|e| PepError::Xml(e.to_string()))?;
    if reader.depth() != 0 {
        return Err(PepError::Xml("unclosed PEP payload XML".to_owned()));
    }

    let mut depth = 0_usize;
    let mut root_count = 0_usize;
    for ev in events {
        match ev {
            Event::StartElement(..) => {
                if depth == 0 {
                    root_count = root_count.saturating_add(1);
                    if root_count > 1 {
                        return Err(PepError::Xml(
                            "PEP payload must contain exactly one root element".to_owned(),
                        ));
                    }
                }
                depth = depth.saturating_add(1);
            }
            Event::EndElement(..) => {
                if depth == 0 {
                    return Err(PepError::Xml("unexpected closing tag".to_owned()));
                }
                depth = depth.saturating_sub(1);
            }
            Event::Text(_, ref text) => {
                if depth == 0 && !text.trim().is_empty() {
                    return Err(PepError::Xml(
                        "unexpected text outside PEP root element".to_owned(),
                    ));
                }
            }
            Event::XmlDeclaration(..) => {
                return Err(PepError::Xml(
                    "XML declaration not allowed in PEP payload".to_owned(),
                ));
            }
        }
    }

    if root_count != 1 || depth != 0 {
        return Err(PepError::Xml(
            "PEP payload must contain exactly one complete root element".to_owned(),
        ));
    }
    Ok(())
}

fn format_pep_event(
    from: &str,
    to: &str,
    node: &str,
    item_id: &str,
    payload_xml: &str,
) -> Result<String, PepError> {
    validate_single_xml_element(payload_xml)?;
    let mut w = XmlWriter::new();
    w.start_element("message", &[("from", from), ("to", to)])
        .map_err(|e| PepError::Xml(e.to_string()))?;
    w.start_element("event", &[("xmlns", NS_PUBSUB_EVENT)])
        .map_err(|e| PepError::Xml(e.to_string()))?;
    w.start_element("items", &[("node", node)])
        .map_err(|e| PepError::Xml(e.to_string()))?;
    w.start_element("item", &[("id", item_id)])
        .map_err(|e| PepError::Xml(e.to_string()))?;
    // payload_xml has been verified by XmlReader to be a single balanced root element.
    let mut out = w.as_str().to_owned();
    out.push_str(payload_xml);
    out.push_str("</item></items></event></message>");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{MemoryStore, RosterItem};
    use crate::test_support::{Must, MustErr};

    #[tokio::test]
    async fn omemo_device_list_and_bundle_publish_retrieve_and_notify() -> Result<(), String> {
        let store = MemoryStore::new();
        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;
        let stranger = BareJid::parse("stranger@example.com").must()?;

        store
            .upsert_roster_item(
                &alice,
                RosterItem {
                    jid: bob.clone(),
                    name: Some("Bob".to_owned()),
                    subscription: RosterSubscription::Both,
                    groups: Vec::new(),
                    updated_at_ms: now_epoch_ms(),
                },
            )
            .await
            .must()?;

        let devices_xml = "<devices xmlns='urn:xmpp:omemo:2'><device id='12345'/></devices>";
        let notifs = publish_item(
            &store,
            &alice,
            OMEMO_DEVICELIST_NODE,
            "current",
            devices_xml,
        )
        .await
        .must()?;
        assert_eq!(notifs.len(), 1);
        assert_eq!(notifs[0].recipient, bob);
        assert!(notifs[0].stanza_xml.contains(devices_xml));

        let bundle_node = format!("{OMEMO_BUNDLES_PREFIX}:12345");
        let bundle_xml = "<bundle xmlns='urn:xmpp:omemo:2'><ik>BASE64IK</ik></bundle>";
        let _ = publish_item(&store, &alice, &bundle_node, "current", bundle_xml)
            .await
            .must()?;

        // Authorized contact retrieves bundle verbatim.
        let got = retrieve_item(&store, &bob, &alice, &bundle_node, "current")
            .await
            .must()?;
        assert_eq!(got.payload_xml, bundle_xml);

        // Unauthorized stranger is rejected.
        let err = retrieve_item(&store, &stranger, &alice, &bundle_node, "current")
            .await
            .must_err()?;
        assert_eq!(err, PepError::Forbidden);
        Ok(())
    }

    #[tokio::test]
    async fn publish_item_rejects_closing_tag_injection() -> Result<(), String> {
        let store = MemoryStore::new();
        let alice = BareJid::parse("alice@example.com").must()?;
        let evil_payloads = [
            "</item></items></event></message><iq type='set' id='injected'/>",
            "<devices xmlns='urn:xmpp:omemo:2'/><iq type='set'/>",
            "stray text",
            "<unclosed>",
        ];
        for evil in evil_payloads {
            let err = publish_item(&store, &alice, OMEMO_DEVICELIST_NODE, "current", evil)
                .await
                .must_err()?;
            assert!(matches!(err, PepError::Xml(_)));
        }
        Ok(())
    }
}
