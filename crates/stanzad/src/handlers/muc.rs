//! XEP-0045 Multi-User Chat (MUC) room lifecycle, affiliations, broadcast, and
//! recent history replay.
//!
//! Room metadata, affiliations, and recent message history are persisted via
//! [`Store`] (`migrations/3_muc_pep.sql`). Live occupants are kept strictly in
//! local memory.

use std::collections::HashMap;

use parking_lot::RwLock;

use crate::handlers::{XmlElement, XmlNode};
use crate::jid::{BareJid, FullJid};
use crate::store::{MucAffiliation, MucHistoryEntry, MucRoom, Store, StoreError, now_epoch_ms};
use crate::xml::XmlWriter;

/// XEP-0045 namespaces.
pub const NS_MUC: &str = "http://jabber.org/protocol/muc";
pub const NS_MUC_USER: &str = "http://jabber.org/protocol/muc#user";
/// Default number of recent history messages replayed on room join.
pub const DEFAULT_MAX_HISTORY: usize = 50;

/// Errors returned by MUC room operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MucError {
    Forbidden,
    Conflict,
    NotFound,
    NotInRoom,
    Store(StoreError),
    Xml(String),
}

impl std::fmt::Display for MucError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden => f.write_str("MUC forbidden"),
            Self::Conflict => f.write_str("MUC nickname already in use"),
            Self::NotFound => f.write_str("MUC room not found"),
            Self::NotInRoom => f.write_str("sender not in MUC room"),
            Self::Store(err) => write!(f, "MUC store error: {err}"),
            Self::Xml(msg) => write!(f, "MUC XML error: {msg}"),
        }
    }
}

impl std::error::Error for MucError {}

/// Result of joining a MUC room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinOutcome {
    pub occupant_jid: FullJid,
    pub affiliation: MucAffiliation,
    pub history_xml: Vec<String>,
    pub occupants: Vec<String>,
}

/// Outbound delivery item produced by a MUC broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MucDelivery {
    pub recipient: BareJid,
    pub stanza_xml: String,
}

/// In-memory live occupant registry paired with persistent `Store` metadata.
#[derive(Default)]
pub struct MucManager {
    /// room_jid -> (nick -> user bare_jid)
    occupants: RwLock<HashMap<BareJid, HashMap<String, BareJid>>>,
}

impl MucManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a room in persistent storage and grants `owner` affiliation.
    pub async fn create_room(
        &self,
        store: &dyn Store,
        room_jid: &BareJid,
        name: &str,
        owner: &BareJid,
        max_history: usize,
    ) -> Result<(), MucError> {
        let now = now_epoch_ms();
        store
            .upsert_muc_room(MucRoom {
                room_jid: room_jid.clone(),
                name: name.to_owned(),
                owner_jid: owner.clone(),
                max_history: max_history.min(500),
                created_at_ms: now,
            })
            .await
            .map_err(MucError::Store)?;
        store
            .set_muc_affiliation(room_jid, owner, MucAffiliation::Owner, now)
            .await
            .map_err(MucError::Store)?;
        Ok(())
    }

    /// Updates a user's affiliation for a room.
    pub async fn set_affiliation(
        &self,
        store: &dyn Store,
        room_jid: &BareJid,
        actor: &BareJid,
        target: &BareJid,
        affiliation: MucAffiliation,
    ) -> Result<(), MucError> {
        let actor_aff = store
            .get_muc_affiliation(room_jid, actor)
            .await
            .map_err(MucError::Store)?;
        if !matches!(actor_aff, MucAffiliation::Owner | MucAffiliation::Admin) {
            return Err(MucError::Forbidden);
        }
        store
            .set_muc_affiliation(room_jid, target, affiliation, now_epoch_ms())
            .await
            .map_err(MucError::Store)?;
        Ok(())
    }

    /// Joins a user into a room under `nick`, rejecting outcasts with
    /// [`MucError::Forbidden`] and returning recent history for replay.
    pub async fn join_room(
        &self,
        store: &dyn Store,
        room_jid: &BareJid,
        user: &BareJid,
        nick: &str,
    ) -> Result<JoinOutcome, MucError> {
        let room = store
            .get_muc_room(room_jid)
            .await
            .map_err(MucError::Store)?
            .ok_or(MucError::NotFound)?;

        let affiliation = store
            .get_muc_affiliation(room_jid, user)
            .await
            .map_err(MucError::Store)?;
        if affiliation == MucAffiliation::Outcast {
            return Err(MucError::Forbidden);
        }

        let occupant_jid = room_jid
            .with_resource(nick)
            .map_err(|e| MucError::Xml(e.to_string()))?;

        let history = store
            .load_muc_history(room_jid, room.max_history)
            .await
            .map_err(MucError::Store)?;

        let occupants = {
            let mut guard = self.occupants.write();
            let room_occ = guard.entry(room_jid.clone()).or_default();
            if let Some(existing) = room_occ.get(nick)
                && existing != user
            {
                return Err(MucError::Conflict);
            }
            room_occ.insert(nick.to_owned(), user.clone());
            room_occ.keys().cloned().collect::<Vec<_>>()
        };

        Ok(JoinOutcome {
            occupant_jid,
            affiliation,
            history_xml: history.into_iter().map(|h| h.stanza_xml).collect(),
            occupants,
        })
    }

    /// Removes an occupant from in-memory room presence only if `sender` owns `nick`.
    /// Returns `true` if the occupant was removed, `false` otherwise.
    pub fn leave_room(&self, room_jid: &BareJid, nick: &str, sender: &BareJid) -> bool {
        let mut guard = self.occupants.write();
        let mut removed = false;
        let mut remove_room = false;
        if let Some(room_occ) = guard.get_mut(room_jid) {
            if room_occ.get(nick) == Some(sender) {
                room_occ.remove(nick);
                removed = true;
            }
            if room_occ.is_empty() {
                remove_room = true;
            }
        }
        if remove_room {
            guard.remove(room_jid);
        }
        removed
    }

    /// Persists a groupchat message to history (when allowed by storage policy)
    /// and builds broadcast deliveries for all current in-memory occupants,
    /// enforcing owner/admin permission for subject-only changes and stripping
    /// spoofed room `stanza-id`, `delay`, and `muc#user` children.
    pub async fn broadcast_groupchat(
        &self,
        store: &dyn Store,
        room_jid: &BareJid,
        sender: &BareJid,
        stanza: &XmlElement,
        config_max_history: usize,
    ) -> Result<Vec<MucDelivery>, MucError> {
        let (sender_nick, targets): (String, Vec<BareJid>) = {
            let guard = self.occupants.read();
            let Some(room_occ) = guard.get(room_jid) else {
                return Err(MucError::NotInRoom);
            };
            let Some((nick, _)) = room_occ.iter().find(|(_, jid)| *jid == sender) else {
                return Err(MucError::NotInRoom);
            };
            (nick.clone(), room_occ.values().cloned().collect())
        };

        // XEP-0045 §8.1: subject-only messages require Owner or Admin affiliation.
        let has_subject = stanza.children.iter().any(|n| {
            matches!(n, XmlNode::Element(c) if c.name == "subject"
                && (c.namespace.is_empty() || c.namespace == crate::handlers::NS_JABBER_CLIENT))
        });
        let has_body_or_encrypted = stanza.children.iter().any(|n| {
            matches!(n, XmlNode::Element(c) if
                (c.name == "body" && (c.namespace.is_empty() || c.namespace == crate::handlers::NS_JABBER_CLIENT))
                || matches!(
                    c.namespace.as_str(),
                    "eu.siacs.conversations.axolotl"
                        | "urn:xmpp:omemo:2"
                        | "urn:xmpp:eme:0"
                        | "jabber:x:encrypted"
                )
            )
        });
        if has_subject && !has_body_or_encrypted {
            let aff = store
                .get_muc_affiliation(room_jid, sender)
                .await
                .map_err(MucError::Store)?;
            if !matches!(aff, MucAffiliation::Owner | MucAffiliation::Admin) {
                return Err(MucError::Forbidden);
            }
        }

        let sanitized = sanitize_groupchat_stanza(stanza, room_jid);
        let from_str = format!("{}/{sender_nick}", room_jid.as_str());
        let stanza_xml = build_groupchat_stanza(&sanitized, &from_str, room_jid.as_str())?;

        let storage_policy = crate::handlers::sm::classify_message_storage(&sanitized, None);
        if storage_policy.muc_history {
            store
                .append_muc_history(MucHistoryEntry {
                    id: 0,
                    room_jid: room_jid.clone(),
                    sender_nick,
                    sender_jid: sender.clone(),
                    stanza_xml: stanza_xml.clone(),
                    created_at_ms: now_epoch_ms(),
                })
                .await
                .map_err(MucError::Store)?;
            let room_limit = store
                .get_muc_room(room_jid)
                .await
                .ok()
                .flatten()
                .map_or(500, |r| r.max_history);
            let effective_limit = match (room_limit, config_max_history) {
                (0, 0) => 0,
                (r, 0) => r,
                (0, c) => c,
                (r, c) => r.min(c),
            };
            if effective_limit > 0 {
                let _ = store
                    .trim_muc_history_excess(room_jid, effective_limit, 256)
                    .await;
            }
        }

        let mut deliveries = Vec::with_capacity(targets.len());
        for recipient in targets {
            let msg = build_groupchat_stanza(&sanitized, &from_str, recipient.as_str())?;
            deliveries.push(MucDelivery {
                recipient,
                stanza_xml: msg,
            });
        }
        Ok(deliveries)
    }

    /// Formats a XEP-0045 `<forbidden/>` presence error stanza.
    pub fn format_forbidden_error(
        room_jid: &BareJid,
        nick: &str,
        to: &BareJid,
    ) -> Result<String, MucError> {
        let from = format!("{}/{nick}", room_jid.as_str());
        let mut w = XmlWriter::new();
        w.start_element(
            "presence",
            &[("type", "error"), ("from", &from), ("to", to.as_str())],
        )
        .map_err(|e| MucError::Xml(e.to_string()))?;
        w.empty_element("x", &[("xmlns", NS_MUC)])
            .map_err(|e| MucError::Xml(e.to_string()))?;
        w.start_element("error", &[("type", "auth")])
            .map_err(|e| MucError::Xml(e.to_string()))?;
        w.empty_element(
            "forbidden",
            &[("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas")],
        )
        .map_err(|e| MucError::Xml(e.to_string()))?;
        w.end_element().map_err(|e| MucError::Xml(e.to_string()))?;
        w.end_element().map_err(|e| MucError::Xml(e.to_string()))?;
        w.finish().map_err(|e| MucError::Xml(e.to_string()))
    }

    /// Formats a XEP-0045 `<conflict/>` presence error stanza for nick collisions.
    pub fn format_conflict_error(
        room_jid: &BareJid,
        nick: &str,
        to: &BareJid,
    ) -> Result<String, MucError> {
        let from = format!("{}/{nick}", room_jid.as_str());
        let mut w = XmlWriter::new();
        w.start_element(
            "presence",
            &[("type", "error"), ("from", &from), ("to", to.as_str())],
        )
        .map_err(|e| MucError::Xml(e.to_string()))?;
        w.empty_element("x", &[("xmlns", NS_MUC)])
            .map_err(|e| MucError::Xml(e.to_string()))?;
        w.start_element("error", &[("type", "cancel")])
            .map_err(|e| MucError::Xml(e.to_string()))?;
        w.empty_element(
            "conflict",
            &[("xmlns", "urn:ietf:params:xml:ns:xmpp-stanzas")],
        )
        .map_err(|e| MucError::Xml(e.to_string()))?;
        w.end_element().map_err(|e| MucError::Xml(e.to_string()))?;
        w.end_element().map_err(|e| MucError::Xml(e.to_string()))?;
        w.finish().map_err(|e| MucError::Xml(e.to_string()))
    }
}

const NS_STANZA_ID: &str = "urn:xmpp:sid:0";

/// Strips spoofed room-attributed children (`<stanza-id by='room'/>`,
/// `<delay from='room...'/>`, and `muc#user` elements) before broadcasting.
fn sanitize_groupchat_stanza(stanza: &XmlElement, room_jid: &BareJid) -> XmlElement {
    let room_str = room_jid.as_str();
    let room_prefix = format!("{room_str}/");
    let mut out = stanza.clone();
    out.children.retain(|node| {
        let XmlNode::Element(child) = node else {
            return true;
        };
        if child.namespace == NS_MUC_USER {
            return false;
        }
        if child.name == "stanza-id"
            && child.namespace == NS_STANZA_ID
            && child
                .attr("by")
                .is_some_and(|by| by.eq_ignore_ascii_case(room_str))
        {
            return false;
        }
        if child.name == "delay"
            && child.namespace == crate::handlers::NS_DELAY
            && child.attr("from").is_some_and(|f| {
                f.eq_ignore_ascii_case(room_str)
                    || f.to_ascii_lowercase()
                        .starts_with(&room_prefix.to_ascii_lowercase())
            })
        {
            return false;
        }
        true
    });
    out
}

fn build_groupchat_stanza(stanza: &XmlElement, from: &str, to: &str) -> Result<String, MucError> {
    let mut cloned = stanza.clone();
    cloned
        .attrs
        .retain(|(k, _)| k != "from" && k != "to" && k != "type");
    cloned
        .attrs
        .insert(0, ("type".to_string(), "groupchat".to_string()));
    cloned
        .to_xml_with_from_to(Some(from), Some(to))
        .map_err(|e| MucError::Xml(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;
    use crate::test_support::{Must, MustErr};

    #[tokio::test]
    async fn muc_lifecycle_broadcast_history_and_outcast_rejection() -> Result<(), String> {
        let store = MemoryStore::new();
        let muc = MucManager::new();
        let room = BareJid::parse("dev@conference.example.com").must()?;
        let owner = BareJid::parse("alice@example.com").must()?;
        let member = BareJid::parse("bob@example.com").must()?;
        let outcast = BareJid::parse("eve@example.com").must()?;

        muc.create_room(&store, &room, "Dev Room", &owner, 10)
            .await
            .must()?;
        muc.set_affiliation(&store, &room, &owner, &member, MucAffiliation::Member)
            .await
            .must()?;
        muc.set_affiliation(&store, &room, &owner, &outcast, MucAffiliation::Outcast)
            .await
            .must()?;

        let _ = muc.join_room(&store, &room, &owner, "alice").await.must()?;
        let _ = muc.join_room(&store, &room, &member, "bob").await.must()?;

        // Outcast must be rejected with Forbidden and formatted <forbidden/> error.
        let err = muc
            .join_room(&store, &room, &outcast, "eve")
            .await
            .must_err()?;
        assert_eq!(err, MucError::Forbidden);
        let forbidden_xml = MucManager::format_forbidden_error(&room, "eve", &outcast).must()?;
        assert!(forbidden_xml.contains("<forbidden"));

        // Member sends groupchat -> both occupants receive broadcast.
        let msg_el = crate::handlers::parse_single_xml_element(
            "<message xmlns='jabber:client' type='groupchat' id='gc-1'><body>hello room</body></message>",
        )
        .must()?;
        let deliveries = muc
            .broadcast_groupchat(&store, &room, &member, &msg_el, 500)
            .await
            .must()?;
        assert_eq!(deliveries.len(), 2);
        assert!(
            deliveries
                .iter()
                .all(|d| d.stanza_xml.contains("hello room"))
        );

        // Late joiner receives recent history replay.
        let late = BareJid::parse("carol@example.com").must()?;
        let joined = muc.join_room(&store, &room, &late, "carol").await.must()?;
        assert_eq!(joined.history_xml.len(), 1);
        assert!(joined.history_xml[0].contains("hello room"));
        Ok(())
    }

    #[tokio::test]
    async fn join_room_rejects_nick_collision_from_different_user() -> Result<(), String> {
        let store = MemoryStore::new();
        let muc = MucManager::new();
        let room = BareJid::parse("ops@conference.example.com").must()?;
        let alice = BareJid::parse("alice@example.com").must()?;
        let bob = BareJid::parse("bob@example.com").must()?;

        muc.create_room(&store, &room, "Ops", &alice, 10)
            .await
            .must()?;
        let _ = muc.join_room(&store, &room, &alice, "alice").await.must()?;

        // Bob attempting to take Alice's active nickname must fail with Conflict.
        let err = muc
            .join_room(&store, &room, &bob, "alice")
            .await
            .must_err()?;
        assert_eq!(err, MucError::Conflict);

        // Alice re-joining with her own nick succeeds.
        let _ = muc.join_room(&store, &room, &alice, "alice").await.must()?;
        Ok(())
    }
}
