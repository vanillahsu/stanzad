//! XEP-0352 Client State Indication (`active` / `inactive`).
//!
//! When a session enters `inactive`, non-urgent presence broadcasts are coalesced
//! per sender JID and deferred until the session returns to `active`. Critical
//! chat messages are never suppressed.

use std::collections::BTreeMap;

use crate::handlers::XmlElement;

pub const NS_CSI: &str = "urn:xmpp:csi:0";
pub const MAX_DEFERRED_PRESENCE: usize = 512;

/// Per-session XEP-0352 state.
#[derive(Debug, Clone)]
pub struct CsiState {
    active: bool,
    deferred_presence: BTreeMap<String, String>,
}

impl Default for CsiState {
    fn default() -> Self {
        Self::new()
    }
}

impl CsiState {
    pub fn new() -> Self {
        Self {
            active: true,
            deferred_presence: BTreeMap::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn is_inactive(&self) -> bool {
        !self.active
    }

    pub fn set_inactive_flag(&mut self, inactive: bool) {
        self.active = !inactive;
    }

    pub fn deferred_count(&self) -> usize {
        self.deferred_presence.len()
    }

    /// Marks the session `inactive`, enabling presence coalescing.
    pub fn set_inactive(&mut self) {
        self.active = false;
    }

    /// Marks the session `active` and returns all coalesced deferred presence stanzas.
    pub fn set_active(&mut self) -> Vec<String> {
        self.active = true;
        std::mem::take(&mut self.deferred_presence)
            .into_values()
            .collect()
    }

    /// Filters an outbound presence stanza for this session.
    /// Returns `Some(xml)` to deliver immediately, or `None` when coalesced while inactive.
    pub fn filter_presence(&mut self, sender_key: &str, xml: String) -> Option<String> {
        if self.active {
            return Some(xml);
        }
        if !self.deferred_presence.contains_key(sender_key)
            && self.deferred_presence.len() >= MAX_DEFERRED_PRESENCE
        {
            return None;
        }
        self.deferred_presence.insert(sender_key.to_string(), xml);
        None
    }

    /// Processes a CSI nonza (`<active/>` or `<inactive/>`).
    /// Returns `(handled, stanzas_to_flush)`.
    pub fn handle_nonza(&mut self, el: &XmlElement) -> (bool, Vec<String>) {
        if el.namespace != NS_CSI {
            return (false, Vec::new());
        }
        match el.name.as_str() {
            "active" => (true, self.set_active()),
            "inactive" => {
                self.set_inactive();
                (true, Vec::new())
            }
            _ => (false, Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactive_coalesces_presence_until_active() {
        let mut csi = CsiState::new();
        assert!(csi.is_active());
        assert!(
            csi.filter_presence("bob@example.com", "<p>1</p>".to_string())
                .is_some()
        );

        csi.set_inactive();
        assert!(!csi.is_active());
        assert!(
            csi.filter_presence("bob@example.com", "<p>away</p>".to_string())
                .is_none()
        );
        assert!(
            csi.filter_presence("bob@example.com", "<p>online</p>".to_string())
                .is_none()
        );
        assert!(
            csi.filter_presence("carol@example.com", "<p>dnd</p>".to_string())
                .is_none()
        );
        // Bob's two updates coalesced into one latest update.
        assert_eq!(csi.deferred_count(), 2);

        let flushed = csi.set_active();
        assert!(csi.is_active());
        assert_eq!(flushed.len(), 2);
        assert_eq!(flushed[0], "<p>online</p>");
        assert_eq!(flushed[1], "<p>dnd</p>");
        assert_eq!(csi.deferred_count(), 0);
    }
}
