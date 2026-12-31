//! Core XMPP stanza DOM helpers and dispatcher for IQ, Presence, and Message.

pub mod carbons;
pub mod csi;
pub mod extdisco;
pub mod http_upload;
pub mod iq;
pub mod mam;
pub mod message;
pub mod muc;
pub mod pep;
pub mod presence;
pub mod push;
pub mod sm;

use std::sync::Arc;
use std::time::Instant;

use zeroize::Zeroizing;

use crate::auth::AuthProvider;
use crate::cluster::ClusterForwarder;
use crate::config::HttpUploadConfig;
use crate::jid::{BareJid, FullJid};
use crate::ops::emfor::EmforHealthReader;
use crate::router::Router;
use crate::store::Store;
use crate::xml::{XmlError, XmlWriter};

/// Namespace constants for core Phase 1 MVP protocols.
pub const NS_JABBER_CLIENT: &str = "jabber:client";
pub const NS_STREAM: &str = "http://etherx.jabber.org/streams";
pub const NS_STREAMS_ERR: &str = "urn:ietf:params:xml:ns:xmpp-streams";
pub const NS_STANZAS_ERR: &str = "urn:ietf:params:xml:ns:xmpp-stanzas";
pub const NS_TLS: &str = "urn:ietf:params:xml:ns:xmpp-tls";
pub const NS_SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
pub const NS_BIND: &str = "urn:ietf:params:xml:ns:xmpp-bind";
pub const NS_SESSION: &str = "urn:ietf:params:xml:ns:xmpp-session";
pub const NS_PING: &str = "urn:xmpp:ping";
pub const NS_DISCO_INFO: &str = "http://jabber.org/protocol/disco#info";
pub const NS_ROSTER: &str = "jabber:iq:roster";

/// Runtime configuration for XEP-0215 External Service Discovery (STUN/TURN).
#[derive(Clone)]
pub struct ExtDiscoServiceConfig {
    pub services: Vec<extdisco::ExternalService>,
    pub turn_secret: Zeroizing<Vec<u8>>,
    pub turn_ttl_secs: u64,
}

/// Optional Phase 2 & 3 subsystems wired into `stanzad server` with zero global
/// mutable state. Disabled subsystems stay `None` with zero overhead.
#[derive(Clone, Default)]
pub struct RuntimeServices {
    pub sm_registry: Option<Arc<sm::SmRegistry>>,
    pub mam_batcher: Option<mam::MamBatcher>,
    pub push: Option<Arc<push::PushDispatcher>>,
    pub cluster: Option<ClusterForwarder>,
    pub http_upload: Option<Arc<HttpUploadConfig>>,
    pub muc: Option<Arc<muc::MucManager>>,
    pub extdisco: Option<Arc<ExtDiscoServiceConfig>>,
    pub auth_backend: Option<Arc<dyn AuthProvider>>,
    pub emfor_health: Option<Arc<dyn EmforHealthReader>>,
}

/// Shared context passed to stanza handlers.
pub struct HandlerContext {
    pub domain: BareJid,
    pub store: Arc<dyn Store>,
    pub router: Arc<Router>,
    pub services: RuntimeServices,
}

impl HandlerContext {
    pub fn new(domain: BareJid, store: Arc<dyn Store>, router: Arc<Router>) -> Self {
        Self {
            domain,
            store,
            router,
            services: RuntimeServices::default(),
        }
    }
}

/// Session-scoped state owned by a bound C2S connection.
#[derive(Debug)]
pub struct SessionState {
    pub full_jid: FullJid,
    pub session_id: u64,
    pub initial_presence_sent: bool,
    pub sm_session: Option<sm::SmSession>,
    pub csi: csi::CsiState,
}

impl SessionState {
    pub fn new(full_jid: FullJid, session_id: u64) -> Self {
        Self {
            full_jid,
            session_id,
            initial_presence_sent: false,
            sm_session: None,
            csi: csi::CsiState::new(),
        }
    }

    pub fn bare_jid(&self) -> BareJid {
        self.full_jid.to_bare()
    }
}

/// Lightweight parsed XML element produced from `rxml::Event`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    pub namespace: String,
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<XmlNode>,
}

/// Child node within an [`XmlElement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
}

impl XmlElement {
    /// Looks up an attribute value by local name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Returns the first child element matching `name`.
    pub fn child(&self, name: &str) -> Option<&XmlElement> {
        self.children.iter().find_map(|node| match node {
            XmlNode::Element(el) if el.name == name => Some(el),
            _ => None,
        })
    }

    /// Returns the first child element matching both `name` and `namespace`.
    pub fn child_ns(&self, name: &str, ns: &str) -> Option<&XmlElement> {
        self.children.iter().find_map(|node| match node {
            XmlNode::Element(el) if el.name == name && el.namespace == ns => Some(el),
            _ => None,
        })
    }

    /// Returns an iterator over all direct child elements with the given name.
    pub fn children_by_name<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlElement> {
        self.children.iter().filter_map(move |node| match node {
            XmlNode::Element(el) if el.name == name => Some(el),
            _ => None,
        })
    }

    /// Concatenates all direct text children of this element.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for node in &self.children {
            if let XmlNode::Text(t) = node {
                out.push_str(t);
            }
        }
        out
    }

    /// Serializes this element back to escaped XML using [`XmlWriter`].
    pub fn to_xml(&self) -> Result<String, XmlError> {
        let mut w = XmlWriter::new();
        write_element(&mut w, self, None, None, &self.namespace, true)?;
        w.finish()
    }

    /// Serializes a top-level stanza while overriding its `from` and `to` attributes.
    pub fn to_xml_with_from_to(
        &self,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<String, XmlError> {
        let mut w = XmlWriter::new();
        write_element(&mut w, self, from, to, NS_JABBER_CLIENT, false)?;
        w.finish()
    }
}

fn write_element(
    w: &mut XmlWriter,
    el: &XmlElement,
    override_from: Option<&str>,
    override_to: Option<&str>,
    parent_ns: &str,
    is_root_explicit_ns: bool,
) -> Result<(), XmlError> {
    let mut attrs: Vec<(&str, &str)> = Vec::with_capacity(el.attrs.len() + 3);
    let mut has_xmlns = false;
    for (k, v) in &el.attrs {
        if k == "xmlns" {
            has_xmlns = true;
        }
        if (override_from.is_some() && k == "from") || (override_to.is_some() && k == "to") {
            continue;
        }
        attrs.push((k.as_str(), v.as_str()));
    }
    if let Some(from) = override_from {
        attrs.push(("from", from));
    }
    if let Some(to) = override_to {
        attrs.push(("to", to));
    }
    if !has_xmlns && !el.namespace.is_empty() && (is_root_explicit_ns || el.namespace != parent_ns)
    {
        attrs.push(("xmlns", el.namespace.as_str()));
    }

    if el.children.is_empty() {
        w.empty_element(&el.name, &attrs)?;
        return Ok(());
    }

    w.start_element(&el.name, &attrs)?;
    let current_ns = if el.namespace.is_empty() {
        parent_ns
    } else {
        el.namespace.as_str()
    };
    for child in &el.children {
        match child {
            XmlNode::Element(sub) => write_element(w, sub, None, None, current_ns, false)?,
            XmlNode::Text(t) => w.text(t)?,
        }
    }
    w.end_element()?;
    Ok(())
}

/// Builds an IQ `result` stanza with optional body writer.
pub fn iq_result_empty(
    id: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> Result<String, XmlError> {
    let mut attrs: Vec<(&str, &str)> = vec![("type", "result")];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    if let Some(from) = from {
        attrs.push(("from", from));
    }
    if let Some(to) = to {
        attrs.push(("to", to));
    }
    let mut w = XmlWriter::new();
    w.empty_element("iq", &attrs)?;
    w.finish()
}

/// Builds an IQ `error` stanza with the specified XMPP stanza error condition.
pub fn iq_error(
    id: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
    error_type: &str,
    condition: &str,
) -> Result<String, XmlError> {
    let mut attrs: Vec<(&str, &str)> = vec![("type", "error")];
    if let Some(id) = id {
        attrs.push(("id", id));
    }
    if let Some(from) = from {
        attrs.push(("from", from));
    }
    if let Some(to) = to {
        attrs.push(("to", to));
    }
    let mut w = XmlWriter::new();
    w.start_element("iq", &attrs)?;
    w.start_element("error", &[("type", error_type)])?;
    w.empty_element(condition, &[("xmlns", NS_STANZAS_ERR)])?;
    w.end_element()?;
    w.end_element()?;
    w.finish()
}

/// Dispatches a top-level stanza or stream nonza (`iq`, `presence`, `message`,
/// XEP-0198 SM, XEP-0352 CSI) for an active bound C2S session and returns direct
/// reply stanzas for the sender.
pub async fn dispatch_stanza(
    ctx: &HandlerContext,
    state: &mut SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    if stanza.namespace == sm::NS_SM {
        return handle_sm_nonza(ctx, state, stanza);
    }
    if stanza.namespace == csi::NS_CSI {
        let (handled, flushed) = state.csi.handle_nonza(stanza);
        if handled {
            return flushed;
        }
    }

    if let Some(ref mut sm_sess) = state.sm_session {
        sm_sess.record_inbound();
    }

    match stanza.name.as_str() {
        "iq" => iq::handle_iq(ctx, state, stanza).await,
        "presence" => presence::handle_presence(ctx, state, stanza).await,
        "message" => message::handle_message(ctx, state, stanza).await,
        other => {
            tracing::debug!(stanza = %other, jid = %state.full_jid, "ignoring unknown stanza");
            Vec::new()
        }
    }
}

fn handle_sm_nonza(
    ctx: &HandlerContext,
    state: &mut SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    match stanza.name.as_str() {
        "enable" => {
            let resume = stanza
                .attr("resume")
                .is_some_and(|v| v == "true" || v == "1");
            match sm::SmSession::enable(state.full_jid.clone(), resume, sm::DEFAULT_SM_TTL) {
                Ok((sess, enabled_xml)) => {
                    state.sm_session = Some(sess);
                    vec![enabled_xml]
                }
                Err(_) => vec![sm::SmSession::build_failed("unexpected-request", None)],
            }
        }
        "r" => {
            if let Some(ref sm_sess) = state.sm_session {
                vec![sm_sess.build_ack()]
            } else {
                Vec::new()
            }
        }
        "a" => {
            if let (Some(sm_sess), Some(h_raw)) = (state.sm_session.as_mut(), stanza.attr("h"))
                && let Ok(h) = h_raw.parse::<u32>()
            {
                sm_sess.handle_ack(h);
            }
            Vec::new()
        }
        "resume" => {
            let Some(ref registry) = ctx.services.sm_registry else {
                return vec![sm::SmSession::build_failed("feature-not-implemented", None)];
            };
            let (Some(previd), Some(h_raw)) = (stanza.attr("previd"), stanza.attr("h")) else {
                return vec![sm::SmSession::build_failed("bad-request", None)];
            };
            let Ok(client_h) = h_raw.parse::<u32>() else {
                return vec![sm::SmSession::build_failed("bad-request", None)];
            };
            let bare = state.bare_jid();
            match registry.resume(previd, &bare, client_h, Instant::now()) {
                Ok((resumed, replay, resumed_xml)) => {
                    let mut out = vec![resumed_xml];
                    out.extend(replay);
                    state.sm_session = Some(resumed);
                    out
                }
                Err(failed_xml) => vec![failed_xml],
            }
        }
        _ => Vec::new(),
    }
}
