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
#[derive(Clone)]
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
    /// Per-account offline message quota (0 = unlimited; default 2000).
    pub offline_max_per_user: usize,
    /// Per-room MUC history cap (0 = unlimited; default 500, evicts oldest).
    pub muc_history_max_per_room: usize,
    /// Optional two-tier login failure rate limiter.
    pub auth_rate_limiter: Option<Arc<crate::auth::AuthRateLimiter>>,
    /// Persistent server secret for HMAC-derived dummy SCRAM salts (anti-enumeration).
    pub dummy_salt_secret: Zeroizing<Vec<u8>>,
    /// PBKDF2 iteration count used for dummy SCRAM challenges (matches real accounts).
    pub dummy_scram_iterations: u32,
    /// Optional single-flight local backup manager wired in `stanzad serve`.
    pub backup_manager: Option<Arc<crate::backup::BackupManager>>,
}

impl Default for RuntimeServices {
    fn default() -> Self {
        Self {
            sm_registry: None,
            mam_batcher: None,
            push: None,
            cluster: None,
            http_upload: None,
            muc: None,
            extdisco: None,
            auth_backend: None,
            emfor_health: None,
            offline_max_per_user: 2000,
            muc_history_max_per_room: 500,
            auth_rate_limiter: None,
            dummy_salt_secret: Zeroizing::new(b"stanzad-default-dummy-salt-secret".to_vec()),
            dummy_scram_iterations: crate::sasl::DEFAULT_ITERATIONS,
            backup_manager: None,
        }
    }
}

/// Default per-write socket timeout (30s to tolerate brief mobile stalls).
pub const DEFAULT_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Shared context passed to stanza handlers.
pub struct HandlerContext {
    pub domain: BareJid,
    pub store: Arc<dyn Store>,
    pub router: Arc<Router>,
    pub services: RuntimeServices,
    /// Per-write socket timeout for C2S and WebSocket connections.
    pub write_timeout: std::time::Duration,
    /// Optional MUC service domain used to exclude room messages from offline persistence.
    pub muc_domain: Option<String>,
}

impl HandlerContext {
    pub fn new(domain: BareJid, store: Arc<dyn Store>, router: Arc<Router>) -> Self {
        Self {
            domain,
            store,
            router,
            services: RuntimeServices::default(),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            muc_domain: None,
        }
    }

    pub fn with_write_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    pub fn with_muc_domain(mut self, muc_domain: Option<String>) -> Self {
        self.muc_domain = muc_domain;
        self
    }
}

/// Session-scoped state owned by a bound C2S connection.
#[derive(Debug)]
pub struct SessionState {
    pub full_jid: FullJid,
    pub session_id: u64,
    pub initial_presence_sent: bool,
    /// True when this session replaced an older session with the same full JID
    /// that had already broadcast initial presence; if this session disconnects
    /// before sending its own initial presence, it MUST emit `unavailable`.
    pub inherited_presence: bool,
    pub sm_session: Option<sm::SmSession>,
    pub csi: csi::CsiState,
    pub carbons_enabled: bool,
    /// Offline message IDs loaded into the current reply batch; deleted only
    /// after the session writes and flushes them to the client stream.
    pub pending_offline_ids: Vec<i64>,
    /// When true, `handle_presence` skips calling unbounded `list_offline` and
    /// sets `offline_catchup_requested = true` so the caller can stream pages
    /// via `Store::list_offline_page` without blowing up memory.
    pub defer_offline_catchup: bool,
    /// Set by `handle_presence` when `defer_offline_catchup` is true.
    pub offline_catchup_requested: bool,
}

impl SessionState {
    pub fn new(full_jid: FullJid, session_id: u64) -> Self {
        Self {
            full_jid,
            session_id,
            initial_presence_sent: false,
            inherited_presence: false,
            sm_session: None,
            csi: csi::CsiState::new(),
            carbons_enabled: false,
            pending_offline_ids: Vec::new(),
            defer_offline_catchup: false,
            offline_catchup_requested: false,
        }
    }

    pub fn carbons_enabled_flag(&self) -> bool {
        self.carbons_enabled
    }

    pub fn carbons_enabled_flag_init(&mut self, enabled: bool) {
        self.carbons_enabled = enabled;
    }

    pub fn bare_jid(&self) -> BareJid {
        self.full_jid.to_bare()
    }
}

pub const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
pub const NS_XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// Converts an `rxml::AttrMap` into prefix-qualified `(name, value)` pairs while
/// preserving attribute namespaces (`xml:lang`, and `xmlns:nsN` declarations for
/// custom namespaced attributes) so re-serialized XML never drops namespaces or
/// emits duplicate local attribute names.
pub fn collect_rxml_attrs(attrs: rxml::AttrMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(attrs.len());
    let mut ns_prefixes: Vec<(String, String)> = Vec::new();
    let mut next_prefix = 1_usize;

    for ((attr_ns, local), val) in attrs {
        let ns_str = attr_ns.as_str();
        let local_str = local.as_str();
        if ns_str.is_empty() {
            out.push((local_str.to_owned(), val));
        } else if ns_str == NS_XML {
            out.push((format!("xml:{local_str}"), val));
        } else if ns_str == NS_XMLNS {
            out.push((format!("xmlns:{local_str}"), val));
        } else {
            let prefix = if let Some((_, existing)) = ns_prefixes.iter().find(|(n, _)| n == ns_str)
            {
                existing.clone()
            } else {
                let p = format!("ns{next_prefix}");
                next_prefix += 1;
                out.push((format!("xmlns:{p}"), ns_str.to_owned()));
                ns_prefixes.push((ns_str.to_owned(), p.clone()));
                p
            };
            out.push((format!("{prefix}:{local_str}"), val));
        }
    }
    out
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

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Formats a UTC epoch timestamp in milliseconds as XEP-0082 DateTime
/// (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_xep0082(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub const NS_DELAY: &str = "urn:xmpp:delay";

/// Parses a single XML stanza into an [`XmlElement`] using `XmlReader` while
/// preserving attribute namespaces via [`collect_rxml_attrs`].
pub fn parse_single_xml_element(xml: &str) -> Option<XmlElement> {
    let mut reader = crate::xml::XmlReader::new();
    let events = reader.feed(xml.as_bytes(), true).ok()?;
    let mut stack: Vec<XmlElement> = Vec::new();
    let mut root: Option<XmlElement> = None;
    for ev in events {
        match ev {
            rxml::Event::XmlDeclaration(..) => {}
            rxml::Event::StartElement(_, (ns, name), attrs) => {
                stack.push(XmlElement {
                    namespace: ns.as_str().to_owned(),
                    name: name.as_str().to_owned(),
                    attrs: collect_rxml_attrs(attrs),
                    children: Vec::new(),
                });
            }
            rxml::Event::Text(_, text) => {
                if let Some(top) = stack.last_mut() {
                    top.children.push(XmlNode::Text(text.as_str().to_owned()));
                }
            }
            rxml::Event::EndElement(..) => {
                if let Some(finished) = stack.pop() {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(XmlNode::Element(finished));
                    } else {
                        if root.is_some() {
                            return None;
                        }
                        root = Some(finished);
                    }
                }
            }
        }
    }
    if !stack.is_empty() {
        return None;
    }
    root
}

/// Injects an XEP-0203 `<delay xmlns="urn:xmpp:delay" from="..." stamp="..."/>`
/// direct child element into an offline `<message>` stanza:
/// - Inspects ONLY direct children of `<message>` (body text and nested
///   `<forwarded>` elements cannot suppress or bypass delay stamping).
/// - Strips any forged direct-child `<delay>` whose `from` equals `domain`
///   and replaces it with the server's authentic UTC timestamp.
pub fn inject_offline_delay(stanza_xml: &str, domain: &str, created_at_ms: i64) -> String {
    let stamp = format_utc_xep0082(created_at_ms);
    let Some(mut el) = parse_single_xml_element(stanza_xml) else {
        return stanza_xml.to_owned();
    };
    if el.name != "message" {
        return stanza_xml.to_owned();
    }

    // Remove any forged direct-child <delay> claiming to be from this server domain.
    el.children.retain(|node| {
        !matches!(
            node,
            XmlNode::Element(child)
                if child.name == "delay"
                    && child.namespace == NS_DELAY
                    && child.attr("from") == Some(domain)
        )
    });

    el.children.push(XmlNode::Element(XmlElement {
        namespace: NS_DELAY.to_owned(),
        name: "delay".to_owned(),
        attrs: vec![
            ("from".to_owned(), domain.to_owned()),
            ("stamp".to_owned(), stamp),
        ],
        children: Vec::new(),
    }));

    el.to_xml().unwrap_or_else(|_| stanza_xml.to_owned())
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
        return handle_sm_nonza(ctx, state, stanza).await;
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

async fn handle_sm_nonza(
    ctx: &HandlerContext,
    state: &mut SessionState,
    stanza: &XmlElement,
) -> Vec<String> {
    match stanza.name.as_str() {
        "enable" => {
            let resume = stanza
                .attr("resume")
                .is_some_and(|v| v == "true" || v == "1");
            let limits = ctx
                .services
                .sm_registry
                .as_ref()
                .map_or_else(sm::SmLimits::default, |r| r.limits());
            match sm::SmSession::enable_with_limits(state.full_jid.clone(), resume, limits) {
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
                match sm_sess.handle_ack_checked(h) {
                    Ok(acked_offline_ids) => {
                        if !acked_offline_ids.is_empty()
                            && let Err(err) = ctx
                                .store
                                .delete_offline_ids(&state.bare_jid(), &acked_offline_ids)
                                .await
                        {
                            tracing::error!(
                                error = %err,
                                jid = %state.full_jid,
                                count = acked_offline_ids.len(),
                                "failed to delete SM-acknowledged offline messages"
                            );
                        }
                    }
                    Err(error_xml) => return vec![error_xml],
                }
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
            match registry.resume_checked(previd, &bare, client_h, Instant::now()) {
                sm::ResumeOutcome::Resumed {
                    session,
                    replay,
                    pending,
                    pending_presence,
                    acked_offline_ids,
                    resumed_xml,
                    eviction,
                } => {
                    if !eviction.hibernated.is_empty() {
                        let _ = sm::persist_sessions_to_offline(
                            ctx.store.as_ref(),
                            eviction.hibernated,
                            ctx.muc_domain.as_deref(),
                        )
                        .await;
                    }
                    if !acked_offline_ids.is_empty()
                        && let Err(err) = ctx
                            .store
                            .delete_offline_ids(&bare, &acked_offline_ids)
                            .await
                    {
                        tracing::error!(
                            error = %err,
                            jid = %state.full_jid,
                            count = acked_offline_ids.len(),
                            "failed to delete offline messages acked in <resume>"
                        );
                    }
                    let mut out = vec![resumed_xml];
                    out.extend(replay.into_iter().map(|(_, e)| e.stanza_xml));
                    out.extend(pending.into_iter().map(|e| e.stanza_xml));
                    out.extend(pending_presence);
                    state.sm_session = Some(*session);
                    out
                }
                sm::ResumeOutcome::Failed {
                    failed_xml,
                    eviction,
                } => {
                    if !eviction.hibernated.is_empty() {
                        let _ = sm::persist_sessions_to_offline(
                            ctx.store.as_ref(),
                            eviction.hibernated,
                            ctx.muc_domain.as_deref(),
                        )
                        .await;
                    }
                    vec![failed_xml]
                }
                sm::ResumeOutcome::HandledCountTooHigh {
                    error_xml,
                    mut session,
                    eviction,
                } => {
                    let _ = sm::persist_session_to_offline(
                        ctx.store.as_ref(),
                        &mut session,
                        ctx.muc_domain.as_deref(),
                    )
                    .await;
                    if !eviction.hibernated.is_empty() {
                        let _ = sm::persist_sessions_to_offline(
                            ctx.store.as_ref(),
                            eviction.hibernated,
                            ctx.muc_domain.as_deref(),
                        )
                        .await;
                    }
                    vec![error_xml]
                }
            }
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_offline_delay_ignores_body_and_replaces_forged_domain_delay() {
        let domain = "example.com";
        let known_ms = 1_767_225_600_000_i64; // 2026-01-01T00:00:00Z

        let has_authentic_delay = |xml: &str| -> bool {
            parse_single_xml_element(xml).is_some_and(|el| {
                let matches: Vec<&XmlElement> = el
                    .children
                    .iter()
                    .filter_map(|n| match n {
                        XmlNode::Element(c)
                            if c.name == "delay"
                                && c.namespace == NS_DELAY
                                && c.attr("from") == Some(domain) =>
                        {
                            Some(c)
                        }
                        _ => None,
                    })
                    .collect();
                matches.len() == 1 && matches[0].attr("stamp") == Some("2026-01-01T00:00:00Z")
            })
        };

        // 1. Text body mentioning urn:xmpp:delay MUST still get server <delay>.
        let body_msg = "<message><body>about urn:xmpp:delay</body></message>";
        let out1 = inject_offline_delay(body_msg, domain, known_ms);
        assert!(
            has_authentic_delay(&out1),
            "missing server delay when body mentions namespace: {out1}"
        );

        // 2. Forged direct-child <delay from="example.com" .../> MUST be removed and replaced.
        let forged = "<message><delay xmlns=\"urn:xmpp:delay\" from=\"example.com\" stamp=\"1999-01-01T00:00:00Z\"/><body>hi</body></message>";
        let out2 = inject_offline_delay(forged, domain, known_ms);
        assert!(
            !out2.contains("1999-01-01T00:00:00Z"),
            "forged domain delay must be removed: {out2}"
        );
        assert!(
            has_authentic_delay(&out2),
            "server delay must be added: {out2}"
        );

        // 3. Nested forwarded delay inside a child element MUST NOT prevent server <delay>.
        let nested = "<message><forwarded xmlns=\"urn:xmpp:forward:0\"><delay xmlns=\"urn:xmpp:delay\" from=\"other.example\" stamp=\"2020-01-01T00:00:00Z\"/><message xmlns=\"jabber:client\"><body>fwd</body></message></forwarded></message>";
        let out3 = inject_offline_delay(nested, domain, known_ms);
        assert!(
            has_authentic_delay(&out3),
            "nested delay must not suppress server offline delay: {out3}"
        );
    }
}
