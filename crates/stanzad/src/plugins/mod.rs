//! Sandboxed plugin interfaces and SSRF-safe outbound HTTP policy.

pub mod luau;

use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::Semaphore;

/// Decision returned by a message/stanza filter plugin hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginDecision {
    Allow,
    Reject { reason: String },
}

/// Errors emitted by the sandboxed plugin runtime or SSRF guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginError {
    Disabled,
    CpuTimeout,
    MemoryLimitExceeded,
    SandboxViolation(String),
    SsrfBlocked(String),
    Runtime(String),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("luau plugin feature is not enabled in this build"),
            Self::CpuTimeout => f.write_str("plugin exceeded CPU time budget"),
            Self::MemoryLimitExceeded => f.write_str("plugin exceeded memory limit"),
            Self::SandboxViolation(msg) => write!(f, "plugin sandbox violation: {msg}"),
            Self::SsrfBlocked(msg) => write!(f, "outbound HTTP blocked by SSRF policy: {msg}"),
            Self::Runtime(msg) => write!(f, "plugin runtime error: {msg}"),
        }
    }
}

impl Error for PluginError {}

/// Framing and proxy headers that plugins are strictly forbidden from overriding.
const FORBIDDEN_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "proxy-authorization",
    "proxy-connection",
    "connection",
    "te",
    "upgrade",
];

/// Validated outbound HTTP URL permitted by [`HttpPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUrl {
    pub scheme: String,
    pub host: String,
    pub path: String,
}

/// SSRF-safe outbound HTTP policy enforced for all Luau plugin HTTP calls.
///
/// Always forbids redirects and proxies, blocks dot-segments (including encoded
/// `%2e`), blocks private/loopback/link-local IP literals, forbids framing header
/// overrides, and gates DNS lookups behind a dedicated semaphore.
#[derive(Debug, Clone)]
pub struct HttpPolicy {
    allowlist: Vec<String>,
    dns_semaphore: Arc<Semaphore>,
    allow_redirects: bool,
    use_proxy: bool,
}

impl HttpPolicy {
    pub fn new(allowlist: Vec<String>, max_dns_concurrency: usize) -> Self {
        let normalized = allowlist
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let cap = max_dns_concurrency.max(1);
        Self {
            allowlist: normalized,
            dns_semaphore: Arc::new(Semaphore::new(cap)),
            allow_redirects: false,
            use_proxy: false,
        }
    }

    /// Always `false`: redirects are unconditionally forbidden by SSRF policy.
    pub const fn allow_redirects(&self) -> bool {
        let _ = self.allow_redirects;
        false
    }

    /// Always `false`: proxies are unconditionally forbidden by SSRF policy.
    pub const fn use_proxy(&self) -> bool {
        let _ = self.use_proxy;
        false
    }

    pub fn dns_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.dns_semaphore)
    }

    /// Validates an outbound URL against scheme, dot-segment, IP-range, and allowlist rules.
    pub fn validate_url(&self, raw_url: &str) -> Result<ValidatedUrl, PluginError> {
        if raw_url
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
        {
            return Err(PluginError::SsrfBlocked(
                "URL contains control or whitespace characters".to_string(),
            ));
        }

        let (scheme, rest) = raw_url
            .split_once("://")
            .ok_or_else(|| PluginError::SsrfBlocked("missing URL scheme".to_string()))?;
        let scheme_lower = scheme.to_ascii_lowercase();
        if scheme_lower != "https" && scheme_lower != "http" {
            return Err(PluginError::SsrfBlocked(format!(
                "unsupported scheme '{scheme}'"
            )));
        }

        let (authority, path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, "/"),
        };

        if authority.contains('@') || authority.contains('\\') || authority.is_empty() {
            return Err(PluginError::SsrfBlocked(
                "invalid authority component".to_string(),
            ));
        }

        let path_lower = path.to_ascii_lowercase();
        if path_lower.contains("..")
            || path_lower.contains("%2e")
            || path_lower.contains("/./")
            || path_lower.contains('\\')
        {
            return Err(PluginError::SsrfBlocked(
                "URL path contains forbidden dot-segment or backslash".to_string(),
            ));
        }

        let host_raw = if let Some(after_bracket) = authority.strip_prefix('[') {
            after_bracket
                .split_once(']')
                .map(|(h, _)| h)
                .ok_or_else(|| PluginError::SsrfBlocked("malformed IPv6 host".to_string()))?
        } else {
            authority.split_once(':').map_or(authority, |(h, _)| h)
        };
        let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Err(PluginError::SsrfBlocked("empty host".to_string()));
        }

        if let Ok(ip) = host.parse::<IpAddr>()
            && is_forbidden_ip(ip)
        {
            return Err(PluginError::SsrfBlocked(format!(
                "IP literal '{ip}' is forbidden"
            )));
        }

        if !self.allowlist.iter().any(|allowed| allowed == &host) {
            return Err(PluginError::SsrfBlocked(format!(
                "host '{host}' is not in allowlist"
            )));
        }

        Ok(ValidatedUrl {
            scheme: scheme_lower,
            host,
            path: path.to_string(),
        })
    }

    /// Rejects framing/proxy header overrides such as `Content-Length`, `Transfer-Encoding`,
    /// and `Host`.
    pub fn validate_headers(&self, headers: &[(String, String)]) -> Result<(), PluginError> {
        for (name, value) in headers {
            let lower = name.trim().to_ascii_lowercase();
            if FORBIDDEN_HEADERS.contains(&lower.as_str()) {
                return Err(PluginError::SsrfBlocked(format!(
                    "header '{name}' override is forbidden"
                )));
            }
            if name.chars().any(char::is_control) || value.chars().any(char::is_control) {
                return Err(PluginError::SsrfBlocked(
                    "header contains control characters".to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}
