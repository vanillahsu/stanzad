use std::error::Error;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;

#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Sanitized TOML parse error containing line/column and reason only (never
    /// the raw offending source line, which could expose secrets).
    Parse {
        message: String,
    },
    Validation(String),
}

/// Maps raw TOML/serde error messages to safe static categories so user input
/// values, secret strings, or secret-looking unknown field names are NEVER echoed.
fn classify_toml_error_reason(reason: &str) -> String {
    if reason.starts_with("invalid value:")
        || reason.contains("out of range")
        || reason.contains("number too")
    {
        return "numeric value out of allowed range".to_string();
    }
    if reason.starts_with("invalid type:") {
        let expected_kind = reason
            .rsplit_once(", expected ")
            .map(|(_, tail)| {
                if tail.starts_with("a string") {
                    "expected a string"
                } else if tail.starts_with("a boolean") {
                    "expected a boolean"
                } else if tail.starts_with("a map")
                    || tail.starts_with("struct ")
                    || tail.starts_with("a table")
                {
                    "expected a table"
                } else if tail.starts_with("a sequence") {
                    "expected an array"
                } else if tail.starts_with('u')
                    || tail.starts_with('i')
                    || tail.starts_with("usize")
                    || tail.starts_with("isize")
                    || tail.starts_with("an integer")
                {
                    "expected an integer"
                } else if tail.starts_with("f32")
                    || tail.starts_with("f64")
                    || tail.starts_with("a float")
                {
                    "expected a number"
                } else {
                    "type mismatch"
                }
            })
            .unwrap_or("type mismatch");
        return format!("invalid value type ({expected_kind})");
    }
    if reason.starts_with("unknown field ") {
        // Never echo any substring of the unknown field name; only emit a static
        // schema field list if every character matches strict ASCII snake_case syntax.
        if let Some((_, allowed)) = reason.rsplit_once(", expected one of ")
            && allowed.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'_' | b'`' | b',' | b' ')
            })
        {
            return format!("unknown field; expected one of {allowed}");
        }
        return "unknown field".to_string();
    }
    if reason.starts_with("missing field ") {
        return "missing required configuration field".to_string();
    }
    if reason.starts_with("duplicate key") {
        return "duplicate configuration key".to_string();
    }
    "malformed TOML syntax".to_string()
}

/// Formats a TOML parse error using only line/column numbers and a sanitized
/// error category — never copying the offending source line or raw input values.
pub(crate) fn sanitize_toml_parse_error(
    input: &str,
    reason: &str,
    span: Option<std::ops::Range<usize>>,
) -> String {
    let safe_reason = classify_toml_error_reason(reason);
    if let Some(range) = span {
        let offset = input.floor_char_boundary(range.start.min(input.len()));
        let prefix = &input[..offset];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = prefix
            .rsplit('\n')
            .next()
            .map_or(1, |l| l.chars().count() + 1);
        format!("TOML error at line {line}, column {col}: {safe_reason}")
    } else {
        format!("TOML error: {safe_reason}")
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to read config '{}': {source}", path.display())
            }
            Self::Parse { message } => write!(f, "failed to parse TOML config: {message}"),
            Self::Validation(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse { .. } | Self::Validation(_) => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    pub metrics: MetricsConfig,
    pub shutdown: ShutdownConfig,
    pub storage: StorageConfig,
    pub cluster: ClusterConfig,
    pub http_upload: HttpUploadConfig,
    pub push: PushConfig,
    pub websocket: WebSocketConfig,
    pub s2s: S2sConfig,
    pub sm: SmConfig,
    pub auth: AuthConfig,
    pub admin: AdminConfig,
    pub backup: BackupConfig,
}

/// Automatic local SQLite backup scheduling and retention settings.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct BackupConfig {
    /// Whether `stanzad serve` runs automatic periodic backups (default true).
    pub enabled: bool,
    /// Interval between automatic backups in hours (1..=8760, default 24).
    pub interval_hours: u64,
    /// Days to retain expired local backup files after a new backup succeeds (1..=3650, default 7).
    pub keep_days: u64,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: 24,
            keep_days: 7,
        }
    }
}

/// Platform `sockaddr_un.sun_path` byte limit (excluding trailing NUL).
#[cfg(target_os = "linux")]
pub const MAX_UNIX_SUN_PATH_BYTES: usize = 107;
/// Platform `sockaddr_un.sun_path` byte limit (excluding trailing NUL).
#[cfg(not(target_os = "linux"))]
pub const MAX_UNIX_SUN_PATH_BYTES: usize = 103;

/// Local-only Unix domain socket configuration for online `user add` / `user passwd`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct AdminConfig {
    /// Whether `stanzad server` listens on the local admin Unix domain socket.
    pub enabled: bool,
    /// Optional explicit Unix socket path. Defaults to `<storage.data_dir>/admin/stanzad-admin.sock`.
    pub socket_path: Option<PathBuf>,
    /// Maximum concurrent local admin connections (default 8).
    pub max_connections: usize,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            socket_path: None,
            max_connections: 8,
        }
    }
}

/// Authentication hardening settings: persistent dummy salt secret, unified
/// SCRAM iteration count, and two-tier login failure rate limiting.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    /// Optional explicit persistent secret for HMAC-derived dummy SCRAM salts.
    /// When empty, derived from `storage.secret_api`.
    pub dummy_salt_secret: String,
    /// Unified PBKDF2-HMAC-SHA-256 iteration count for `user add`, `user passwd`,
    /// and dummy nonexistent-account SCRAM challenges (default 600000, min 4096).
    pub scram_iterations: u32,
    pub rate_limit: AuthRateLimitConfig,
}

/// Default PBKDF2-HMAC-SHA-256 iteration count for new SCRAM accounts and dummy challenges.
pub const DEFAULT_AUTH_SCRAM_ITERATIONS: u32 = 600_000;

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            dummy_salt_secret: String::new(),
            scram_iterations: DEFAULT_AUTH_SCRAM_ITERATIONS,
            rate_limit: AuthRateLimitConfig::default(),
        }
    }
}

/// Two-tier login failure rate limiting (per-IP `/64` for IPv6 + per-`(IP, account)`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct AuthRateLimitConfig {
    pub enabled: bool,
    pub ip_max_failures: u32,
    pub ip_window_secs: u64,
    pub pair_max_failures: u32,
    pub pair_window_secs: u64,
    pub max_entries: usize,
}

impl Default for AuthRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ip_max_failures: 20,
            ip_window_secs: 60,
            pair_max_failures: 5,
            pair_window_secs: 300,
            max_entries: 65_536,
        }
    }
}

/// Storage quotas and deterministic batched retention cleanup configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct RetentionConfig {
    /// Max queued offline messages per local account (0 = unlimited).
    pub offline_max_per_user: usize,
    /// Optional offline message TTL in days (0 = disabled).
    pub offline_ttl_days: u64,
    /// Max MAM rows per user (0 = unlimited by default).
    pub mam_max_per_user: usize,
    /// Optional MAM TTL in days (0 = disabled by default).
    pub mam_ttl_days: u64,
    /// Max MUC history messages per room (0 = unlimited; default 500, evicts oldest).
    pub muc_history_max_per_room: usize,
    /// Optional MUC history TTL in days (0 = disabled by default).
    pub muc_history_ttl_days: u64,
    /// Interval between background cleanup passes (seconds).
    pub cleanup_interval_secs: u64,
    /// Maximum rows deleted per Raft batch (default 256).
    pub cleanup_batch_size: usize,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            offline_max_per_user: 2000,
            offline_ttl_days: 0,
            mam_max_per_user: 0,
            mam_ttl_days: 0,
            muc_history_max_per_room: 500,
            muc_history_ttl_days: 0,
            cleanup_interval_secs: 300,
            cleanup_batch_size: 256,
        }
    }
}

/// XEP-0198 Stream Management limits and timing configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SmConfig {
    pub max_unacked: usize,
    pub max_unacked_bytes: usize,
    pub max_global_bytes: usize,
    pub max_resumed_per_account: usize,
    pub max_resumed_sessions: usize,
    pub ttl_secs: u64,
    pub request_every: u32,
    pub ack_idle_ms: u64,
    pub ack_timeout_secs: u64,
}

impl Default for SmConfig {
    fn default() -> Self {
        Self {
            max_unacked: 1024,
            max_unacked_bytes: 16 * 1024 * 1024,
            max_global_bytes: 256 * 1024 * 1024,
            max_resumed_per_account: 8,
            max_resumed_sessions: 4096,
            ttl_secs: 300,
            request_every: 16,
            ack_idle_ms: 5000,
            ack_timeout_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct S2sConfig {
    pub enabled: bool,
    pub bind: String,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
    pub max_connections: usize,
}

impl Default for S2sConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "127.0.0.1:5270".to_string(),
            cert_path: None,
            key_path: None,
            ca_path: None,
            max_connections: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub bind: String,
    pub peers: Vec<String>,
    pub ca_path: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub rpc_timeout_ms: u64,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "127.0.0.1:8300".to_string(),
            peers: Vec::new(),
            ca_path: None,
            cert_path: None,
            key_path: None,
            rpc_timeout_ms: 1000,
        }
    }
}

/// Maximum AWS SigV4 presigned URL lifetime (7 days).
pub const MAX_SIGV4_TTL_SECS: u64 = 604_800;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct HttpUploadConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub max_file_bytes: u64,
    /// Presigned PUT URL lifetime in seconds (default 300, max 604800).
    pub put_url_ttl_secs: u64,
    /// Presigned GET URL lifetime in seconds (default 604800 = 7 days, max 604800).
    pub get_url_ttl_secs: u64,
    /// Optional public base URL for unsigned GET links (e.g. `https://files.example.com/uploads`).
    /// When set, `<get>` uses `{public_get_base_url}/{object_key}` instead of a 7-day presigned GET URL.
    pub public_get_base_url: Option<String>,
    /// Deprecated legacy alias for `put_url_ttl_secs` (kept for backwards compatibility).
    pub url_ttl_secs: Option<u64>,
    pub allowed_mime_prefixes: Vec<String>,
}

impl HttpUploadConfig {
    /// Returns the effective PUT URL TTL, honoring legacy `url_ttl_secs` when set.
    pub fn effective_put_ttl_secs(&self) -> u64 {
        self.url_ttl_secs.unwrap_or(self.put_url_ttl_secs)
    }
}

impl Default for HttpUploadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "stanzad".to_string(),
            region: "us-east-1".to_string(),
            access_key: String::new(),
            secret_key: String::new(),
            max_file_bytes: 20 * 1024 * 1024,
            put_url_ttl_secs: 300,
            get_url_ttl_secs: MAX_SIGV4_TTL_SECS,
            public_get_base_url: None,
            url_ttl_secs: None,
            allowed_mime_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PushConfig {
    pub enabled: bool,
    pub queue_capacity: usize,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_capacity: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct WebSocketConfig {
    pub enabled: bool,
    pub bind: String,
    pub path: String,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "127.0.0.1:5280".to_string(),
            path: "/xmpp-websocket".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    pub domain: String,
    pub bind: String,
    pub direct_tls_bind: Option<String>,
    pub max_connections: usize,
    pub tls: TlsConfig,
    pub proxy_protocol: ProxyProtocolConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            domain: "localhost".to_string(),
            bind: "127.0.0.1:5222".to_string(),
            direct_tls_bind: None,
            max_connections: 4096,
            tls: TlsConfig::default(),
            proxy_protocol: ProxyProtocolConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyProtocolConfig {
    pub enabled: bool,
    pub trusted_proxies: Vec<String>,
    pub header_timeout_ms: u64,
}

impl Default for ProxyProtocolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted_proxies: Vec::new(),
            header_timeout_ms: 2000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct LoggingConfig {
    pub level: String,
    pub dir: Option<PathBuf>,
    pub file_name: Option<String>,
    pub json: bool,
    pub flush_timeout_ms: u64,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            dir: None,
            file_name: None,
            json: false,
            flush_timeout_ms: 2000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub bind: String,
    pub max_connections: usize,
    pub read_timeout_ms: u64,
    pub write_timeout_ms: u64,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1:9100".to_string(),
            max_connections: 64,
            read_timeout_ms: 3000,
            write_timeout_ms: 3000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ShutdownConfig {
    pub drain_timeout_ms: u64,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            drain_timeout_ms: 15_000,
        }
    }
}

pub const DEV_SECRET_RAFT: &str = "stanzad-dev-raft-secret-change-me";
pub const DEV_SECRET_API: &str = "stanzad-dev-api-secret-change-me!";
pub const MIN_STORAGE_SECRET_LEN: usize = 16;

fn is_weak_or_placeholder_secret(secret: &str, dev_default: &str) -> bool {
    let trimmed = secret.trim();
    if trimmed.is_empty() || trimmed == dev_default || trimmed.len() < MIN_STORAGE_SECRET_LEN {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.contains("REPLACE_WITH_") || upper.contains("CHANGE_ME") || upper.contains("CHANGEME")
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub raft_addr: String,
    pub api_addr: String,
    /// Optional explicit IP address to bind the Raft listener on (supports IPv4
    /// and IPv6 such as `::1` or `[::1]`). When omitted, binds to loopback.
    pub listen_addr_raft: Option<String>,
    /// Optional explicit IP address to bind the API listener on (supports IPv4
    /// and IPv6 such as `::1` or `[::1]`). When omitted, binds to loopback.
    pub listen_addr_api: Option<String>,
    pub secret_raft: String,
    pub secret_api: String,
    pub allow_insecure_dev_secrets: bool,
    pub retention: RetentionConfig,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data/hiqlite"),
            raft_addr: "127.0.0.1:8100".to_string(),
            api_addr: "127.0.0.1:8200".to_string(),
            listen_addr_raft: None,
            listen_addr_api: None,
            secret_raft: DEV_SECRET_RAFT.to_string(),
            secret_api: DEV_SECRET_API.to_string(),
            allow_insecure_dev_secrets: false,
            retention: RetentionConfig::default(),
        }
    }
}

impl Config {
    /// Returns the effective Unix domain socket path for `[admin]`:
    /// `admin.socket_path` when explicitly configured, otherwise
    /// `<storage.data_dir>/admin/stanzad-admin.sock`.
    pub fn effective_admin_socket_path(&self) -> PathBuf {
        self.admin.socket_path.clone().unwrap_or_else(|| {
            self.storage
                .data_dir
                .join("admin")
                .join("stanzad-admin.sock")
        })
    }

    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input).map_err(|source| ConfigError::Parse {
            message: sanitize_toml_parse_error(input, source.message(), source.span()),
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.domain.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.domain must not be empty".to_string(),
            ));
        }
        self.server.bind.parse::<SocketAddr>().map_err(|err| {
            ConfigError::Validation(format!(
                "server.bind '{}' is not a valid socket address: {err}",
                self.server.bind
            ))
        })?;
        if let Some(ref direct_bind) = self.server.direct_tls_bind {
            direct_bind.parse::<SocketAddr>().map_err(|err| {
                ConfigError::Validation(format!(
                    "server.direct_tls_bind '{direct_bind}' is not a valid socket address: {err}"
                ))
            })?;
        }
        match (&self.server.tls.cert_path, &self.server.tls.key_path) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(ConfigError::Validation(
                    "server.tls.cert_path and server.tls.key_path must both be set".to_string(),
                ));
            }
            (None, None) if self.server.direct_tls_bind.is_some() => {
                return Err(ConfigError::Validation(
                    "server.tls.cert_path and server.tls.key_path are required when server.direct_tls_bind is set"
                        .to_string(),
                ));
            }
            _ => {}
        }
        for cidr in &self.server.proxy_protocol.trusted_proxies {
            cidr.parse::<IpNet>().map_err(|err| {
                ConfigError::Validation(format!(
                    "server.proxy_protocol.trusted_proxies entry '{cidr}' is not a valid CIDR: {err}"
                ))
            })?;
        }
        if self.server.proxy_protocol.enabled && self.server.proxy_protocol.header_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "server.proxy_protocol.header_timeout_ms must be greater than 0".to_string(),
            ));
        }
        if self.server.max_connections == 0 {
            return Err(ConfigError::Validation(
                "server.max_connections must be greater than 0".to_string(),
            ));
        }
        if self.logging.level.trim().is_empty() {
            return Err(ConfigError::Validation(
                "logging.level must not be empty".to_string(),
            ));
        }
        EnvFilter::try_new(&self.logging.level).map_err(|err| {
            ConfigError::Validation(format!(
                "logging.level '{}' is invalid: {err}",
                self.logging.level
            ))
        })?;
        if self.logging.flush_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "logging.flush_timeout_ms must be greater than 0".to_string(),
            ));
        }
        if self.metrics.enabled {
            self.metrics.bind.parse::<SocketAddr>().map_err(|err| {
                ConfigError::Validation(format!(
                    "metrics.bind '{}' is not a valid socket address: {err}",
                    self.metrics.bind
                ))
            })?;
            if self.metrics.max_connections == 0 {
                return Err(ConfigError::Validation(
                    "metrics.max_connections must be greater than 0".to_string(),
                ));
            }
            if self.metrics.read_timeout_ms == 0 || self.metrics.write_timeout_ms == 0 {
                return Err(ConfigError::Validation(
                    "metrics read/write timeouts must be greater than 0".to_string(),
                ));
            }
        }
        if self.shutdown.drain_timeout_ms == 0 {
            return Err(ConfigError::Validation(
                "shutdown.drain_timeout_ms must be greater than 0".to_string(),
            ));
        }
        if self.s2s.enabled {
            self.s2s.bind.parse::<SocketAddr>().map_err(|err| {
                ConfigError::Validation(format!(
                    "s2s.bind '{}' is not a valid socket address: {err}",
                    self.s2s.bind
                ))
            })?;
            if self.s2s.cert_path.is_none() || self.s2s.key_path.is_none() {
                return Err(ConfigError::Validation(
                    "s2s.cert_path and s2s.key_path are required when s2s.enabled = true"
                        .to_string(),
                ));
            }
            if self.s2s.max_connections == 0 {
                return Err(ConfigError::Validation(
                    "s2s.max_connections must be greater than 0".to_string(),
                ));
            }
        }
        for (field, raw_opt) in [
            ("storage.listen_addr_raft", &self.storage.listen_addr_raft),
            ("storage.listen_addr_api", &self.storage.listen_addr_api),
        ] {
            if let Some(raw) = raw_opt {
                let stripped = raw.trim().trim_matches(['[', ']']);
                if stripped.parse::<std::net::IpAddr>().is_err() {
                    return Err(ConfigError::Validation(format!(
                        "{field} '{raw}' must be a valid IPv4 or IPv6 address"
                    )));
                }
            }
        }
        if !self.storage.allow_insecure_dev_secrets {
            if is_weak_or_placeholder_secret(&self.storage.secret_raft, DEV_SECRET_RAFT) {
                return Err(ConfigError::Validation(format!(
                    "storage.secret_raft must be at least {MIN_STORAGE_SECRET_LEN} characters and not a default/placeholder secret (or set storage.allow_insecure_dev_secrets = true for local dev)"
                )));
            }
            if is_weak_or_placeholder_secret(&self.storage.secret_api, DEV_SECRET_API) {
                return Err(ConfigError::Validation(format!(
                    "storage.secret_api must be at least {MIN_STORAGE_SECRET_LEN} characters and not a default/placeholder secret (or set storage.allow_insecure_dev_secrets = true for local dev)"
                )));
            }
        }
        if self.sm.max_unacked == 0
            || self.sm.max_unacked_bytes == 0
            || self.sm.max_global_bytes == 0
            || self.sm.max_resumed_per_account == 0
            || self.sm.max_resumed_sessions == 0
            || self.sm.ttl_secs == 0
            || self.sm.request_every == 0
            || self.sm.ack_idle_ms == 0
            || self.sm.ack_timeout_secs == 0
        {
            return Err(ConfigError::Validation(
                "sm limits, ttl_secs, request_every, ack_idle_ms, and ack_timeout_secs must all be greater than 0"
                    .to_string(),
            ));
        }
        let min_unacked_bytes = crate::xml::MAX_STANZA_BYTES + 1024;
        if self.sm.max_unacked_bytes < min_unacked_bytes {
            return Err(ConfigError::Validation(format!(
                "sm.max_unacked_bytes must be at least {min_unacked_bytes} (MAX_STANZA_BYTES + 1024 headroom)"
            )));
        }
        if self.sm.max_global_bytes < self.sm.max_unacked_bytes {
            return Err(ConfigError::Validation(
                "sm.max_global_bytes must be greater than or equal to sm.max_unacked_bytes"
                    .to_string(),
            ));
        }
        if usize::try_from(self.sm.request_every).unwrap_or(usize::MAX) > self.sm.max_unacked {
            return Err(ConfigError::Validation(
                "sm.request_every must be less than or equal to sm.max_unacked".to_string(),
            ));
        }
        let eff_put_ttl = self.http_upload.effective_put_ttl_secs();
        if eff_put_ttl == 0 || eff_put_ttl > MAX_SIGV4_TTL_SECS {
            return Err(ConfigError::Validation(format!(
                "http_upload.put_url_ttl_secs must be between 1 and {MAX_SIGV4_TTL_SECS}"
            )));
        }
        if self.http_upload.get_url_ttl_secs == 0
            || self.http_upload.get_url_ttl_secs > MAX_SIGV4_TTL_SECS
        {
            return Err(ConfigError::Validation(format!(
                "http_upload.get_url_ttl_secs must be between 1 and {MAX_SIGV4_TTL_SECS}"
            )));
        }
        if self.auth.scram_iterations < 4096 {
            return Err(ConfigError::Validation(
                "auth.scram_iterations must be at least 4096".to_string(),
            ));
        }
        if self.admin.enabled {
            if self.admin.max_connections == 0 {
                return Err(ConfigError::Validation(
                    "admin.max_connections must be greater than 0".to_string(),
                ));
            }
            let sock_path = self.effective_admin_socket_path();
            if sock_path.parent().is_none_or(|p| p.as_os_str().is_empty()) {
                return Err(ConfigError::Validation(format!(
                    "admin.socket_path '{}' must include a parent directory (e.g. '/run/stanzad/admin.sock')",
                    sock_path.display()
                )));
            }
            let path_bytes = sock_path.as_os_str().as_encoded_bytes().len();
            if path_bytes > MAX_UNIX_SUN_PATH_BYTES {
                return Err(ConfigError::Validation(format!(
                    "admin Unix socket path '{}' is {} bytes, exceeding OS sun_path limit of {} bytes; set a shorter [admin] socket_path (e.g. '/run/stanzad/admin.sock') or disable online admin with [admin] enabled = false",
                    sock_path.display(),
                    path_bytes,
                    MAX_UNIX_SUN_PATH_BYTES
                )));
            }
        }
        if self.storage.retention.cleanup_batch_size == 0
            || self.storage.retention.cleanup_interval_secs == 0
        {
            return Err(ConfigError::Validation(
                "storage.retention.cleanup_batch_size and cleanup_interval_secs must be greater than 0"
                    .to_string(),
            ));
        }
        if self.auth.rate_limit.enabled
            && (self.auth.rate_limit.ip_max_failures == 0
                || self.auth.rate_limit.ip_window_secs == 0
                || self.auth.rate_limit.pair_max_failures == 0
                || self.auth.rate_limit.pair_window_secs == 0
                || self.auth.rate_limit.max_entries == 0)
        {
            return Err(ConfigError::Validation(
                "auth.rate_limit limits, windows, and max_entries must be greater than 0"
                    .to_string(),
            ));
        }
        if !(1..=8760).contains(&self.backup.interval_hours) {
            return Err(ConfigError::Validation(
                "backup.interval_hours must be between 1 and 8760".to_string(),
            ));
        }
        if !(1..=3650).contains(&self.backup.keep_days) {
            return Err(ConfigError::Validation(
                "backup.keep_days must be between 1 and 3650".to_string(),
            ));
        }
        Ok(())
    }

    /// Generates a JSON Schema for [`Config`] with sensitive fields (`secret`,
    /// `password`, `key`) marked `x-sensitive: true` and any default values removed.
    pub fn json_schema_redacted() -> Result<String, String> {
        let schema = schemars::schema_for!(Config);
        let mut value = serde_json::to_value(&schema)
            .map_err(|e| format!("failed to convert schema to JSON: {e}"))?;
        redact_sensitive_schema_fields(&mut value);
        serde_json::to_string_pretty(&value)
            .map_err(|e| format!("failed to serialize JSON schema: {e}"))
    }
}

fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("secret") || lower.contains("password") || lower.contains("key")
}

fn redact_sensitive_schema_fields(node: &mut serde_json::Value) {
    match node {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::Object(props)) = map.get_mut("properties") {
                for (name, prop_val) in props.iter_mut() {
                    if is_sensitive_field_name(name)
                        && let serde_json::Value::Object(prop_map) = prop_val
                    {
                        prop_map.remove("default");
                        prop_map.insert("x-sensitive".to_string(), serde_json::Value::Bool(true));
                    }
                    redact_sensitive_schema_fields(prop_val);
                }
            }
            if let Some(default_val) = map.get_mut("default") {
                redact_sensitive_defaults(default_val);
            }
            for (k, v) in map.iter_mut() {
                if k != "properties" && k != "default" {
                    redact_sensitive_schema_fields(v);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_sensitive_schema_fields(item);
            }
        }
        _ => {}
    }
}

fn redact_sensitive_defaults(node: &mut serde_json::Value) {
    match node {
        serde_json::Value::Object(map) => {
            map.retain(|k, _| !is_sensitive_field_name(k));
            for v in map.values_mut() {
                redact_sensitive_defaults(v);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_sensitive_defaults(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    #[test]
    fn valid_toml_parses_and_preserves_order() -> Result<(), String> {
        let raw = r#"
[server]
domain = "example.com"
bind = "127.0.0.1:5222"
max_connections = 1024

[logging]
level = "debug"
flush_timeout_ms = 1500

[metrics]
enabled = true
bind = "127.0.0.1:9100"

[shutdown]
drain_timeout_ms = 5000

[storage]
secret_raft = "prod-raft-secret-0123456789abcdef"
secret_api = "prod-api-secret-0123456789abcdef"
"#;
        let cfg = Config::from_toml_str(raw).must()?;
        assert_eq!(cfg.server.domain, "example.com");
        assert_eq!(cfg.server.max_connections, 1024);
        assert_eq!(cfg.logging.level, "debug");
        assert_eq!(cfg.shutdown.drain_timeout_ms, 5000);

        let value: toml::Value = toml::from_str(raw).must()?;
        let table = value.as_table().must()?;
        let keys: Vec<&str> = table.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["server", "logging", "metrics", "shutdown", "storage"]
        );
        Ok(())
    }

    #[test]
    fn default_or_empty_storage_secrets_rejected_unless_allowed() -> Result<(), String> {
        let missing_storage = "[server]\ndomain = \"example.com\"\n";
        let err = Config::from_toml_str(missing_storage).must_err()?;
        assert!(err.to_string().contains("storage.secret_raft"));

        let empty_secrets = "[storage]\nsecret_raft = \"\"\nsecret_api = \"\"\n";
        let err = Config::from_toml_str(empty_secrets).must_err()?;
        assert!(err.to_string().contains("storage.secret_raft"));

        let empty_api = "[storage]\nsecret_raft = \"unique-raft-secret\"\nsecret_api = \"\"\n";
        let err = Config::from_toml_str(empty_api).must_err()?;
        assert!(err.to_string().contains("storage.secret_api"));

        let dev_allowed = "[storage]\nallow_insecure_dev_secrets = true\n";
        let cfg = Config::from_toml_str(dev_allowed).must()?;
        assert!(cfg.storage.allow_insecure_dev_secrets);
        Ok(())
    }

    #[test]
    fn unknown_field_is_rejected() -> Result<(), String> {
        let raw = r#"
[server]
domain = "example.com"
bogus_key = true
"#;
        let err = Config::from_toml_str(raw).must_err()?;
        assert!(err.to_string().contains("unknown field"));
        Ok(())
    }

    #[test]
    fn unknown_top_level_section_is_rejected() -> Result<(), String> {
        let raw = r#"
[unexpected]
foo = "bar"
"#;
        let err = Config::from_toml_str(raw).must_err()?;
        assert!(err.to_string().contains("unknown field"));
        Ok(())
    }

    #[test]
    fn s2s_enabled_requires_bind_and_tls_paths() -> Result<(), String> {
        let raw_missing = r#"
[storage]
allow_insecure_dev_secrets = true

[s2s]
enabled = true
bind = "127.0.0.1:5270"
"#;
        let err = Config::from_toml_str(raw_missing).must_err()?;
        assert!(err.to_string().contains("s2s.cert_path"));

        let raw_ok = r#"
[storage]
allow_insecure_dev_secrets = true

[s2s]
enabled = true
bind = "127.0.0.1:5270"
cert_path = "/etc/stanzad/s2s.pem"
key_path = "/etc/stanzad/s2s.key"
max_connections = 64
"#;
        let cfg = Config::from_toml_str(raw_ok).must()?;
        assert!(cfg.s2s.enabled);
        assert_eq!(cfg.s2s.max_connections, 64);
        Ok(())
    }

    #[test]
    fn invalid_bind_address_is_rejected() -> Result<(), String> {
        let raw = r#"
[server]
bind = "not-an-addr"
"#;
        let err = Config::from_toml_str(raw).must_err()?;
        assert!(err.to_string().contains("server.bind"));
        Ok(())
    }

    #[test]
    fn json_schema_redacts_secret_fields() -> Result<(), String> {
        let json_str = Config::json_schema_redacted()?;
        assert!(!json_str.contains(DEV_SECRET_RAFT));
        assert!(!json_str.contains(DEV_SECRET_API));

        let val: serde_json::Value = serde_json::from_str(&json_str).must()?;
        let storage_props = val
            .pointer("/$defs/StorageConfig/properties")
            .ok_or_else(|| "missing StorageConfig properties in schema".to_string())?;
        for field in ["secret_raft", "secret_api"] {
            let prop = storage_props
                .get(field)
                .ok_or_else(|| format!("missing {field} in StorageConfig schema"))?;
            assert_eq!(
                prop.get("x-sensitive"),
                Some(&serde_json::Value::Bool(true))
            );
            assert!(prop.get("default").is_none());
        }
        Ok(())
    }

    #[test]
    fn storage_rejects_placeholder_and_short_secrets_without_leaking() {
        let short_secret = "tiny-pw";
        let toml_short = format!(
            "[storage]\nsecret_raft = \"{short_secret}\"\nsecret_api = \"0123456789abcdef0123456789abcdef\"\n"
        );
        let err_short = match Config::from_toml_str(&toml_short) {
            Ok(_) => panic!("short secret must fail"),
            Err(e) => e.to_string(),
        };
        assert!(err_short.contains("storage.secret_raft"));
        assert!(!err_short.contains(short_secret));

        let placeholder = "REPLACE_WITH_MY_REAL_SECRET_VALUE";
        let toml_ph = format!(
            "[storage]\nsecret_raft = \"0123456789abcdef0123456789abcdef\"\nsecret_api = \"{placeholder}\"\n"
        );
        let err_ph = match Config::from_toml_str(&toml_ph) {
            Ok(_) => panic!("placeholder secret must fail"),
            Err(e) => e.to_string(),
        };
        assert!(err_ph.contains("storage.secret_api"));
        assert!(!err_ph.contains(placeholder));
    }

    #[test]
    fn sm_config_defaults_and_zero_validation() -> Result<(), String> {
        let cfg = Config::from_toml_str("[storage]\nallow_insecure_dev_secrets = true\n").must()?;
        assert_eq!(cfg.sm.max_unacked, 1024);
        assert_eq!(cfg.sm.max_unacked_bytes, 16 * 1024 * 1024);
        assert_eq!(cfg.sm.max_global_bytes, 256 * 1024 * 1024);
        assert_eq!(cfg.sm.max_resumed_per_account, 8);
        assert_eq!(cfg.sm.max_resumed_sessions, 4096);
        assert_eq!(cfg.sm.ttl_secs, 300);
        assert_eq!(cfg.sm.request_every, 16);
        assert_eq!(cfg.sm.ack_idle_ms, 5000);

        for field in [
            "max_unacked",
            "max_unacked_bytes",
            "max_global_bytes",
            "max_resumed_per_account",
            "max_resumed_sessions",
            "ttl_secs",
            "request_every",
            "ack_idle_ms",
        ] {
            let raw =
                format!("[storage]\nallow_insecure_dev_secrets = true\n\n[sm]\n{field} = 0\n");
            let err = Config::from_toml_str(&raw).must_err()?;
            assert!(
                err.to_string().contains("greater than 0"),
                "expected validation error for sm.{field}, got: {err}"
            );
        }
        Ok(())
    }

    #[test]
    fn sm_config_rejects_inconsistent_limits() -> Result<(), String> {
        let too_small_bytes =
            "[storage]\nallow_insecure_dev_secrets = true\n\n[sm]\nmax_unacked_bytes = 1024\n";
        assert!(
            Config::from_toml_str(too_small_bytes).is_err(),
            "max_unacked_bytes < MAX_STANZA_BYTES + headroom must fail"
        );

        let global_lt_session = format!(
            "[storage]\nallow_insecure_dev_secrets = true\n\n[sm]\nmax_unacked_bytes = {}\nmax_global_bytes = {}\n",
            16 * 1024 * 1024,
            8 * 1024 * 1024
        );
        assert!(
            Config::from_toml_str(&global_lt_session).is_err(),
            "max_global_bytes < max_unacked_bytes must fail"
        );

        let req_gt_max = "[storage]\nallow_insecure_dev_secrets = true\n\n[sm]\nmax_unacked = 8\nrequest_every = 16\n";
        assert!(
            Config::from_toml_str(req_gt_max).is_err(),
            "request_every > max_unacked must fail"
        );
        Ok(())
    }
}
