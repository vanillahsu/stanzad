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
    Parse {
        source: toml::de::Error,
    },
    Validation(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to read config '{}': {source}", path.display())
            }
            Self::Parse { source } => write!(f, "failed to parse TOML config: {source}"),
            Self::Validation(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse { source } => Some(source),
            Self::Validation(_) => None,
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
    pub url_ttl_secs: u64,
    pub allowed_mime_prefixes: Vec<String>,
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
            url_ttl_secs: 300,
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub raft_addr: String,
    pub api_addr: String,
    pub secret_raft: String,
    pub secret_api: String,
    pub allow_insecure_dev_secrets: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data/hiqlite"),
            raft_addr: "127.0.0.1:8100".to_string(),
            api_addr: "127.0.0.1:8200".to_string(),
            secret_raft: DEV_SECRET_RAFT.to_string(),
            secret_api: DEV_SECRET_API.to_string(),
            allow_insecure_dev_secrets: false,
        }
    }
}

impl Config {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input).map_err(|source| ConfigError::Parse { source })?;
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
        if !self.storage.allow_insecure_dev_secrets {
            if self.storage.secret_raft.trim().is_empty()
                || self.storage.secret_raft == DEV_SECRET_RAFT
            {
                return Err(ConfigError::Validation(
                    "storage.secret_raft must be set to a non-default secret (or set storage.allow_insecure_dev_secrets = true for local dev)"
                        .to_string(),
                ));
            }
            if self.storage.secret_api.trim().is_empty()
                || self.storage.secret_api == DEV_SECRET_API
            {
                return Err(ConfigError::Validation(
                    "storage.secret_api must be set to a non-default secret (or set storage.allow_insecure_dev_secrets = true for local dev)"
                        .to_string(),
                ));
            }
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
}
