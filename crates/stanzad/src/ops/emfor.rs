//! Optional `emfor` zero-hop health state reader adapter.
//!
//! When disabled, [`NoopEmforHealth`] introduces zero runtime overhead.

use std::sync::Arc;

use crate::ops::HealthStatus;

/// Configuration for optional `emfor` health integration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EmforConfig {
    pub enabled: bool,
    pub lmdb_path: Option<String>,
}

/// Trait abstracting local `emfor` service health lookups.
pub trait EmforHealthReader: Send + Sync {
    fn service_health(&self, service_key: &str) -> HealthStatus;
}

/// Zero-overhead default reader treating endpoints as healthy when `emfor` is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopEmforHealth;

impl EmforHealthReader for NoopEmforHealth {
    fn service_health(&self, _service_key: &str) -> HealthStatus {
        HealthStatus::Healthy
    }
}

/// Selects the first healthy external dependency endpoint (e.g. S3, Push Gateway, `rradius`).
pub struct EmforEndpointSelector {
    reader: Arc<dyn EmforHealthReader>,
}

impl EmforEndpointSelector {
    pub fn new(reader: Arc<dyn EmforHealthReader>) -> Self {
        Self { reader }
    }

    pub fn select<'a>(&self, candidates: &'a [String]) -> Option<&'a str> {
        candidates
            .iter()
            .find(|c| self.reader.service_health(c) == HealthStatus::Healthy)
            .map(String::as_str)
            .or_else(|| {
                candidates
                    .iter()
                    .find(|c| self.reader.service_health(c) == HealthStatus::Degraded)
                    .map(String::as_str)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHealth;

    impl EmforHealthReader for MockHealth {
        fn service_health(&self, service_key: &str) -> HealthStatus {
            match service_key {
                "rradius-1" => HealthStatus::Unhealthy,
                "rradius-2" => HealthStatus::Degraded,
                "rradius-3" => HealthStatus::Healthy,
                _ => HealthStatus::Unhealthy,
            }
        }
    }

    #[test]
    fn selector_prefers_healthy_then_degraded() {
        let selector = EmforEndpointSelector::new(Arc::new(MockHealth));
        let nodes = vec![
            "rradius-1".to_string(),
            "rradius-2".to_string(),
            "rradius-3".to_string(),
        ];
        assert_eq!(selector.select(&nodes), Some("rradius-3"));

        let degraded_only = vec!["rradius-1".to_string(), "rradius-2".to_string()];
        assert_eq!(selector.select(&degraded_only), Some("rradius-2"));

        let all_down = vec!["rradius-1".to_string()];
        assert_eq!(selector.select(&all_down), None);
    }

    #[test]
    fn noop_reader_returns_healthy() {
        let selector = EmforEndpointSelector::new(Arc::new(NoopEmforHealth));
        let nodes = vec!["s3-primary".to_string()];
        assert_eq!(selector.select(&nodes), Some("s3-primary"));
    }
}
