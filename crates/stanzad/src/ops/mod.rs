//! Operational integrations for external edge services.

pub mod emfor;

/// Health state reported by zero-hop service discovery (e.g. `emfor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    Degraded,
    Unhealthy,
}
