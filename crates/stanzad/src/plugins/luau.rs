//! Sandboxed Luau plugin runtime configuration, policy, and execution wrapper.
//!
//! Removes `require`, `loadstring`, `getfenv`, and `setfenv` before calling
//! `sandbox(true)`, enforces a CPU-time interrupt budget (yielding every 10ms
//! outside `=__mlua_async_poll`), and triggers proactive `gc_collect()` when
//! post-request memory approaches the configured high-water mark.

use std::time::Duration;

use crate::plugins::{HttpPolicy, PluginError};

/// Globals explicitly stripped from every Luau VM before `sandbox(true)`.
pub const REMOVED_GLOBALS: &[&str] = &["require", "loadstring", "getfenv", "setfenv"];

/// Debug source name skipped by the periodic yield check so async polls never
/// yield recursively inside `mlua`.
pub const MLUA_ASYNC_POLL_SOURCE: &str = "=__mlua_async_poll";

/// Runtime configuration for a worker's sandboxed Luau VM.
#[derive(Debug, Clone)]
pub struct LuauConfig {
    pub cpu_budget: Duration,
    pub yield_interval: Duration,
    pub memory_limit_bytes: usize,
    pub gc_high_water_ratio: f64,
    pub http_policy: HttpPolicy,
}

impl Default for LuauConfig {
    fn default() -> Self {
        Self {
            cpu_budget: Duration::from_millis(50),
            yield_interval: Duration::from_millis(10),
            memory_limit_bytes: 16 * 1024 * 1024,
            gc_high_water_ratio: 0.8,
            http_policy: HttpPolicy::new(Vec::new(), 8),
        }
    }
}

impl LuauConfig {
    /// Returns `true` when post-request VM memory usage reaches the high-water
    /// threshold and proactive `gc_collect()` must run.
    pub fn should_gc_collect(&self, used_bytes: usize) -> bool {
        let threshold = (self.memory_limit_bytes as f64 * self.gc_high_water_ratio) as usize;
        used_bytes >= threshold
    }

    /// Returns `true` when the periodic 10ms interrupt should yield.
    /// Explicitly skips `=__mlua_async_poll`.
    pub fn should_yield_at(&self, source_name: &str, elapsed_since_yield: Duration) -> bool {
        source_name != MLUA_ASYNC_POLL_SOURCE && elapsed_since_yield >= self.yield_interval
    }
}

/// Checks whether a source snippet attempts to call or reference a stripped
/// global outside comments and string literals using identifier boundaries.
/// Used by static preflight checks and non-`luau` builds.
pub fn contains_forbidden_global_call(source: &str) -> Option<&'static str> {
    let bytes = source.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        let b = bytes[i];
        // Skip single-line Lua comments (`-- ...`).
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip single/double-quoted string literals.
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Read identifier token.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &source[start..i];
            if let Some(found) = REMOVED_GLOBALS.iter().copied().find(|g| *g == ident) {
                return Some(found);
            }
            continue;
        }
        i += 1;
    }
    None
}

/// Worker-local Luau runtime wrapper.
///
/// When compiled with `--features luau`, executes precompiled bytecode via
/// `mlua` (`deep_clone()` per worker VM, removed globals, `sandbox(true)`,
/// CPU-time interrupt budget, high-water `gc_collect()`). Without the feature,
/// remains zero-overhead and returns [`PluginError::Disabled`] for script runs
/// while keeping SSRF policy enforcement active.
#[derive(Debug, Clone)]
pub struct LuauRuntime {
    config: LuauConfig,
}

impl LuauRuntime {
    pub fn new(config: LuauConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &LuauConfig {
        &self.config
    }

    /// Validates an outbound plugin HTTP request against the configured SSRF policy.
    pub fn validate_http_request(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<(), PluginError> {
        let _ = self.config.http_policy.validate_url(url)?;
        self.config.http_policy.validate_headers(headers)?;
        Ok(())
    }

    /// Executes a message hook script inside the sandbox.
    #[cfg(not(feature = "luau"))]
    pub fn eval_hook(&self, source: &str) -> Result<String, PluginError> {
        if let Some(global) = contains_forbidden_global_call(source) {
            return Err(PluginError::SandboxViolation(format!(
                "global '{global}' is removed from sandbox"
            )));
        }
        Err(PluginError::Disabled)
    }

    #[cfg(feature = "luau")]
    pub fn eval_hook(&self, source: &str) -> Result<String, PluginError> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;

        use mlua::{Lua, VmState};

        let lua = Lua::new();
        lua.set_memory_limit(self.config.memory_limit_bytes)
            .map_err(|e| PluginError::Runtime(e.to_string()))?;

        let globals = lua.globals();
        for name in REMOVED_GLOBALS {
            globals
                .set(*name, mlua::Value::Nil)
                .map_err(|e| PluginError::Runtime(e.to_string()))?;
        }
        lua.sandbox(true)
            .map_err(|e| PluginError::Runtime(e.to_string()))?;

        let func = lua
            .load(source)
            .into_function()
            .map_err(|e| PluginError::Runtime(e.to_string()))?;
        let cloned = func
            .deep_clone()
            .map_err(|e| PluginError::Runtime(e.to_string()))?;

        let started = Instant::now();
        let last_yield = std::sync::Mutex::new(started);
        let timed_out = Arc::new(AtomicBool::new(false));
        let timed_out_flag = Arc::clone(&timed_out);
        let cpu_budget = self.config.cpu_budget;
        let yield_interval = self.config.yield_interval;

        lua.set_interrupt(move |vm| {
            if timed_out_flag.load(Ordering::Relaxed) || started.elapsed() >= cpu_budget {
                timed_out_flag.store(true, Ordering::Relaxed);
                return Err(mlua::Error::runtime("CPU time budget exceeded"));
            }
            let src = vm
                .inspect_stack(0, |d| d.source().source.map(|s| s.into_owned()))
                .flatten()
                .unwrap_or_default();
            if src != MLUA_ASYNC_POLL_SOURCE
                && let Ok(mut last) = last_yield.lock()
                && last.elapsed() >= yield_interval
            {
                *last = Instant::now();
                return Ok(VmState::Yield);
            }
            Ok(VmState::Continue)
        });

        let res: Result<String, mlua::Error> = cloned.call(());

        if self.config.should_gc_collect(lua.used_memory()) {
            let _ = lua.gc_collect();
        }

        if timed_out.load(Ordering::Relaxed) {
            return Err(PluginError::CpuTimeout);
        }
        res.map_err(|e| PluginError::Runtime(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    #[test]
    fn ssrf_policy_blocks_disallowed_hosts_dot_segments_and_private_ips() -> Result<(), String> {
        let policy = HttpPolicy::new(vec!["hooks.example.com".to_string()], 4);
        assert!(!policy.allow_redirects());
        assert!(!policy.use_proxy());

        // Allowed host succeeds.
        let ok = policy
            .validate_url("https://hooks.example.com/spam/check")
            .must()?;
        assert_eq!(ok.host, "hooks.example.com");

        // Disallowed host rejected.
        let err = policy
            .validate_url("https://evil.example.net/hook")
            .must_err()?;
        assert!(matches!(err, PluginError::SsrfBlocked(_)));

        // Encoded dot-segment rejected.
        let dot_err = policy
            .validate_url("https://hooks.example.com/api/%2e%2e/admin")
            .must_err()?;
        assert!(matches!(dot_err, PluginError::SsrfBlocked(_)));

        // Private / loopback IP literals rejected even if added to allowlist.
        let strict_ip_policy = HttpPolicy::new(
            vec!["127.0.0.1".to_string(), "169.254.169.254".to_string()],
            4,
        );
        assert!(
            strict_ip_policy
                .validate_url("http://127.0.0.1/secret")
                .is_err()
        );
        assert!(
            strict_ip_policy
                .validate_url("http://169.254.169.254/latest/meta-data/")
                .is_err()
        );

        // Framing header overrides rejected.
        let hdr_err = policy
            .validate_headers(&[("Transfer-Encoding".to_string(), "chunked".to_string())])
            .must_err()?;
        assert!(matches!(hdr_err, PluginError::SsrfBlocked(_)));

        policy
            .validate_headers(&[("Content-Type".to_string(), "application/json".to_string())])
            .must()?;
        Ok(())
    }

    #[test]
    fn gc_high_water_and_async_poll_yield_guard() {
        let cfg = LuauConfig {
            memory_limit_bytes: 1000,
            gc_high_water_ratio: 0.8,
            yield_interval: Duration::from_millis(10),
            ..LuauConfig::default()
        };
        assert!(!cfg.should_gc_collect(799));
        assert!(cfg.should_gc_collect(800));
        assert!(!cfg.should_yield_at(MLUA_ASYNC_POLL_SOURCE, Duration::from_millis(25)));
        assert!(cfg.should_yield_at("=plugin.luau", Duration::from_millis(10)));
    }

    #[test]
    fn dangerous_globals_are_rejected() -> Result<(), String> {
        let rt = LuauRuntime::new(LuauConfig::default());
        for bad in ["require('os')", "loadstring('x')", "getfenv()", "setfenv()"] {
            let err = rt.eval_hook(bad).must_err()?;
            assert!(
                matches!(
                    err,
                    PluginError::SandboxViolation(_) | PluginError::Runtime(_)
                ),
                "expected sandbox rejection for {bad}, got {err}"
            );
        }
        Ok(())
    }

    #[cfg(feature = "luau")]
    #[test]
    fn infinite_loop_is_terminated_by_cpu_budget() -> Result<(), String> {
        let cfg = LuauConfig {
            cpu_budget: Duration::from_millis(25),
            yield_interval: Duration::from_millis(10),
            ..LuauConfig::default()
        };
        let rt = LuauRuntime::new(cfg);
        let err = rt.eval_hook("while true do end").must_err()?;
        assert_eq!(err, PluginError::CpuTimeout);
        Ok(())
    }

    #[test]
    fn forbidden_global_preflight_ignores_strings_comments_and_substrings() {
        assert_eq!(
            contains_forbidden_global_call(r#"return "does not require auth""#),
            None
        );
        assert_eq!(
            contains_forbidden_global_call("-- require('os')\nlocal my_require = 1\nreturn 'ok'"),
            None
        );
        assert_eq!(
            contains_forbidden_global_call("local x = require('os')"),
            Some("require")
        );
        assert_eq!(
            contains_forbidden_global_call("loadstring('x')"),
            Some("loadstring")
        );
    }
}
