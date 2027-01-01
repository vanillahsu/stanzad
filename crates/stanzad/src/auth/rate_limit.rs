//! Bounded two-tier login failure rate limiter (per-IP `/64` for IPv6 +
//! per-`(IP, account)`), separating `failures` from `in_flight` handshakes so
//! concurrent valid logins wait instead of being falsely rejected, while
//! concurrent wrong-password bursts still cannot bypass failure limits.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::config::AuthRateLimitConfig;
use crate::metrics::MetricsRegistry;

/// Default maximum time a concurrent login waits when `failures < max` but
/// `failures + in_flight >= max`.
pub const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent waiters permitted per normalized IP key to prevent
/// memory/task exhaustion under flood attacks.
pub const MAX_WAITERS_PER_IP: usize = 256;

/// Which tier rejected a login attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitTier {
    Ip,
    IpAccount,
    TableFull,
    WaitTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpKey {
    V4([u8; 4]),
    /// IPv6 normalized to its `/64` network prefix.
    V6Prefix(u64),
}

fn normalize_ip(ip: IpAddr) -> IpKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpKey::V4(v4.octets()),
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let prefix = u64::from_be_bytes([
                octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                octets[7],
            ]);
            IpKey::V6Prefix(prefix)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WindowBucket {
    failures: u32,
    in_flight: u32,
    window_start: Instant,
}

struct RateLimitState {
    ip_buckets: HashMap<IpKey, WindowBucket>,
    pair_buckets: HashMap<(IpKey, String), WindowBucket>,
    waiters_by_ip: HashMap<IpKey, usize>,
}

enum ReserveStep {
    Granted(RateLimitGuard),
    Wait,
    Rejected(RateLimitTier),
}

/// RAII guard for one reserved in-flight login attempt.
///
/// Guarantees every reservation is settled **exactly once**:
/// - [`Self::record_success`]: decrements `in_flight`, clears `(IP, account)`
///   `failures` (preserving entry if other logins are still `in_flight`), and
///   wakes waiters.
/// - [`Self::refund_transient_error`]: decrements `in_flight` without adding a
///   failure, and wakes waiters.
/// - [`Self::record_failure`] or [`Drop`] (disconnect after `<challenge>`,
///   timeout, cancellation, panic): decrements `in_flight`, increments
///   `failures`, and wakes waiters.
pub struct RateLimitGuard {
    limiter: Arc<AuthRateLimiter>,
    ip_key: IpKey,
    pair_key: (IpKey, String),
    settled: bool,
}

impl std::fmt::Debug for RateLimitGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitGuard")
            .field("ip_key", &self.ip_key)
            .field("settled", &self.settled)
            .finish()
    }
}

impl RateLimitGuard {
    /// Settles this attempt as a successful login.
    pub fn record_success(mut self) {
        self.settled = true;
        self.limiter.settle_success(self.ip_key, &self.pair_key);
    }

    /// Settles this attempt as a failed login (same as dropping the guard).
    pub fn record_failure(mut self) {
        self.settled = true;
        self.limiter
            .settle_failure(self.ip_key, &self.pair_key, Instant::now());
    }

    /// Settles this attempt as a transient backend/DB error (not a credential
    /// failure): releases `in_flight` without incrementing `failures`.
    pub fn refund_transient_error(mut self) {
        self.settled = true;
        self.limiter
            .settle_transient_error(self.ip_key, &self.pair_key);
    }
}

impl Drop for RateLimitGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.settled = true;
            self.limiter
                .settle_failure(self.ip_key, &self.pair_key, Instant::now());
        }
    }
}

struct WaiterGuard<'a> {
    limiter: &'a AuthRateLimiter,
    ip_key: IpKey,
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.limiter.state.lock();
        if let Some(cnt) = st.waiters_by_ip.get_mut(&self.ip_key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                st.waiters_by_ip.remove(&self.ip_key);
            }
        }
    }
}

/// Thread-safe, bounded two-tier login failure rate limiter.
///
/// - Never locks an entire account globally across IPs.
/// - Separates `failures` from `in_flight` so concurrent valid logins wait for
///   in-flight handshakes instead of being falsely rejected.
/// - Never evicts actively rate-limited entries OR entries with `in_flight > 0`.
pub struct AuthRateLimiter {
    cfg: AuthRateLimitConfig,
    state: Mutex<RateLimitState>,
    notify: Notify,
    rate_limited_total: AtomicU64,
    metrics: Option<MetricsRegistry>,
    wait_timeout: Duration,
}

impl AuthRateLimiter {
    pub fn new(cfg: AuthRateLimitConfig) -> Self {
        Self {
            cfg,
            state: Mutex::new(RateLimitState {
                ip_buckets: HashMap::new(),
                pair_buckets: HashMap::new(),
                waiters_by_ip: HashMap::new(),
            }),
            notify: Notify::new(),
            rate_limited_total: AtomicU64::new(0),
            metrics: None,
            wait_timeout: DEFAULT_WAIT_TIMEOUT,
        }
    }

    /// Attaches the observability [`MetricsRegistry`] so rejections also
    /// increment `stanzad_auth_rate_limited_total`.
    pub fn with_metrics(mut self, metrics: MetricsRegistry) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Overrides the wait timeout for tests.
    pub fn with_wait_timeout(mut self, timeout: Duration) -> Self {
        self.wait_timeout = timeout;
        self
    }

    pub fn rate_limited_total(&self) -> u64 {
        self.rate_limited_total.load(Ordering::Relaxed)
    }

    fn record_rejection(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
        if let Some(ref metrics) = self.metrics {
            metrics.inc_auth_rate_limited();
        }
    }

    /// Reserves a login slot, waiting up to `self.wait_timeout` (default 10s)
    /// when `failures < max` but `failures + in_flight >= max`.
    pub async fn reserve(
        self: &Arc<Self>,
        ip: IpAddr,
        bare_jid: &str,
    ) -> Result<Option<RateLimitGuard>, RateLimitTier> {
        if !self.cfg.enabled {
            return Ok(None);
        }
        let ip_key = normalize_ip(ip);
        let pair_key = (ip_key, bare_jid.to_ascii_lowercase());
        let deadline = tokio::time::Instant::now() + self.wait_timeout;
        let mut _waiter_guard: Option<WaiterGuard<'_>> = None;

        loop {
            // Register notification BEFORE inspecting state so no wakeup is lost.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let now = Instant::now();
            let step = self.try_reserve_step(ip_key, &pair_key, now, _waiter_guard.is_none());
            match step {
                (ReserveStep::Granted(guard), _) => return Ok(Some(guard)),
                (ReserveStep::Rejected(tier), _) => {
                    self.record_rejection();
                    return Err(tier);
                }
                (ReserveStep::Wait, registered_waiter) => {
                    if registered_waiter {
                        _waiter_guard = Some(WaiterGuard {
                            limiter: self.as_ref(),
                            ip_key,
                        });
                    }
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        self.record_rejection();
                        return Err(RateLimitTier::WaitTimeout);
                    }
                }
            }
        }
    }

    /// Non-blocking single attempt to reserve a slot at timestamp `now`
    /// (useful for deterministic unit tests).
    pub fn try_reserve(
        self: &Arc<Self>,
        ip: IpAddr,
        bare_jid: &str,
        now: Instant,
    ) -> Result<Option<RateLimitGuard>, RateLimitTier> {
        if !self.cfg.enabled {
            return Ok(None);
        }
        let ip_key = normalize_ip(ip);
        let pair_key = (ip_key, bare_jid.to_ascii_lowercase());
        match self.try_reserve_step(ip_key, &pair_key, now, false).0 {
            ReserveStep::Granted(guard) => Ok(Some(guard)),
            ReserveStep::Wait => {
                self.record_rejection();
                Err(RateLimitTier::Ip)
            }
            ReserveStep::Rejected(tier) => {
                self.record_rejection();
                Err(tier)
            }
        }
    }

    fn try_reserve_step(
        self: &Arc<Self>,
        ip_key: IpKey,
        pair_key: &(IpKey, String),
        now: Instant,
        register_waiter_if_needed: bool,
    ) -> (ReserveStep, bool) {
        let ip_win = Duration::from_secs(self.cfg.ip_window_secs);
        let pair_win = Duration::from_secs(self.cfg.pair_window_secs);
        let mut st = self.state.lock();

        // 1. Check IP bucket (rolling over expired failure window while keeping in_flight).
        let mut need_wait = false;
        if let Some(b) = st.ip_buckets.get_mut(&ip_key) {
            if now.saturating_duration_since(b.window_start) >= ip_win {
                b.failures = 0;
                b.window_start = now;
            }
            if b.failures >= self.cfg.ip_max_failures {
                return (ReserveStep::Rejected(RateLimitTier::Ip), false);
            }
            if b.failures.saturating_add(b.in_flight) >= self.cfg.ip_max_failures {
                need_wait = true;
            }
        } else if st.ip_buckets.len() >= self.cfg.max_entries {
            st.ip_buckets.retain(|_, b| {
                b.in_flight > 0 || now.saturating_duration_since(b.window_start) < ip_win
            });
            if st.ip_buckets.len() >= self.cfg.max_entries {
                let victim = st
                    .ip_buckets
                    .iter()
                    .filter(|(_, b)| b.in_flight == 0 && b.failures < self.cfg.ip_max_failures)
                    .min_by_key(|(_, b)| b.window_start)
                    .map(|(k, _)| *k);
                if let Some(k) = victim {
                    st.ip_buckets.remove(&k);
                } else {
                    return (ReserveStep::Rejected(RateLimitTier::TableFull), false);
                }
            }
        }

        // 2. Check (IP, account) bucket.
        if let Some(b) = st.pair_buckets.get_mut(pair_key) {
            if now.saturating_duration_since(b.window_start) >= pair_win {
                b.failures = 0;
                b.window_start = now;
            }
            if b.failures >= self.cfg.pair_max_failures {
                return (ReserveStep::Rejected(RateLimitTier::IpAccount), false);
            }
            if b.failures.saturating_add(b.in_flight) >= self.cfg.pair_max_failures {
                need_wait = true;
            }
        } else if st.pair_buckets.len() >= self.cfg.max_entries {
            st.pair_buckets.retain(|_, b| {
                b.in_flight > 0 || now.saturating_duration_since(b.window_start) < pair_win
            });
            if st.pair_buckets.len() >= self.cfg.max_entries {
                let victim = st
                    .pair_buckets
                    .iter()
                    .filter(|(_, b)| b.in_flight == 0 && b.failures < self.cfg.pair_max_failures)
                    .min_by_key(|(_, b)| b.window_start)
                    .map(|(k, _)| k.clone());
                if let Some(k) = victim {
                    st.pair_buckets.remove(&k);
                } else {
                    return (ReserveStep::Rejected(RateLimitTier::TableFull), false);
                }
            }
        }

        if need_wait {
            if register_waiter_if_needed {
                let waiters = st.waiters_by_ip.entry(ip_key).or_insert(0);
                if *waiters >= MAX_WAITERS_PER_IP {
                    return (ReserveStep::Rejected(RateLimitTier::Ip), false);
                }
                *waiters += 1;
                return (ReserveStep::Wait, true);
            }
            return (ReserveStep::Wait, false);
        }

        // 3. Grant in-flight slot on both buckets atomically.
        let ip_entry = st.ip_buckets.entry(ip_key).or_insert(WindowBucket {
            failures: 0,
            in_flight: 0,
            window_start: now,
        });
        ip_entry.in_flight = ip_entry.in_flight.saturating_add(1);

        let pair_entry = st
            .pair_buckets
            .entry(pair_key.clone())
            .or_insert(WindowBucket {
                failures: 0,
                in_flight: 0,
                window_start: now,
            });
        pair_entry.in_flight = pair_entry.in_flight.saturating_add(1);

        (
            ReserveStep::Granted(RateLimitGuard {
                limiter: Arc::clone(self),
                ip_key,
                pair_key: pair_key.clone(),
                settled: false,
            }),
            false,
        )
    }

    fn settle_success(&self, ip_key: IpKey, pair_key: &(IpKey, String)) {
        {
            let mut st = self.state.lock();
            if let Some(b) = st.ip_buckets.get_mut(&ip_key) {
                b.in_flight = b.in_flight.saturating_sub(1);
            }
            if let Some(b) = st.pair_buckets.get_mut(pair_key) {
                b.in_flight = b.in_flight.saturating_sub(1);
                b.failures = 0;
                if b.in_flight == 0 {
                    st.pair_buckets.remove(pair_key);
                }
            }
        }
        self.notify.notify_waiters();
    }

    fn settle_failure(&self, ip_key: IpKey, pair_key: &(IpKey, String), now: Instant) {
        let ip_win = Duration::from_secs(self.cfg.ip_window_secs);
        let pair_win = Duration::from_secs(self.cfg.pair_window_secs);
        {
            let mut st = self.state.lock();
            if let Some(b) = st.ip_buckets.get_mut(&ip_key) {
                b.in_flight = b.in_flight.saturating_sub(1);
                if now.saturating_duration_since(b.window_start) >= ip_win {
                    b.failures = 0;
                    b.window_start = now;
                }
                b.failures = b.failures.saturating_add(1);
            }
            if let Some(b) = st.pair_buckets.get_mut(pair_key) {
                b.in_flight = b.in_flight.saturating_sub(1);
                if now.saturating_duration_since(b.window_start) >= pair_win {
                    b.failures = 0;
                    b.window_start = now;
                }
                b.failures = b.failures.saturating_add(1);
            }
        }
        self.notify.notify_waiters();
    }

    fn settle_transient_error(&self, ip_key: IpKey, pair_key: &(IpKey, String)) {
        {
            let mut st = self.state.lock();
            if let Some(b) = st.ip_buckets.get_mut(&ip_key) {
                b.in_flight = b.in_flight.saturating_sub(1);
            }
            if let Some(b) = st.pair_buckets.get_mut(pair_key) {
                b.in_flight = b.in_flight.saturating_sub(1);
            }
        }
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn ipv6_shares_64_prefix_and_never_locks_other_ips() {
        let lim = Arc::new(AuthRateLimiter::new(AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 10,
            ip_window_secs: 60,
            pair_max_failures: 2,
            pair_window_secs: 300,
            max_entries: 64,
        }));
        let now = Instant::now();
        let ip6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
        let ip6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0xffff, 0, 0, 9));
        let other_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // Dropping each guard settles it as a failure.
        drop(lim.try_reserve(ip6_a, "alice@example.com", now).ok());
        drop(lim.try_reserve(ip6_b, "alice@example.com", now).ok());
        // Same /64 prefix now hits pair limit.
        assert!(matches!(
            lim.try_reserve(ip6_a, "alice@example.com", now),
            Err(RateLimitTier::IpAccount)
        ));
        // Different IP is NOT locked out for Alice!
        assert!(lim.try_reserve(other_ip, "alice@example.com", now).is_ok());
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_distinct_v4_buckets() {
        let lim = Arc::new(AuthRateLimiter::new(AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 2,
            ip_window_secs: 60,
            pair_max_failures: 10,
            pair_window_secs: 300,
            max_entries: 64,
        }));
        let now = Instant::now();
        let mapped_a = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        let mapped_b = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());

        drop(lim.try_reserve(mapped_a, "a@example.com", now).ok());
        drop(lim.try_reserve(mapped_a, "a@example.com", now).ok());
        assert!(matches!(
            lim.try_reserve(mapped_a, "a@example.com", now),
            Err(RateLimitTier::Ip)
        ));
        assert!(lim.try_reserve(mapped_b, "a@example.com", now).is_ok());
    }

    #[test]
    fn table_full_never_evicts_actively_blocked_or_in_flight_ip() {
        let lim = Arc::new(AuthRateLimiter::new(AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 2,
            ip_window_secs: 60,
            pair_max_failures: 10,
            pair_window_secs: 300,
            max_entries: 2,
        }));
        let now = Instant::now();
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        drop(lim.try_reserve(attacker, "a@example.com", now).ok());
        drop(lim.try_reserve(attacker, "a@example.com", now).ok());
        assert!(matches!(
            lim.try_reserve(attacker, "a@example.com", now),
            Err(RateLimitTier::Ip)
        ));

        // Hold one in-flight guard on flood1 so it also cannot be evicted.
        let flood1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let flood2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        let _in_flight = lim.try_reserve(flood1, "a@example.com", now).ok();
        assert!(matches!(
            lim.try_reserve(flood2, "a@example.com", now),
            Err(RateLimitTier::TableFull)
        ));
        // Attacker MUST STILL be blocked!
        assert!(matches!(
            lim.try_reserve(attacker, "a@example.com", now),
            Err(RateLimitTier::Ip)
        ));
    }

    #[test]
    fn success_releases_in_flight_and_preserves_prior_failures() {
        let lim = Arc::new(AuthRateLimiter::new(AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 20,
            ip_window_secs: 60,
            pair_max_failures: 25,
            pair_window_secs: 300,
            max_entries: 64,
        }));
        let now = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        for _ in 0..19 {
            drop(lim.try_reserve(ip, "alice@example.com", now).ok());
        }
        if let Ok(Some(guard)) = lim.try_reserve(ip, "alice@example.com", now) {
            guard.record_success();
        }
        drop(lim.try_reserve(ip, "alice@example.com", now).ok());
        assert!(matches!(
            lim.try_reserve(ip, "alice@example.com", now),
            Err(RateLimitTier::Ip)
        ));
    }

    #[tokio::test]
    async fn concurrent_60_valid_and_200_invalid_behave_accurately() {
        let lim = Arc::new(AuthRateLimiter::new(AuthRateLimitConfig {
            enabled: true,
            ip_max_failures: 20,
            ip_window_secs: 60,
            pair_max_failures: 5,
            pair_window_secs: 300,
            max_entries: 256,
        }));
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        // 60 concurrent valid logins for 60 accounts from same IP -> all 60 succeed.
        let mut tasks = Vec::new();
        for i in 0..60 {
            let l = Arc::clone(&lim);
            tasks.push(tokio::spawn(async move {
                let g = l.reserve(ip, &format!("u{i}@example.com")).await?;
                tokio::time::sleep(Duration::from_millis(5)).await;
                if let Some(guard) = g {
                    guard.record_success();
                }
                Ok::<(), RateLimitTier>(())
            }));
        }
        let mut ok_count = 0_usize;
        for t in tasks {
            if t.await.is_ok_and(|r| r.is_ok()) {
                ok_count += 1;
            }
        }
        assert_eq!(ok_count, 60);

        // 200 concurrent wrong passwords from same IP -> at most 20 complete verification!
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let mut bad_tasks = Vec::new();
        for i in 0..200 {
            let l = Arc::clone(&lim);
            bad_tasks.push(tokio::spawn(async move {
                let g = l.reserve(ip2, &format!("bad{i}@example.com")).await?;
                tokio::time::sleep(Duration::from_millis(2)).await;
                if let Some(guard) = g {
                    guard.record_failure();
                }
                Ok::<(), RateLimitTier>(())
            }));
        }
        let mut verified = 0_usize;
        for t in bad_tasks {
            if t.await.is_ok_and(|r| r.is_ok()) {
                verified += 1;
            }
        }
        assert_eq!(verified, 20);
    }
}
