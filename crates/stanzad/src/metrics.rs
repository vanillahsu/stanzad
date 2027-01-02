use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::config::MetricsConfig;

const MAX_REQUEST_BYTES: usize = 8192;
/// Timeout for a single `/readyz` backing-store health probe.
const READYZ_DB_TIMEOUT: Duration = Duration::from_millis(500);
/// Cache TTL for `/readyz` backing-store probe results so frequent probes do not hammer SQLite/Raft.
const READYZ_DB_CACHE_TTL: Duration = Duration::from_secs(1);

/// Async database health-check callback invoked by `/readyz`.
pub type HealthCheckFn =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> + Send + Sync>;

/// Shared readiness flag for `/readyz`, optionally backed by a cached async DB health check.
#[derive(Clone)]
pub struct ReadinessState {
    ready: Arc<AtomicBool>,
    db_check: Arc<Mutex<Option<HealthCheckFn>>>,
    db_cache: Arc<Mutex<Option<(Instant, bool)>>>,
    db_timeout: Duration,
    db_cache_ttl: Duration,
}

impl std::fmt::Debug for ReadinessState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadinessState")
            .field("ready", &self.ready.load(Ordering::Acquire))
            .field("has_db_check", &self.db_check.lock().is_some())
            .finish()
    }
}

impl ReadinessState {
    pub fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            db_check: Arc::new(Mutex::new(None)),
            db_cache: Arc::new(Mutex::new(None)),
            db_timeout: READYZ_DB_TIMEOUT,
            db_cache_ttl: READYZ_DB_CACHE_TTL,
        }
    }

    /// Attaches an async database health-check callback used by `/readyz`.
    #[must_use]
    pub fn with_db_check(self, check: HealthCheckFn) -> Self {
        self.set_db_check(check);
        self
    }

    /// Installs or replaces the async database health-check callback (clearing any cached result).
    pub fn set_db_check(&self, check: HealthCheckFn) {
        *self.db_check.lock() = Some(check);
        *self.db_cache.lock() = None;
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// Returns `true` iff the shutdown drain flag is ready AND (if attached) the
    /// backing store health check succeeds within timeout (cached for a short TTL).
    pub async fn check_ready(&self) -> bool {
        if !self.is_ready() {
            return false;
        }
        let Some(check) = self.db_check.lock().clone() else {
            return true;
        };
        if let Some((checked_at, ok)) = *self.db_cache.lock()
            && checked_at.elapsed() < self.db_cache_ttl
        {
            return ok;
        }
        let ok = matches!(timeout(self.db_timeout, check()).await, Ok(Ok(())));
        *self.db_cache.lock() = Some((Instant::now(), ok));
        ok
    }
}

/// Minimal lock-free Prometheus metrics registry.
#[derive(Debug, Clone, Default)]
pub struct MetricsRegistry {
    inner: Arc<MetricsInner>,
}

#[derive(Debug, Default)]
struct MetricsInner {
    http_requests_total: AtomicU64,
    http_connections_rejected_total: AtomicU64,
    http_active_connections: AtomicU64,
    auth_rate_limited_total: AtomicU64,
    backup_last_success_timestamp_seconds: AtomicU64,
    backup_failures_total: AtomicU64,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_requests(&self) {
        self.inner
            .http_requests_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rejected(&self) {
        self.inner
            .http_connections_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_active(&self) {
        self.inner
            .http_active_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active(&self) {
        self.inner
            .http_active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_auth_rate_limited(&self) {
        self.inner
            .auth_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn auth_rate_limited_total(&self) -> u64 {
        self.inner.auth_rate_limited_total.load(Ordering::Relaxed)
    }

    pub fn set_backup_last_success_timestamp_seconds(&self, unix_secs: u64) {
        self.inner
            .backup_last_success_timestamp_seconds
            .store(unix_secs, Ordering::Relaxed);
    }

    pub fn backup_last_success_timestamp_seconds(&self) -> u64 {
        self.inner
            .backup_last_success_timestamp_seconds
            .load(Ordering::Relaxed)
    }

    pub fn inc_backup_failures(&self) {
        self.inner
            .backup_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn backup_failures_total(&self) -> u64 {
        self.inner.backup_failures_total.load(Ordering::Relaxed)
    }

    pub fn render_prometheus(&self, readiness: &ReadinessState) -> String {
        let requests = self.inner.http_requests_total.load(Ordering::Relaxed);
        let rejected = self
            .inner
            .http_connections_rejected_total
            .load(Ordering::Relaxed);
        let active = self.inner.http_active_connections.load(Ordering::Relaxed);
        let auth_rate_limited = self.inner.auth_rate_limited_total.load(Ordering::Relaxed);
        let backup_last_ok = self
            .inner
            .backup_last_success_timestamp_seconds
            .load(Ordering::Relaxed);
        let backup_failures = self.inner.backup_failures_total.load(Ordering::Relaxed);
        let ready = u8::from(readiness.is_ready());

        format!(
            "# HELP stanzad_ready Whether stanzad is ready to accept traffic.\n\
             # TYPE stanzad_ready gauge\n\
             stanzad_ready {ready}\n\
             # HELP stanzad_obs_http_requests_total Total observability HTTP requests served.\n\
             # TYPE stanzad_obs_http_requests_total counter\n\
             stanzad_obs_http_requests_total {requests}\n\
             # HELP stanzad_obs_http_active_connections Active observability HTTP connections.\n\
             # TYPE stanzad_obs_http_active_connections gauge\n\
             stanzad_obs_http_active_connections {active}\n\
             # HELP stanzad_obs_http_connections_rejected_total Connections rejected by concurrency cap.\n\
             # TYPE stanzad_obs_http_connections_rejected_total counter\n\
             stanzad_obs_http_connections_rejected_total {rejected}\n\
             # HELP stanzad_auth_rate_limited_total Total SASL authentication attempts rejected by the login rate limiter.\n\
             # TYPE stanzad_auth_rate_limited_total counter\n\
             stanzad_auth_rate_limited_total {auth_rate_limited}\n\
             # HELP stanzad_backup_last_success_timestamp_seconds Unix timestamp in seconds of the most recent successful backup.\n\
             # TYPE stanzad_backup_last_success_timestamp_seconds gauge\n\
             stanzad_backup_last_success_timestamp_seconds {backup_last_ok}\n\
             # HELP stanzad_backup_failures_total Total failed backup attempts.\n\
             # TYPE stanzad_backup_failures_total counter\n\
             stanzad_backup_failures_total {backup_failures}\n"
        )
    }
}

/// Zero-dependency HTTP/1.1 observability server exposing `/livez`, `/readyz`,
/// and `/metrics` with bounded concurrency and read/write timeouts.
pub fn spawn_server(
    listener: TcpListener,
    readiness: ReadinessState,
    registry: MetricsRegistry,
    cfg: &MetricsConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let semaphore = Arc::new(Semaphore::new(cfg.max_connections));
    let read_timeout = Duration::from_millis(cfg.read_timeout_ms);
    let write_timeout = Duration::from_millis(cfg.write_timeout_ms);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _addr)) = accepted else {
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                        registry.inc_rejected();
                        drop(stream);
                        continue;
                    };
                    let readiness_clone = readiness.clone();
                    let registry_clone = registry.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        registry_clone.inc_active();
                        let _ = handle_connection(
                            stream,
                            &readiness_clone,
                            &registry_clone,
                            read_timeout,
                            write_timeout,
                        )
                        .await;
                        registry_clone.dec_active();
                    });
                }
            }
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ParseResult<'a> {
    Ok { method: &'a str, path: &'a str },
    BadRequest,
    HeadersTooLarge,
}

fn parse_request_line(buf: &[u8]) -> ParseResult<'_> {
    let Ok(text) = std::str::from_utf8(buf) else {
        return ParseResult::BadRequest;
    };
    let Some(first_line) = text.split("\r\n").next() else {
        return ParseResult::BadRequest;
    };
    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else {
        return ParseResult::BadRequest;
    };
    let Some(target) = parts.next() else {
        return ParseResult::BadRequest;
    };
    let Some(version) = parts.next() else {
        return ParseResult::BadRequest;
    };
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return ParseResult::BadRequest;
    }
    let path = target.split('?').next().unwrap_or(target);
    ParseResult::Ok { method, path }
}

async fn read_request_head(
    stream: &mut TcpStream,
    read_timeout: Duration,
) -> Result<Vec<u8>, ParseResult<'static>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];

    loop {
        let read_res = timeout(read_timeout, stream.read(&mut chunk)).await;
        let Ok(Ok(n)) = read_res else {
            return Err(ParseResult::BadRequest);
        };
        if n == 0 {
            return Err(ParseResult::BadRequest);
        }
        if buf.len().saturating_add(n) > MAX_REQUEST_BYTES {
            return Err(ParseResult::HeadersTooLarge);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    is_head: bool,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let write_fut = async {
        stream.write_all(header.as_bytes()).await?;
        if !is_head {
            stream.write_all(body.as_bytes()).await?;
        }
        stream.flush().await
    };
    match timeout(write_timeout, write_fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "response write timed out",
        )),
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    readiness: &ReadinessState,
    registry: &MetricsRegistry,
    read_timeout: Duration,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let head = match read_request_head(&mut stream, read_timeout).await {
        Ok(buf) => buf,
        Err(ParseResult::HeadersTooLarge) => {
            return write_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                "headers too large\n",
                false,
                write_timeout,
            )
            .await;
        }
        Err(_) => {
            return write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "bad request\n",
                false,
                write_timeout,
            )
            .await;
        }
    };

    let (method, path) = match parse_request_line(&head) {
        ParseResult::Ok { method, path } => (method, path),
        _ => {
            return write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "bad request\n",
                false,
                write_timeout,
            )
            .await;
        }
    };

    if method != "GET" && method != "HEAD" {
        return write_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n",
            false,
            write_timeout,
        )
        .await;
    }

    let is_head = method == "HEAD";
    registry.inc_requests();

    match path {
        "/livez" | "/healthz" => {
            write_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                "ok\n",
                is_head,
                write_timeout,
            )
            .await
        }
        "/readyz" => {
            if readiness.check_ready().await {
                write_response(
                    &mut stream,
                    "200 OK",
                    "text/plain; charset=utf-8",
                    "ready\n",
                    is_head,
                    write_timeout,
                )
                .await
            } else {
                write_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "not ready\n",
                    is_head,
                    write_timeout,
                )
                .await
            }
        }
        "/metrics" => {
            let body = registry.render_prometheus(readiness);
            write_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
                is_head,
                write_timeout,
            )
            .await
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "not found\n",
                is_head,
                write_timeout,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> Result<String, String> {
        let mut stream = TcpStream::connect(addr).await.must()?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.must()?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.must()?;
        String::from_utf8(resp).must()
    }

    #[tokio::test]
    async fn observability_endpoints_behave_as_specified() -> Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;
        let readiness = ReadinessState::new(true);
        let registry = MetricsRegistry::new();
        let cfg = MetricsConfig::default();
        let (tx, rx) = watch::channel(false);

        let handle = spawn_server(listener, readiness.clone(), registry, &cfg, rx);

        let livez = http_get(addr, "/livez").await?;
        assert!(livez.starts_with("HTTP/1.1 200 OK"));

        let healthz = http_get(addr, "/healthz").await?;
        assert!(healthz.starts_with("HTTP/1.1 200 OK"));

        let readyz = http_get(addr, "/readyz").await?;
        assert!(readyz.starts_with("HTTP/1.1 200 OK"));

        readiness.set_ready(false);
        let readyz_down = http_get(addr, "/readyz").await?;
        assert!(readyz_down.starts_with("HTTP/1.1 503 Service Unavailable"));

        let metrics = http_get(addr, "/metrics").await?;
        assert!(metrics.starts_with("HTTP/1.1 200 OK"));
        assert!(metrics.contains("text/plain"));
        assert!(metrics.contains("stanzad_ready 0"));
        assert!(metrics.contains("stanzad_obs_http_requests_total"));

        let _ = tx.send(true);
        handle.await.must()?;
        Ok(())
    }

    #[tokio::test]
    async fn readyz_checks_db_health_and_caches_while_healthz_stays_200() -> Result<(), String> {
        let calls = Arc::new(AtomicU64::new(0));
        let fail_db = Arc::new(AtomicBool::new(false));
        let hang_db = Arc::new(AtomicBool::new(false));

        let c = Arc::clone(&calls);
        let f = Arc::clone(&fail_db);
        let h = Arc::clone(&hang_db);
        let readiness = ReadinessState::new(true).with_db_check(Arc::new(move || {
            let c = Arc::clone(&c);
            let f = Arc::clone(&f);
            let h = Arc::clone(&h);
            Box::pin(async move {
                c.fetch_add(1, Ordering::AcqRel);
                if h.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                if f.load(Ordering::Acquire) {
                    Err("db unreachable".to_string())
                } else {
                    Ok(())
                }
            })
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;
        let (tx, rx) = watch::channel(false);
        let handle = spawn_server(
            listener,
            readiness.clone(),
            MetricsRegistry::new(),
            &MetricsConfig::default(),
            rx,
        );

        // Two rapid probes share the cached DB check result.
        assert!(
            http_get(addr, "/readyz")
                .await?
                .starts_with("HTTP/1.1 200 OK")
        );
        assert!(
            http_get(addr, "/readyz")
                .await?
                .starts_with("HTTP/1.1 200 OK")
        );
        assert_eq!(calls.load(Ordering::Acquire), 1);

        // DB failure -> /readyz returns 503, /healthz stays 200 OK.
        fail_db.store(true, Ordering::Release);
        *readiness.db_cache.lock() = None;
        assert!(
            http_get(addr, "/readyz")
                .await?
                .starts_with("HTTP/1.1 503 Service Unavailable")
        );
        assert!(
            http_get(addr, "/healthz")
                .await?
                .starts_with("HTTP/1.1 200 OK")
        );

        // DB timeout -> /readyz returns 503 promptly, /healthz stays 200 OK.
        fail_db.store(false, Ordering::Release);
        hang_db.store(true, Ordering::Release);
        *readiness.db_cache.lock() = None;
        assert!(
            http_get(addr, "/readyz")
                .await?
                .starts_with("HTTP/1.1 503 Service Unavailable")
        );
        assert!(
            http_get(addr, "/healthz")
                .await?
                .starts_with("HTTP/1.1 200 OK")
        );

        let _ = tx.send(true);
        handle.await.must()?;
        Ok(())
    }
}
