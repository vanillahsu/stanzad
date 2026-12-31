use std::error::Error;
use std::fmt;
use std::io::{self, Write};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

use crate::config::LoggingConfig;
use crate::test_support::lock_unpoison;

static GLOBAL_GUARD: OnceLock<Mutex<Option<WorkerGuard>>> = OnceLock::new();

#[derive(Debug)]
pub enum LoggingError {
    InvalidFilter(String),
    Io(io::Error),
    Init(String),
}

impl fmt::Display for LoggingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFilter(msg) => write!(f, "invalid log filter: {msg}"),
            Self::Io(err) => write!(f, "logging I/O error: {err}"),
            Self::Init(msg) => write!(f, "failed to initialize logging: {msg}"),
        }
    }
}

impl Error for LoggingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Escapes ASCII control characters (`0x00..=0x1F`, `0x7F`) and Unicode line
/// separators (`\u{2028}`, `\u{2029}`) to prevent log injection.
pub fn escape_log_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u{2028}"),
            '\u{2029}' => out.push_str("\\u{2029}"),
            c if c.is_ascii_control() => {
                let code = c as u32;
                out.push_str(&format!("\\x{code:02x}"));
            }
            c => out.push(c),
        }
    }
    out
}

/// Escapes raw UTF-8 bytes (preserving valid printable UTF-8 and escaping
/// control characters and `\u{2028}`/`\u{2029}`).
pub fn escape_log_bytes(input: &[u8]) -> String {
    let s = String::from_utf8_lossy(input);
    escape_log_str(&s)
}

/// Escapes raw Unicode line separators (`\u{2028}`, `\u{2029}`) using valid
/// JSON `\uXXXX` escape sequences so JSON log lines stay both parseable and
/// free of raw line breaks.
pub fn escape_json_line_separators(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Writer wrapper that buffers a single formatted log event, escapes control
/// characters and Unicode line separators (using JSON-safe `\u2028`/`\u2029`
/// when `json_mode` is enabled), and writes a single terminated line.
pub struct EscapingWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
    json_mode: bool,
}

impl<W: Write> EscapingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(256),
            json_mode: false,
        }
    }

    pub fn new_json(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(256),
            json_mode: true,
        }
    }

    fn flush_escaped(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let trailing_newline = self.buf.ends_with(b"\n");
        let slice = if trailing_newline {
            &self.buf[..self.buf.len() - 1]
        } else {
            &self.buf[..]
        };
        let escaped = if self.json_mode {
            let s = String::from_utf8_lossy(slice);
            escape_json_line_separators(&s)
        } else {
            escape_log_bytes(slice)
        };
        self.inner.write_all(escaped.as_bytes())?;
        if trailing_newline {
            self.inner.write_all(b"\n")?;
        }
        self.buf.clear();
        Ok(())
    }
}

impl<W: Write> Write for EscapingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_escaped()?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for EscapingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush_escaped();
    }
}

/// `MakeWriter` adapter wrapping `NonBlocking` with `EscapingWriter`.
#[derive(Clone)]
pub struct EscapingMakeWriter {
    inner: NonBlocking,
    json_mode: bool,
}

impl EscapingMakeWriter {
    pub fn new(inner: NonBlocking) -> Self {
        Self {
            inner,
            json_mode: false,
        }
    }

    pub fn new_json(inner: NonBlocking) -> Self {
        Self {
            inner,
            json_mode: true,
        }
    }
}

impl<'a> MakeWriter<'a> for EscapingMakeWriter {
    type Writer = EscapingWriter<NonBlocking>;

    fn make_writer(&'a self) -> Self::Writer {
        if self.json_mode {
            EscapingWriter::new_json(self.inner.clone())
        } else {
            EscapingWriter::new(self.inner.clone())
        }
    }
}

/// Handle returned by [`init`] that tracks the bounded flush timeout.
///
/// The underlying non-blocking worker lives in `GLOBAL_GUARD` so both early
/// exit paths (via `LogGuard::flush` / `Drop`) and panic/shutdown paths (via
/// `flush_global`) coordinate on the same single-shot worker handle without
/// double-flushing.
pub struct LogGuard {
    flush_timeout: Duration,
    flushed: bool,
}

impl LogGuard {
    pub fn flush_timeout(&self) -> Duration {
        self.flush_timeout
    }

    /// Flushes the underlying non-blocking worker within the configured timeout.
    /// Returns `true` if flushing finished before the deadline.
    pub fn flush(&mut self) -> bool {
        self.flush_with_timeout(self.flush_timeout)
    }

    /// Flushes using an explicit timeout override.
    pub fn flush_with_timeout(&mut self, timeout: Duration) -> bool {
        if self.flushed {
            return true;
        }
        self.flushed = true;
        flush_global(timeout)
    }
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

fn flush_worker_opt(guard: &mut Option<WorkerGuard>, timeout: Duration) -> bool {
    let Some(worker) = guard.take() else {
        return true;
    };
    let (tx, rx) = mpsc::channel();
    let spawn_res = thread::Builder::new()
        .name("stanzad-log-flush".to_string())
        .spawn(move || {
            drop(worker);
            let _ = tx.send(());
        });
    if spawn_res.is_err() {
        return false;
    }
    rx.recv_timeout(timeout).is_ok()
}

/// Flushes the globally registered logging worker (used by panic hooks and
/// shutdown paths). Returns `true` if completed within `timeout`.
pub fn flush_global(timeout: Duration) -> bool {
    let Some(cell) = GLOBAL_GUARD.get() else {
        return true;
    };
    let mut guard = lock_unpoison(cell);
    flush_worker_opt(&mut guard, timeout)
}

/// Initializes structured logging with a lossy non-blocking appender and
/// injection-safe escaping.
pub fn init(cfg: &LoggingConfig) -> Result<LogGuard, LoggingError> {
    let filter = EnvFilter::try_new(&cfg.level)
        .map_err(|err| LoggingError::InvalidFilter(err.to_string()))?;

    let (non_blocking, worker_guard) = match (&cfg.dir, &cfg.file_name) {
        (Some(dir), Some(file_name)) => {
            let file_appender = tracing_appender::rolling::daily(dir, file_name);
            NonBlockingBuilder::default()
                .lossy(true)
                .finish(file_appender)
        }
        _ => NonBlockingBuilder::default()
            .lossy(true)
            .finish(io::stderr()),
    };

    if cfg.json {
        let writer = EscapingMakeWriter::new_json(non_blocking);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(writer)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .map_err(|err| LoggingError::Init(err.to_string()))?;
    } else {
        let writer = EscapingMakeWriter::new(non_blocking);
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(writer)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .map_err(|err| LoggingError::Init(err.to_string()))?;
    }

    let cell = GLOBAL_GUARD.get_or_init(|| Mutex::new(None));
    let mut global = lock_unpoison(cell);
    *global = Some(worker_guard);

    Ok(LogGuard {
        flush_timeout: Duration::from_millis(cfg.flush_timeout_ms),
        flushed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    #[test]
    fn escapes_control_chars_and_unicode_line_separators() -> Result<(), String> {
        let input = "hello\r\nworld\t\x00\x1b\x7f\u{2028}line2\u{2029}line3";
        let escaped = escape_log_str(input);
        assert_eq!(
            escaped,
            r"hello\r\nworld\t\x00\x1b\x7f\u{2028}line2\u{2029}line3"
        );
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\r'));
        assert!(!escaped.contains('\u{2028}'));
        assert!(!escaped.contains('\u{2029}'));
        Ok(())
    }

    #[test]
    fn escaping_writer_preserves_single_trailing_newline() -> Result<(), String> {
        let mut sink = Vec::new();
        {
            let mut writer = EscapingWriter::new(&mut sink);
            writer
                .write_all("INFO injected\r\nline\u{2028}end\n".as_bytes())
                .must()?;
            writer.flush().must()?;
        }
        let rendered = String::from_utf8(sink).must()?;
        assert_eq!(rendered, "INFO injected\\r\\nline\\u{2028}end\n");
        Ok(())
    }

    #[test]
    fn flush_global_succeeds_without_init() -> Result<(), String> {
        assert!(flush_global(Duration::from_millis(100)));
        Ok(())
    }

    #[test]
    fn log_guard_flush_is_idempotent() -> Result<(), String> {
        let mut guard = LogGuard {
            flush_timeout: Duration::from_millis(100),
            flushed: false,
        };
        assert!(guard.flush());
        assert!(guard.flush_with_timeout(Duration::from_millis(50)));
        Ok(())
    }

    #[test]
    fn json_formatter_emits_valid_single_line_json() -> Result<(), String> {
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        impl<'a> MakeWriter<'a> for SharedBuf {
            type Writer = EscapingWriter<BufGuard>;

            fn make_writer(&'a self) -> Self::Writer {
                EscapingWriter::new_json(BufGuard(Arc::clone(&self.0)))
            }
        }

        struct BufGuard(Arc<Mutex<Vec<u8>>>);

        impl Write for BufGuard {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                lock_unpoison(&self.0).extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(SharedBuf(Arc::clone(&buf)))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(payload = "hello\nworld\u{2028}end", "json test");
        });

        let raw = String::from_utf8(lock_unpoison(&buf).clone()).must()?;
        let line = raw.trim_end_matches('\n');
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(!line.contains('\u{2028}'));
        assert!(!line.contains('\u{2029}'));

        let parsed: serde_json::Value = serde_json::from_str(line).must()?;
        assert_eq!(parsed["fields"]["message"], "json test");
        assert_eq!(parsed["fields"]["payload"], "hello\nworld\u{2028}end");
        Ok(())
    }
}
