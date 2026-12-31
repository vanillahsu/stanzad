use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::handlers::HandlerContext;
use crate::jid::BareJid;
use crate::metrics::{MetricsRegistry, ReadinessState};
use crate::proxy_proto::{self, TrustedProxies};
use crate::router::Router;
use crate::shutdown::{Live, ShutdownCoordinator};
use crate::store::{HiqliteStore, Store, now_epoch_ms};
use crate::tls::TlsAcceptorSet;
use crate::{
    config_edit, logging, metrics, sasl, session, shutdown, tuning, verify_freebsd_malloc_hooks,
};

pub const EXIT_OK: u8 = 0;
pub const EXIT_FATAL: u8 = 1;
pub const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Usage: stanzad <command> [options]

Commands:
  server --config <path>              Run the stanzad daemon
  check --config <path>               Validate configuration file and exit
  tuning [--json]                     Inspect OS tuning parameters and print advice
  config schema                       Print redacted JSON Schema for configuration
  config set <key> <val> --config <p> Edit a TOML key preserving comments (atomic 0640)
  config edit --config <path>         Edit config in $EDITOR with full validation
  user add <jid> --config <path>      Add a user account (derives SCRAM-SHA-256 verifier)
  user passwd <jid> --config <path>   Update a user password (derives SCRAM-SHA-256 verifier)
  status [--url <addr>] [--tui] [--interval-ms <ms>]  Show read-only daemon status
  version                             Print version information
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Server {
        config: PathBuf,
    },
    Check {
        config: PathBuf,
    },
    Tuning {
        json: bool,
    },
    ConfigSchema,
    ConfigSet {
        key: String,
        value: String,
        config: PathBuf,
    },
    ConfigEdit {
        config: PathBuf,
    },
    UserAdd {
        jid: String,
        config: PathBuf,
    },
    UserPasswd {
        jid: String,
        config: PathBuf,
    },
    Status {
        url: String,
        tui: bool,
        interval_ms: u64,
    },
    Version,
    Help,
}

fn parse_config_flag(rest: &[String]) -> Result<PathBuf, String> {
    match rest {
        [flag, path] if flag == "--config" || flag == "-c" => {
            if path.is_empty() {
                Err("missing value for --config".to_string())
            } else {
                Ok(PathBuf::from(path))
            }
        }
        [single] if single.starts_with("--config=") => {
            let val = single.trim_start_matches("--config=");
            if val.is_empty() {
                Err("missing value for --config".to_string())
            } else {
                Ok(PathBuf::from(val))
            }
        }
        [] => Err("missing required flag: --config <path>".to_string()),
        _ => Err(format!("unexpected arguments: {}", rest.join(" "))),
    }
}

/// Hand-written CLI parser supporting `server`, `check`, and `version`.
pub fn parse_args(args: &[String]) -> Result<Command, String> {
    match args {
        [] => Err("missing subcommand".to_string()),
        [cmd] if cmd == "version" || cmd == "--version" || cmd == "-V" => Ok(Command::Version),
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => Ok(Command::Help),
        [cmd, rest @ ..] if cmd == "server" => Ok(Command::Server {
            config: parse_config_flag(rest)?,
        }),
        [cmd, rest @ ..] if cmd == "check" => Ok(Command::Check {
            config: parse_config_flag(rest)?,
        }),
        [cmd] if cmd == "tuning" => Ok(Command::Tuning { json: false }),
        [cmd, flag] if cmd == "tuning" && flag == "--json" => Ok(Command::Tuning { json: true }),
        [cmd, ..] if cmd == "tuning" => Err("expected: tuning [--json]".to_string()),
        [cmd, sub] if cmd == "config" && sub == "schema" => Ok(Command::ConfigSchema),
        [cmd, sub, rest @ ..] if cmd == "config" && sub == "edit" => Ok(Command::ConfigEdit {
            config: parse_config_flag(rest)?,
        }),
        [cmd, sub, key, val, rest @ ..] if cmd == "config" && sub == "set" => {
            if key.is_empty() {
                return Err("missing <key> for config set".to_string());
            }
            Ok(Command::ConfigSet {
                key: key.clone(),
                value: val.clone(),
                config: parse_config_flag(rest)?,
            })
        }
        [cmd, ..] if cmd == "config" => Err(
            "expected: config <schema | edit --config <path> | set <key> <value> --config <path>>"
                .to_string(),
        ),
        [cmd, sub, jid, rest @ ..] if cmd == "user" && sub == "add" => {
            if jid.is_empty() {
                return Err("missing <jid> for user add".to_string());
            }
            Ok(Command::UserAdd {
                jid: jid.clone(),
                config: parse_config_flag(rest)?,
            })
        }
        [cmd, sub, jid, rest @ ..] if cmd == "user" && sub == "passwd" => {
            if jid.is_empty() {
                return Err("missing <jid> for user passwd".to_string());
            }
            Ok(Command::UserPasswd {
                jid: jid.clone(),
                config: parse_config_flag(rest)?,
            })
        }
        [cmd, ..] if cmd == "user" => {
            Err("expected: user <add|passwd> <jid> --config <path>".to_string())
        }
        [cmd, rest @ ..] if cmd == "status" => parse_status_flags(rest),
        [other, ..] => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_status_flags(rest: &[String]) -> Result<Command, String> {
    let mut url = "127.0.0.1:9100".to_string();
    let mut tui = false;
    let mut interval_ms = crate::tui::DEFAULT_POLL_INTERVAL_MS;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--tui" => {
                tui = true;
                i += 1;
            }
            "--url" => {
                let Some(val) = rest.get(i + 1) else {
                    return Err("missing value for --url".to_string());
                };
                if val.is_empty() {
                    return Err("missing value for --url".to_string());
                }
                url = val.clone();
                i += 2;
            }
            flag if flag.starts_with("--url=") => {
                let val = flag.trim_start_matches("--url=");
                if val.is_empty() {
                    return Err("missing value for --url".to_string());
                }
                url = val.to_string();
                i += 1;
            }
            "--interval-ms" => {
                let Some(val) = rest.get(i + 1) else {
                    return Err("missing value for --interval-ms".to_string());
                };
                interval_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms value: {val}"))?;
                i += 2;
            }
            flag if flag.starts_with("--interval-ms=") => {
                let val = flag.trim_start_matches("--interval-ms=");
                interval_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms value: {val}"))?;
                i += 1;
            }
            other => return Err(format!("unexpected flag for status: {other}")),
        }
    }
    if interval_ms == 0 {
        return Err("--interval-ms must be greater than 0".to_string());
    }
    Ok(Command::Status {
        url,
        tui,
        interval_ms,
    })
}

/// Entry point invoked by the thin `main.rs` binary.
pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    match cmd {
        Command::Version => {
            shutdown::restore_sigpipe_default();
            println!("stanzad {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        Command::Help => {
            shutdown::restore_sigpipe_default();
            print!("{USAGE}");
            ExitCode::from(EXIT_OK)
        }
        Command::Check { config } => {
            shutdown::restore_sigpipe_default();
            match Config::from_path(&config) {
                Ok(_) => ExitCode::from(EXIT_OK),
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(EXIT_USAGE)
                }
            }
        }
        Command::Tuning { json } => {
            shutdown::restore_sigpipe_default();
            let snapshot = tuning::collect_snapshot();
            let findings = tuning::evaluate_tuning(&snapshot);
            if json {
                match tuning::format_json(&findings) {
                    Ok(out) => {
                        println!("{out}");
                        ExitCode::from(EXIT_OK)
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::from(EXIT_FATAL)
                    }
                }
            } else {
                print!("{}", tuning::format_text(&findings));
                ExitCode::from(EXIT_OK)
            }
        }
        Command::ConfigSchema => {
            shutdown::restore_sigpipe_default();
            match Config::json_schema_redacted() {
                Ok(schema) => {
                    println!("{schema}");
                    ExitCode::from(EXIT_OK)
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(EXIT_FATAL)
                }
            }
        }
        Command::ConfigSet { key, value, config } => {
            shutdown::restore_sigpipe_default();
            match config_edit::set_config_key(&config, &key, &value) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(EXIT_USAGE)
                }
            }
        }
        Command::ConfigEdit { config } => {
            shutdown::restore_sigpipe_default();
            match config_edit::edit_config_interactive(&config) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(EXIT_USAGE)
                }
            }
        }
        Command::UserAdd { jid, config } => {
            shutdown::restore_sigpipe_default();
            run_user_command(&jid, &config, false)
        }
        Command::UserPasswd { jid, config } => {
            shutdown::restore_sigpipe_default();
            run_user_command(&jid, &config, true)
        }
        Command::Status {
            url,
            tui,
            interval_ms,
        } => {
            shutdown::restore_sigpipe_default();
            if tui {
                match crate::tui::run_tui(&url, Duration::from_millis(interval_ms)) {
                    Ok(()) => ExitCode::from(EXIT_OK),
                    Err(err) => {
                        eprintln!("error: {err}");
                        ExitCode::from(EXIT_FATAL)
                    }
                }
            } else {
                let snap = crate::tui::poll_status(&url, crate::tui::DEFAULT_HTTP_TIMEOUT);
                print!("{}", crate::tui::format_plain_summary(&snap));
                if snap.error.is_some() {
                    ExitCode::from(EXIT_FATAL)
                } else {
                    ExitCode::from(EXIT_OK)
                }
            }
        }
        Command::Server { config } => run_server(&config),
    }
}

#[cfg(unix)]
static ECHO_SAVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(unix)]
static ECHO_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
#[cfg(unix)]
static mut ECHO_TERMIOS: std::mem::MaybeUninit<libc::termios> = std::mem::MaybeUninit::uninit();

#[cfg(unix)]
extern "C" fn restore_echo_on_sigint(_sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    if ECHO_SAVED.swap(false, Ordering::AcqRel) {
        let fd = ECHO_FD.load(Ordering::Acquire);
        if fd >= 0 {
            // SAFETY: ECHO_TERMIOS was initialized before ECHO_SAVED was set to true,
            // and tcsetattr is async-signal-safe per POSIX.
            unsafe {
                let term = std::ptr::addr_of!(ECHO_TERMIOS) as *const libc::termios;
                let _ = libc::tcsetattr(fd, libc::TCSANOW, term);
            }
        }
    }
    // Restore default disposition and re-raise SIGINT so exit semantics match normal Ctrl-C.
    // SAFETY: Standard POSIX signal disposition reset and self-signal.
    unsafe {
        let _ = libc::signal(libc::SIGINT, libc::SIG_DFL);
        let _ = libc::raise(libc::SIGINT);
    }
}

/// RAII guard that disables terminal echo on Unix and restores original `termios`
/// on both normal `Drop` and `SIGINT`.
#[cfg(unix)]
struct EchoOff {
    fd: libc::c_int,
    original: libc::termios,
    prev_sigint: libc::sigaction,
}

#[cfg(unix)]
impl EchoOff {
    fn enter(fd: libc::c_int) -> Result<Self, String> {
        use std::sync::atomic::Ordering;
        let mut term = std::mem::MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: fd is a valid open terminal file descriptor and term is writable.
        if unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } != 0 {
            return Err(format!("tcgetattr failed: {}", io::Error::last_os_error()));
        }
        // SAFETY: tcgetattr succeeded and initialized term.
        let original = unsafe { term.assume_init() };
        let mut updated = original;
        updated.c_lflag &= !libc::ECHO;

        // Publish original termios for async-signal-safe SIGINT restoration.
        // SAFETY: Single-threaded CLI prompt; written before ECHO_SAVED Release store.
        unsafe {
            let slot = std::ptr::addr_of_mut!(ECHO_TERMIOS);
            (*slot).write(original);
        }
        ECHO_FD.store(fd, Ordering::Release);
        ECHO_SAVED.store(true, Ordering::Release);

        let mut sa = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        let mut prev_sigint = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: Installing async-signal-safe SIGINT handler.
        unsafe {
            let sa_ptr = sa.as_mut_ptr();
            (*sa_ptr).sa_sigaction = restore_echo_on_sigint as *const () as libc::sighandler_t;
            let _ = libc::sigemptyset(&mut (*sa_ptr).sa_mask);
            (*sa_ptr).sa_flags = 0;
            let _ = libc::sigaction(libc::SIGINT, sa_ptr, prev_sigint.as_mut_ptr());
        }
        // SAFETY: sigaction initialized prev_sigint.
        let prev_sigint = unsafe { prev_sigint.assume_init() };

        // SAFETY: fd is a valid terminal fd and updated is a valid termios struct.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &updated) } != 0 {
            ECHO_SAVED.store(false, Ordering::Release);
            // SAFETY: Restore previous SIGINT handler on failure.
            unsafe {
                let _ = libc::sigaction(libc::SIGINT, &prev_sigint, std::ptr::null_mut());
            }
            return Err(format!("tcsetattr failed: {}", io::Error::last_os_error()));
        }
        Ok(Self {
            fd,
            original,
            prev_sigint,
        })
    }
}

#[cfg(unix)]
impl Drop for EchoOff {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        ECHO_SAVED.store(false, Ordering::Release);
        // SAFETY: Restoring saved termios state and previous SIGINT handler.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            let _ = libc::sigaction(libc::SIGINT, &self.prev_sigint, std::ptr::null_mut());
        }
    }
}

fn read_password(prompt: &str) -> Result<Zeroizing<String>, String> {
    let is_tty = {
        #[cfg(unix)]
        {
            // SAFETY: Querying whether standard input is a terminal.
            unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    };

    let mut line = Zeroizing::new(String::new());
    if is_tty {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        #[cfg(unix)]
        let _guard = EchoOff::enter(libc::STDIN_FILENO)?;
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("failed to read password: {err}"))?;
        eprintln!();
    } else {
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("failed to read password from stdin: {err}"))?;
    }

    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("password must not be empty".to_string());
    }
    Ok(line)
}

fn run_user_command(jid_str: &str, config_path: &Path, is_passwd: bool) -> ExitCode {
    let bare_jid = match BareJid::parse(jid_str) {
        Ok(jid) => jid,
        Err(err) => {
            eprintln!("error: invalid JID '{jid_str}': {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let cfg = match Config::from_path(config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let password = match read_password("Password: ") {
        Ok(pw) => pw,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let credential = match sasl::generate_credential(password.as_bytes(), sasl::DEFAULT_ITERATIONS)
    {
        Ok(cred) => cred,
        Err(err) => {
            eprintln!("fatal: failed to derive SCRAM credential: {err}");
            return ExitCode::from(EXIT_FATAL);
        }
    };
    drop(password);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("fatal: failed to build tokio runtime: {err}");
            return ExitCode::from(EXIT_FATAL);
        }
    };

    let exit_code = runtime.block_on(async move {
        let store = match HiqliteStore::start_single_node(
            &cfg.storage.data_dir,
            &cfg.storage.raft_addr,
            &cfg.storage.api_addr,
            cfg.storage.secret_raft,
            cfg.storage.secret_api,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                eprintln!("fatal: failed to open hiqlite store: {err}");
                return EXIT_FATAL;
            }
        };

        let now = now_epoch_ms();
        let op_res = if is_passwd {
            store.update_password(&bare_jid, credential, now).await
        } else {
            store.create_account(&bare_jid, credential, now).await
        };

        let shutdown_res = store.shutdown().await;
        if let Err(err) = op_res {
            eprintln!("error: {err}");
            return EXIT_FATAL;
        }
        if let Err(err) = shutdown_res {
            eprintln!("fatal: failed to shut down hiqlite store: {err}");
            return EXIT_FATAL;
        }
        EXIT_OK
    });

    ExitCode::from(exit_code)
}

fn run_server(config_path: &Path) -> ExitCode {
    shutdown::ignore_sigpipe();

    if let Err(err) = verify_freebsd_malloc_hooks() {
        eprintln!("fatal: {err}");
        return ExitCode::from(EXIT_FATAL);
    }

    let cfg = match Config::from_path(config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let mut log_guard = match logging::init(&cfg.logging) {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("fatal: {err}");
            return ExitCode::from(EXIT_FATAL);
        }
    };

    shutdown::install_panic_hook();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("fatal: failed to build tokio runtime: {err}");
            let _ = log_guard.flush();
            return ExitCode::from(EXIT_FATAL);
        }
    };

    let config_path_owned = config_path.to_path_buf();
    let live_cfg = Live::new(cfg.clone());
    let readiness = ReadinessState::new(true);
    let registry = MetricsRegistry::new();
    let coordinator = ShutdownCoordinator::new(
        readiness.clone(),
        Duration::from_millis(cfg.shutdown.drain_timeout_ms),
    );

    let exit_code = runtime.block_on(async move {
        let domain_jid = match BareJid::parse(&cfg.server.domain) {
            Ok(jid) => jid,
            Err(err) => {
                eprintln!(
                    "error: invalid server.domain '{}': {err}",
                    cfg.server.domain
                );
                return EXIT_USAGE;
            }
        };

        let trusted_proxies =
            match TrustedProxies::parse(&cfg.server.proxy_protocol.trusted_proxies) {
                Ok(tp) => tp,
                Err(err) => {
                    eprintln!("error: {err}");
                    return EXIT_USAGE;
                }
            };

        let tls_acceptors = match (&cfg.server.tls.cert_path, &cfg.server.tls.key_path) {
            (Some(cert), Some(key)) => match TlsAcceptorSet::from_files(cert, key) {
                Ok(set) => Some(set),
                Err(err) => {
                    eprintln!("fatal: failed to load TLS certificates: {err}");
                    return EXIT_FATAL;
                }
            },
            _ => None,
        };

        let (obs_stop_tx, obs_stop_rx) = watch::channel(false);
        let obs_handle = if cfg.metrics.enabled {
            let bind_addr: SocketAddr = match cfg.metrics.bind.parse() {
                Ok(addr) => addr,
                Err(err) => {
                    eprintln!("error: invalid metrics.bind: {err}");
                    return EXIT_USAGE;
                }
            };
            let listener = match TcpListener::bind(bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("fatal: failed to bind observability listener {bind_addr}: {err}");
                    return EXIT_FATAL;
                }
            };
            Some(metrics::spawn_server(
                listener,
                readiness,
                registry,
                &cfg.metrics,
                obs_stop_rx,
            ))
        } else {
            None
        };

        let store = match HiqliteStore::start_single_node(
            &cfg.storage.data_dir,
            &cfg.storage.raft_addr,
            &cfg.storage.api_addr,
            cfg.storage.secret_raft.clone(),
            cfg.storage.secret_api.clone(),
        )
        .await
        {
            Ok(s) => Arc::new(s),
            Err(err) => {
                eprintln!("fatal: failed to open hiqlite store: {err}");
                let _ = obs_stop_tx.send(true);
                return EXIT_FATAL;
            }
        };

        let router = Arc::new(Router::new());
        let sm_registry = Arc::new(crate::handlers::sm::SmRegistry::new());
        let (mam_batcher, mam_handle) = crate::handlers::mam::MamBatcher::spawn(
            Arc::clone(&store) as Arc<dyn Store>,
            crate::handlers::mam::DEFAULT_BATCH_QUEUE_CAP,
            crate::handlers::mam::DEFAULT_BATCH_SIZE,
            crate::handlers::mam::DEFAULT_BATCH_FLUSH_INTERVAL,
        );
        let (push_dispatcher, _push_handle) = if cfg.push.enabled {
            let (disp, push_rx) =
                crate::handlers::push::PushDispatcher::new(cfg.push.queue_capacity);
            let policy = crate::plugins::HttpPolicy::new(Vec::new(), 4);
            let sender: Arc<dyn crate::handlers::push::PushSender> =
                Arc::new(crate::handlers::push::HttpPushSender::new(
                    String::new(),
                    policy,
                    Duration::from_secs(3),
                ));
            let task = crate::handlers::push::spawn_push_worker(push_rx, sender);
            (Some(Arc::new(disp)), Some(task))
        } else {
            (None, None)
        };
        let http_upload_cfg = if cfg.http_upload.enabled {
            Some(Arc::new(cfg.http_upload.clone()))
        } else {
            None
        };
        let muc_manager = Arc::new(crate::handlers::muc::MucManager::default());

        let (accept_stop_tx, accept_stop_rx) = watch::channel(false);
        let mut listener_handles = Vec::new();

        let cluster_forwarder = if cfg.cluster.enabled {
            let (Some(ca), Some(cert), Some(key)) = (
                &cfg.cluster.ca_path,
                &cfg.cluster.cert_path,
                &cfg.cluster.key_path,
            ) else {
                eprintln!(
                    "error: cluster.enabled = true requires cluster.ca_path, cert_path, and key_path"
                );
                let _ = store.shutdown().await;
                let _ = obs_stop_tx.send(true);
                return EXIT_USAGE;
            };
            let ca_pem = match std::fs::read(ca) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "fatal: failed to read cluster.ca_path '{}': {err}",
                        ca.display()
                    );
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            let cert_pem = match std::fs::read(cert) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "fatal: failed to read cluster.cert_path '{}': {err}",
                        cert.display()
                    );
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            let key_pem = match std::fs::read(key) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "fatal: failed to read cluster.key_path '{}': {err}",
                        key.display()
                    );
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            let srv_cfg = match crate::cluster::build_mtls_server_config(&cert_pem, &key_pem, &ca_pem)
            {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("fatal: invalid cluster mTLS server config: {err}");
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            let cli_cfg = match crate::cluster::build_mtls_client_config(&cert_pem, &key_pem, &ca_pem)
            {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("fatal: invalid cluster mTLS client config: {err}");
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            let rpc_addr: SocketAddr = match cfg.cluster.bind.parse() {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("error: invalid cluster.bind '{}': {err}", cfg.cluster.bind);
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_USAGE;
                }
            };
            let mut peers = Vec::with_capacity(cfg.cluster.peers.len());
            for p in &cfg.cluster.peers {
                let addr: SocketAddr = match p.parse() {
                    Ok(a) => a,
                    Err(err) => {
                        eprintln!("error: invalid cluster.peers entry '{p}': {err}");
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_USAGE;
                    }
                };
                let sn = rustls_pki_types::ServerName::from(addr.ip()).to_owned();
                peers.push((addr, sn));
            }
            let rpc_listener = match TcpListener::bind(rpc_addr).await {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("fatal: failed to bind cluster RPC listener {rpc_addr}: {err}");
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            tracing::info!(bind = %rpc_addr, "cluster mTLS RPC listener started");
            listener_handles.push(crate::cluster::spawn_rpc_server(
                rpc_listener,
                Arc::new(srv_cfg),
                Arc::clone(&router),
                accept_stop_rx.clone(),
            ));
            Some(crate::cluster::ClusterForwarder::new(
                peers,
                Arc::new(cli_cfg),
                Duration::from_millis(cfg.cluster.rpc_timeout_ms),
            ))
        } else {
            None
        };

        let services = crate::handlers::RuntimeServices {
            sm_registry: Some(sm_registry),
            mam_batcher: Some(mam_batcher),
            push: push_dispatcher,
            cluster: cluster_forwarder,
            http_upload: http_upload_cfg,
            muc: Some(muc_manager),
            extdisco: None,
            auth_backend: None,
            emfor_health: None,
        };

        let ctx = Arc::new(HandlerContext {
            domain: domain_jid,
            store: Arc::clone(&store) as Arc<dyn Store>,
            router: Arc::clone(&router),
            services,
        });

        let conn_limit = Arc::new(Semaphore::new(cfg.server.max_connections));
        let proxy_enabled = cfg.server.proxy_protocol.enabled;
        let proxy_timeout = Duration::from_millis(cfg.server.proxy_protocol.header_timeout_ms);

        if cfg.websocket.enabled {
            match cfg.websocket.bind.parse::<SocketAddr>() {
                Ok(ws_addr) => match TcpListener::bind(ws_addr).await {
                    Ok(ws_listener) => {
                        let ws_path = cfg.websocket.path.clone();
                        let ws_ctx = Arc::clone(&ctx);
                        let mut ws_stop = accept_stop_rx.clone();
                        let ws_limit = Arc::clone(&conn_limit);
                        tracing::info!(bind = %ws_addr, path = %ws_path, "WebSocket C2S listener started");
                        listener_handles.push(tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = ws_stop.changed() => {
                                        if *ws_stop.borrow() {
                                            break;
                                        }
                                    }
                                    res = ws_listener.accept() => {
                                        if let Ok((stream, _)) = res
                                            && let Ok(permit) = Arc::clone(&ws_limit).try_acquire_owned()
                                        {
                                            let path = ws_path.clone();
                                            let c = Arc::clone(&ws_ctx);
                                            tokio::spawn(async move {
                                                let _permit = permit;
                                                crate::ws::handle_ws_connection(stream, &path, c).await;
                                            });
                                        }
                                    }
                                }
                            }
                        }));
                    }
                    Err(err) => tracing::warn!(error = %err, "failed to bind WebSocket listener"),
                },
                Err(err) => tracing::warn!(error = %err, "invalid websocket.bind address"),
            }
        }

        if cfg.s2s.enabled {
            let (Some(cert), Some(key)) = (&cfg.s2s.cert_path, &cfg.s2s.key_path) else {
                eprintln!("error: s2s.enabled = true requires s2s.cert_path and s2s.key_path");
                let _ = accept_stop_tx.send(true);
                let _ = store.shutdown().await;
                let _ = obs_stop_tx.send(true);
                return EXIT_USAGE;
            };
            let s2s_tls_cfg = if let Some(ca) = &cfg.s2s.ca_path {
                let ca_pem = match std::fs::read(ca) {
                    Ok(b) => b,
                    Err(err) => {
                        eprintln!("fatal: failed to read s2s.ca_path '{}': {err}", ca.display());
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_FATAL;
                    }
                };
                let cert_pem = match std::fs::read(cert) {
                    Ok(b) => b,
                    Err(err) => {
                        eprintln!(
                            "fatal: failed to read s2s.cert_path '{}': {err}",
                            cert.display()
                        );
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_FATAL;
                    }
                };
                let key_pem = match std::fs::read(key) {
                    Ok(b) => b,
                    Err(err) => {
                        eprintln!(
                            "fatal: failed to read s2s.key_path '{}': {err}",
                            key.display()
                        );
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_FATAL;
                    }
                };
                match crate::cluster::build_mtls_server_config(&cert_pem, &key_pem, &ca_pem) {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!("fatal: invalid S2S mTLS config: {err}");
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_FATAL;
                    }
                }
            } else {
                match crate::tls::load_server_config(cert, key, &[b"xmpp-server"]) {
                    Ok(c) => c,
                    Err(err) => {
                        eprintln!("fatal: invalid S2S TLS config: {err}");
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_FATAL;
                    }
                }
            };
            let s2s_addr: SocketAddr = match cfg.s2s.bind.parse() {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("error: invalid s2s.bind '{}': {err}", cfg.s2s.bind);
                    let _ = accept_stop_tx.send(true);
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_USAGE;
                }
            };
            let s2s_listener = match TcpListener::bind(s2s_addr).await {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("fatal: failed to bind S2S listener {s2s_addr}: {err}");
                    let _ = accept_stop_tx.send(true);
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            let s2s_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(s2s_tls_cfg));
            let s2s_limit = Arc::new(Semaphore::new(cfg.s2s.max_connections));
            let mut s2s_stop = accept_stop_rx.clone();
            tracing::info!(bind = %s2s_addr, "S2S strict TLS listener started");
            listener_handles.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = s2s_stop.changed() => {
                            if *s2s_stop.borrow() {
                                break;
                            }
                        }
                        res = s2s_listener.accept() => {
                            if let Ok((tcp, peer)) = res
                                && let Ok(permit) = Arc::clone(&s2s_limit).try_acquire_owned()
                            {
                                let acceptor = s2s_acceptor.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    match tokio::time::timeout(
                                        crate::s2s::S2S_IO_TIMEOUT,
                                        acceptor.accept(tcp),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_tls)) => {
                                            tracing::debug!(peer = %peer, "S2S TLS peer accepted");
                                        }
                                        _ => {
                                            tracing::debug!(peer = %peer, "S2S TLS handshake rejected or timed out");
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
            }));
        }

        if let Some(ref acceptors) = tls_acceptors {
            let starttls_addr: SocketAddr = match cfg.server.bind.parse() {
                Ok(addr) => addr,
                Err(err) => {
                    eprintln!("error: invalid server.bind: {err}");
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_USAGE;
                }
            };
            let starttls_listener = match TcpListener::bind(starttls_addr).await {
                Ok(l) => l,
                Err(err) => {
                    eprintln!("fatal: failed to bind STARTTLS listener {starttls_addr}: {err}");
                    let _ = store.shutdown().await;
                    let _ = obs_stop_tx.send(true);
                    return EXIT_FATAL;
                }
            };
            tracing::info!(bind = %starttls_addr, "STARTTLS C2S listener started");
            listener_handles.push(spawn_c2s_listener(
                starttls_listener,
                acceptors.starttls.clone(),
                Arc::clone(&ctx),
                Arc::clone(&conn_limit),
                proxy_enabled,
                trusted_proxies.clone(),
                proxy_timeout,
                accept_stop_rx.clone(),
                false,
            ));

            if let Some(ref direct_bind_str) = cfg.server.direct_tls_bind {
                let direct_addr: SocketAddr = match direct_bind_str.parse() {
                    Ok(addr) => addr,
                    Err(err) => {
                        eprintln!("error: invalid server.direct_tls_bind: {err}");
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_USAGE;
                    }
                };
                let direct_listener = match TcpListener::bind(direct_addr).await {
                    Ok(l) => l,
                    Err(err) => {
                        eprintln!("fatal: failed to bind Direct TLS listener {direct_addr}: {err}");
                        let _ = accept_stop_tx.send(true);
                        let _ = store.shutdown().await;
                        let _ = obs_stop_tx.send(true);
                        return EXIT_FATAL;
                    }
                };
                tracing::info!(bind = %direct_addr, "Direct TLS C2S listener started");
                listener_handles.push(spawn_c2s_listener(
                    direct_listener,
                    acceptors.direct_tls.clone(),
                    Arc::clone(&ctx),
                    Arc::clone(&conn_limit),
                    proxy_enabled,
                    trusted_proxies,
                    proxy_timeout,
                    accept_stop_rx,
                    true,
                ));
            }
        } else {
            tracing::warn!(
                "TLS cert_path/key_path not configured; running without C2S TLS listeners"
            );
        }

        let accept_stop_for_drain = accept_stop_tx.clone();
        let router_for_drain = Arc::clone(&router);
        coordinator.register_drain(Box::new(move || {
            Box::pin(async move {
                let _ = accept_stop_for_drain.send(true);
                let notified = router_for_drain.broadcast_close_stream();
                tracing::info!(
                    sessions = notified,
                    "broadcast </stream:stream> to active sessions"
                );
                while router_for_drain.active_sessions() > 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        }));

        tracing::info!(domain = %cfg.server.domain, "stanzad started");

        let skip_rx = match wait_for_termination(live_cfg, tls_acceptors, config_path_owned).await {
            Ok(rx) => rx,
            Err(err) => {
                eprintln!("fatal: failed to install signal handlers: {err}");
                let _ = accept_stop_tx.send(true);
                let _ = store.shutdown().await;
                let _ = obs_stop_tx.send(true);
                return EXIT_FATAL;
            }
        };

        tracing::info!("shutdown signal received; starting two-phase shutdown");

        let _ = coordinator
            .execute(
                async move {
                    if let Some(rx) = skip_rx {
                        let _ = rx.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                },
                || {
                    let _ = accept_stop_tx.send(true);
                    let _ = obs_stop_tx.send(true);
                },
            )
            .await;

        for handle in listener_handles {
            let _ = handle.await;
        }
        // Drop HandlerContext so MamBatcher's channel closes and flushes pending batches.
        drop(ctx);
        let _ = tokio::time::timeout(Duration::from_secs(3), mam_handle).await;

        // Always shut down HiqliteStore after session draining finishes, times out,
        // or is skipped by a second SIGTERM.
        match tokio::time::timeout(Duration::from_secs(5), store.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(error = %err, "failed to shut down hiqlite store cleanly");
            }
            Err(_) => {
                tracing::error!("timed out shutting down hiqlite store");
            }
        }

        let _ = logging::flush_global(Duration::from_millis(cfg.logging.flush_timeout_ms));

        if let Some(handle) = obs_handle {
            let _ = handle.await;
        }

        EXIT_OK
    });

    let _ = log_guard.flush();
    ExitCode::from(exit_code)
}

#[allow(clippy::too_many_arguments)]
fn spawn_c2s_listener(
    listener: TcpListener,
    tls_live: Live<Arc<rustls::ServerConfig>>,
    ctx: Arc<HandlerContext>,
    conn_limit: Arc<Semaphore>,
    proxy_enabled: bool,
    trusted_proxies: TrustedProxies,
    proxy_timeout: Duration,
    mut stop_rx: watch::Receiver<bool>,
    is_direct_tls: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let (mut stream, peer_addr) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "C2S accept failed");
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                        tracing::warn!(peer = %peer_addr, "max_connections reached; dropping connection");
                        drop(stream);
                        continue;
                    };
                    let tls_live = tls_live.clone();
                    let ctx = Arc::clone(&ctx);
                    let trusted = trusted_proxies.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let client_addr = match proxy_proto::resolve_client_addr(
                            &mut stream,
                            peer_addr,
                            proxy_enabled,
                            &trusted,
                            proxy_timeout,
                        )
                        .await
                        {
                            Ok(addr) => addr,
                            Err(err) => {
                                tracing::debug!(peer = %peer_addr, error = %err, "rejected connection during PROXY protocol v2 check");
                                return;
                            }
                        };
                        if is_direct_tls {
                            session::handle_direct_tls_connection(stream, client_addr, tls_live, ctx).await;
                        } else {
                            session::handle_starttls_connection(stream, client_addr, tls_live, ctx).await;
                        }
                    });
                }
            }
        }
    })
}

#[cfg(unix)]
async fn wait_for_termination(
    live_cfg: Live<Config>,
    tls_acceptors: Option<TlsAcceptorSet>,
    config_path: PathBuf,
) -> Result<Option<tokio::sync::oneshot::Receiver<()>>, std::io::Error> {
    let rx = shutdown::await_server_termination(move || {
        let res = live_cfg.try_reload(|| Config::from_path(&config_path));
        match res {
            Ok(()) => {
                tracing::info!("reloaded configuration on SIGHUP");
                if let Some(ref acceptors) = tls_acceptors {
                    let current = live_cfg.get();
                    if let (Some(cert), Some(key)) =
                        (&current.server.tls.cert_path, &current.server.tls.key_path)
                    {
                        match acceptors.reload_from_files(cert, key) {
                            Ok(()) => tracing::info!("reloaded TLS certificates on SIGHUP"),
                            Err(err) => {
                                tracing::warn!(error = %err, "failed to reload TLS certificates on SIGHUP")
                            }
                        }
                    }
                }
            }
            Err(err) => tracing::warn!(error = %err, "failed to reload configuration on SIGHUP"),
        }
    })
    .await?;
    Ok(Some(rx))
}

#[cfg(not(unix))]
async fn wait_for_termination(
    _live_cfg: Live<Config>,
    _tls_acceptors: Option<TlsAcceptorSet>,
    _config_path: PathBuf,
) -> Result<Option<tokio::sync::oneshot::Receiver<()>>, std::io::Error> {
    tokio::signal::ctrl_c().await?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_valid_subcommands() -> Result<(), String> {
        assert_eq!(parse_args(&args(&["version"])).must()?, Command::Version);
        assert_eq!(
            parse_args(&args(&["check", "--config", "/tmp/a.toml"])).must()?,
            Command::Check {
                config: PathBuf::from("/tmp/a.toml"),
            }
        );
        assert_eq!(
            parse_args(&args(&["server", "--config=/tmp/b.toml"])).must()?,
            Command::Server {
                config: PathBuf::from("/tmp/b.toml"),
            }
        );
        assert_eq!(
            parse_args(&args(&[
                "user",
                "add",
                "alice@example.com",
                "--config",
                "/tmp/c.toml"
            ]))
            .must()?,
            Command::UserAdd {
                jid: "alice@example.com".to_string(),
                config: PathBuf::from("/tmp/c.toml"),
            }
        );
        assert_eq!(
            parse_args(&args(&[
                "user",
                "passwd",
                "alice@example.com",
                "--config=/tmp/d.toml"
            ]))
            .must()?,
            Command::UserPasswd {
                jid: "alice@example.com".to_string(),
                config: PathBuf::from("/tmp/d.toml"),
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_unknown_subcommand_and_missing_config() -> Result<(), String> {
        let err = parse_args(&args(&["unknown-cmd"])).must_err()?;
        assert!(err.contains("unknown subcommand"));

        let missing = parse_args(&args(&["check"])).must_err()?;
        assert!(missing.contains("--config"));
        Ok(())
    }
}
