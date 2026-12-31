//! Read-only OS tuning diagnostics separating metric collection from pure rules.

use std::fmt;

use serde::Serialize;

/// Collected host networking and file descriptor limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SystemSnapshot {
    pub os: String,
    pub nofile_soft: Option<u64>,
    pub nofile_hard: Option<u64>,
    pub somaxconn: Option<u64>,
    pub tcp_rmem_max: Option<u64>,
    pub tcp_wmem_max: Option<u64>,
}

/// Evaluation severity for a tuning check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TuningStatus {
    Ok,
    Warn,
}

impl fmt::Display for TuningStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("ok"),
            Self::Warn => f.write_str("warn"),
        }
    }
}

/// Single diagnostic result produced by [`evaluate_tuning`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TuningFinding {
    pub check: String,
    pub status: TuningStatus,
    pub current: String,
    pub recommended: String,
    pub hint: String,
}

pub const RECOMMENDED_NOFILE: u64 = 65_536;
pub const RECOMMENDED_SOMAXCONN: u64 = 4_096;
pub const RECOMMENDED_TCP_BUF_MAX: u64 = 16 * 1024 * 1024;

/// Pure tuning rule evaluator testable on any host OS.
pub fn evaluate_tuning(snapshot: &SystemSnapshot) -> Vec<TuningFinding> {
    let is_freebsd = snapshot.os == "freebsd";
    let mut findings = Vec::with_capacity(4);

    // 1. Open file descriptor limit (RLIMIT_NOFILE).
    match snapshot.nofile_soft {
        Some(soft) if soft >= RECOMMENDED_NOFILE => findings.push(TuningFinding {
            check: "nofile_soft".to_string(),
            status: TuningStatus::Ok,
            current: soft.to_string(),
            recommended: format!(">= {RECOMMENDED_NOFILE}"),
            hint: "OK".to_string(),
        }),
        Some(soft) => findings.push(TuningFinding {
            check: "nofile_soft".to_string(),
            status: TuningStatus::Warn,
            current: soft.to_string(),
            recommended: format!(">= {RECOMMENDED_NOFILE}"),
            hint: if is_freebsd {
                "Raise openfiles in /etc/login.conf or service limits".to_string()
            } else {
                "Raise LimitNOFILE=65536 in systemd unit or ulimit -n 65536".to_string()
            },
        }),
        None => findings.push(TuningFinding {
            check: "nofile_soft".to_string(),
            status: TuningStatus::Warn,
            current: "unknown".to_string(),
            recommended: format!(">= {RECOMMENDED_NOFILE}"),
            hint: "Could not read RLIMIT_NOFILE".to_string(),
        }),
    }

    // 2. Listen backlog cap (somaxconn).
    match snapshot.somaxconn {
        Some(val) if val >= RECOMMENDED_SOMAXCONN => findings.push(TuningFinding {
            check: "somaxconn".to_string(),
            status: TuningStatus::Ok,
            current: val.to_string(),
            recommended: format!(">= {RECOMMENDED_SOMAXCONN}"),
            hint: "OK".to_string(),
        }),
        Some(val) => findings.push(TuningFinding {
            check: "somaxconn".to_string(),
            status: TuningStatus::Warn,
            current: val.to_string(),
            recommended: format!(">= {RECOMMENDED_SOMAXCONN}"),
            hint: if is_freebsd {
                format!("sysctl kern.ipc.soacceptqueue={RECOMMENDED_SOMAXCONN}")
            } else {
                format!("sysctl -w net.core.somaxconn={RECOMMENDED_SOMAXCONN}")
            },
        }),
        None => findings.push(TuningFinding {
            check: "somaxconn".to_string(),
            status: TuningStatus::Ok,
            current: "unavailable".to_string(),
            recommended: format!(">= {RECOMMENDED_SOMAXCONN}"),
            hint: "Metric unavailable on this host".to_string(),
        }),
    }

    // 3. TCP receive buffer max.
    findings.push(eval_tcp_buf(
        "tcp_rmem_max",
        snapshot.tcp_rmem_max,
        is_freebsd,
        "net.inet.tcp.recvbuf_max",
        "net.core.rmem_max",
    ));

    // 4. TCP send buffer max.
    findings.push(eval_tcp_buf(
        "tcp_wmem_max",
        snapshot.tcp_wmem_max,
        is_freebsd,
        "net.inet.tcp.sendbuf_max",
        "net.core.wmem_max",
    ));

    findings
}

fn eval_tcp_buf(
    check: &str,
    value: Option<u64>,
    is_freebsd: bool,
    freebsd_key: &str,
    linux_key: &str,
) -> TuningFinding {
    match value {
        Some(val) if val >= RECOMMENDED_TCP_BUF_MAX => TuningFinding {
            check: check.to_string(),
            status: TuningStatus::Ok,
            current: val.to_string(),
            recommended: format!(">= {RECOMMENDED_TCP_BUF_MAX}"),
            hint: "OK".to_string(),
        },
        Some(val) => TuningFinding {
            check: check.to_string(),
            status: TuningStatus::Warn,
            current: val.to_string(),
            recommended: format!(">= {RECOMMENDED_TCP_BUF_MAX}"),
            hint: if is_freebsd {
                format!("sysctl {freebsd_key}={RECOMMENDED_TCP_BUF_MAX}")
            } else {
                format!("sysctl -w {linux_key}={RECOMMENDED_TCP_BUF_MAX}")
            },
        },
        None => TuningFinding {
            check: check.to_string(),
            status: TuningStatus::Ok,
            current: "unavailable".to_string(),
            recommended: format!(">= {RECOMMENDED_TCP_BUF_MAX}"),
            hint: "Metric unavailable on this host".to_string(),
        },
    }
}

/// Formats tuning findings as human-readable text.
pub fn format_text(findings: &[TuningFinding]) -> String {
    let mut out = String::new();
    for f in findings {
        out.push_str(&format!(
            "[{}] {} = {} (recommended: {}) -- {}\n",
            f.status, f.check, f.current, f.recommended, f.hint
        ));
    }
    out
}

/// Formats tuning findings as a JSON array string.
pub fn format_json(findings: &[TuningFinding]) -> Result<String, String> {
    serde_json::to_string_pretty(findings).map_err(|e| format!("failed to serialize JSON: {e}"))
}

/// Collects a [`SystemSnapshot`] from the current operating system.
pub fn collect_snapshot() -> SystemSnapshot {
    let (nofile_soft, nofile_hard) = read_nofile_limit();
    SystemSnapshot {
        os: std::env::consts::OS.to_string(),
        nofile_soft,
        nofile_hard,
        somaxconn: read_somaxconn(),
        tcp_rmem_max: read_tcp_rmem_max(),
        tcp_wmem_max: read_tcp_wmem_max(),
    }
}

#[cfg(unix)]
fn read_nofile_limit() -> (Option<u64>, Option<u64>) {
    let mut rlim = std::mem::MaybeUninit::<libc::rlimit>::zeroed();
    // SAFETY: rlim points to valid writable storage for getrlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, rlim.as_mut_ptr()) } != 0 {
        return (None, None);
    }
    // SAFETY: getrlimit succeeded and initialized rlim.
    let rlim = unsafe { rlim.assume_init() };
    (Some(rlim.rlim_cur), Some(rlim.rlim_max))
}

#[cfg(not(unix))]
fn read_nofile_limit() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn read_proc_u64(path: &str) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
fn read_sysctl_u64(key: &str) -> Option<u64> {
    let out = std::process::Command::new("sysctl")
        .args(["-n", key])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
fn read_somaxconn() -> Option<u64> {
    read_proc_u64("/proc/sys/net/core/somaxconn")
}

#[cfg(target_os = "freebsd")]
fn read_somaxconn() -> Option<u64> {
    read_sysctl_u64("kern.ipc.soacceptqueue")
}

#[cfg(target_os = "macos")]
fn read_somaxconn() -> Option<u64> {
    read_sysctl_u64("kern.ipc.somaxconn")
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
fn read_somaxconn() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn read_tcp_rmem_max() -> Option<u64> {
    read_proc_u64("/proc/sys/net/core/rmem_max")
}

#[cfg(target_os = "freebsd")]
fn read_tcp_rmem_max() -> Option<u64> {
    read_sysctl_u64("net.inet.tcp.recvbuf_max")
}

#[cfg(target_os = "macos")]
fn read_tcp_rmem_max() -> Option<u64> {
    read_sysctl_u64("net.inet.tcp.recvspace")
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
fn read_tcp_rmem_max() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn read_tcp_wmem_max() -> Option<u64> {
    read_proc_u64("/proc/sys/net/core/wmem_max")
}

#[cfg(target_os = "freebsd")]
fn read_tcp_wmem_max() -> Option<u64> {
    read_sysctl_u64("net.inet.tcp.sendbuf_max")
}

#[cfg(target_os = "macos")]
fn read_tcp_wmem_max() -> Option<u64> {
    read_sysctl_u64("net.inet.tcp.sendspace")
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
fn read_tcp_wmem_max() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Must;

    #[test]
    fn low_nofile_and_somaxconn_emit_warnings_with_os_hints() -> Result<(), String> {
        let linux = SystemSnapshot {
            os: "linux".to_string(),
            nofile_soft: Some(1024),
            nofile_hard: Some(4096),
            somaxconn: Some(128),
            tcp_rmem_max: Some(212_992),
            tcp_wmem_max: Some(32 * 1024 * 1024),
        };
        let findings = evaluate_tuning(&linux);
        assert_eq!(findings[0].check, "nofile_soft");
        assert_eq!(findings[0].status, TuningStatus::Warn);
        assert!(findings[0].hint.contains("LimitNOFILE"));
        assert_eq!(findings[1].status, TuningStatus::Warn);
        assert!(findings[1].hint.contains("net.core.somaxconn"));
        assert_eq!(findings[2].status, TuningStatus::Warn);
        assert!(findings[2].hint.contains("net.core.rmem_max"));
        assert_eq!(findings[3].status, TuningStatus::Ok);

        let freebsd = SystemSnapshot {
            os: "freebsd".to_string(),
            nofile_soft: Some(65_536),
            nofile_hard: Some(65_536),
            somaxconn: Some(128),
            tcp_rmem_max: Some(2 * 1024 * 1024),
            tcp_wmem_max: Some(2 * 1024 * 1024),
        };
        let fb_findings = evaluate_tuning(&freebsd);
        assert_eq!(fb_findings[0].status, TuningStatus::Ok);
        assert!(fb_findings[1].hint.contains("kern.ipc.soacceptqueue"));

        let json_str = format_json(&fb_findings)?;
        let parsed: serde_json::Value = serde_json::from_str(&json_str).must()?;
        assert!(parsed.is_array());
        assert_eq!(parsed.as_array().map(Vec::len), Some(4));
        Ok(())
    }
}
