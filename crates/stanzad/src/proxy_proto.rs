//! Optional HAProxy PROXY protocol v2 parser guarded by a trusted CIDR list.
//!
//! Headers are ONLY accepted when PROXY protocol v2 is explicitly enabled AND
//! the TCP peer IP matches one of the configured trusted proxy CIDRs.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// PROXY protocol v2 binary signature (12 bytes).
pub const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Fixed header length before the variable address/TLV payload.
pub const V2_HEADER_LEN: usize = 16;

/// Maximum permitted address payload length to guard against oversized headers.
pub const MAX_V2_ADDR_LEN: usize = 1024;

/// Parsed list of trusted proxy CIDRs.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

impl TrustedProxies {
    /// Parses CIDR strings (e.g. `"127.0.0.1/32"`, `"10.0.0.0/8"`, `"::1/128"`).
    pub fn parse(cidrs: &[String]) -> Result<Self, ProxyProtoError> {
        let mut nets = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            let net = raw
                .parse::<IpNet>()
                .map_err(|err| ProxyProtoError::InvalidCidr(format!("{raw}: {err}")))?;
            nets.push(net);
        }
        Ok(Self { nets })
    }

    /// Returns `true` if `ip` (or its canonicalized IPv4 form when IPv4-mapped
    /// IPv6) belongs to at least one trusted CIDR.
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.nets
            .iter()
            .any(|net| net.contains(&ip) || net.contains(&canonical))
    }

    /// Returns `true` if no trusted CIDRs are configured.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

/// Errors produced while validating or parsing a PROXY protocol v2 header.
#[derive(Debug)]
pub enum ProxyProtoError {
    UntrustedPeer(IpAddr),
    InvalidCidr(String),
    InvalidHeader(&'static str),
    Io(std::io::Error),
    Timeout,
}

impl fmt::Display for ProxyProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedPeer(ip) => {
                write!(f, "PROXY protocol v2 rejected from untrusted peer {ip}")
            }
            Self::InvalidCidr(msg) => write!(f, "invalid trusted proxy CIDR: {msg}"),
            Self::InvalidHeader(msg) => write!(f, "invalid PROXY protocol v2 header: {msg}"),
            Self::Io(err) => write!(f, "PROXY protocol v2 I/O error: {err}"),
            Self::Timeout => f.write_str("timed out reading PROXY protocol v2 header"),
        }
    }
}

impl Error for ProxyProtoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Parses a complete PROXY protocol v2 header frame from `buf`.
///
/// Returns `(resolved_src_addr, total_bytes_consumed)`.
/// For `LOCAL` commands or `UNSPEC` families, `resolved_src_addr` is `None`.
pub fn parse_v2_header(buf: &[u8]) -> Result<(Option<SocketAddr>, usize), ProxyProtoError> {
    if buf.len() < V2_HEADER_LEN {
        return Err(ProxyProtoError::InvalidHeader("truncated v2 header"));
    }
    if buf[..12] != V2_SIGNATURE {
        return Err(ProxyProtoError::InvalidHeader("bad v2 signature"));
    }

    let ver_cmd = buf[12];
    let version = ver_cmd >> 4;
    let command = ver_cmd & 0x0F;
    if version != 2 {
        return Err(ProxyProtoError::InvalidHeader("unsupported version"));
    }

    let fam_proto = buf[13];
    let addr_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if addr_len > MAX_V2_ADDR_LEN {
        return Err(ProxyProtoError::InvalidHeader("address payload too large"));
    }

    let total_len = V2_HEADER_LEN + addr_len;
    if buf.len() < total_len {
        return Err(ProxyProtoError::InvalidHeader(
            "truncated v2 address payload",
        ));
    }

    let payload = &buf[V2_HEADER_LEN..total_len];
    match command {
        0x0 => Ok((None, total_len)), // LOCAL
        0x1 => match fam_proto {
            0x11 => {
                // AF_INET / STREAM
                if payload.len() < 12 {
                    return Err(ProxyProtoError::InvalidHeader("truncated IPv4 addresses"));
                }
                let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                Ok((
                    Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                    total_len,
                ))
            }
            0x21 => {
                // AF_INET6 / STREAM
                if payload.len() < 36 {
                    return Err(ProxyProtoError::InvalidHeader("truncated IPv6 addresses"));
                }
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&payload[..16]);
                let src_ip = Ipv6Addr::from(octets);
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                Ok((
                    Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)),
                    total_len,
                ))
            }
            0x00 => Ok((None, total_len)), // UNSPEC
            _ => Err(ProxyProtoError::InvalidHeader(
                "unsupported address family or protocol",
            )),
        },
        _ => Err(ProxyProtoError::InvalidHeader("unsupported command")),
    }
}

/// Resolves the effective client `SocketAddr` for an accepted TCP connection.
///
/// - When `enabled == false`, returns `peer_addr` without reading any bytes.
/// - When `enabled == true` and `peer_addr.ip()` is NOT in `trusted`:
///   returns `Err(ProxyProtoError::UntrustedPeer(...))` so the connection is closed.
/// - When `enabled == true` and `peer_addr.ip()` IS in `trusted`:
///   reads and validates the PROXY protocol v2 header within `timeout_dur`.
pub async fn resolve_client_addr(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    enabled: bool,
    trusted: &TrustedProxies,
    timeout_dur: Duration,
) -> Result<SocketAddr, ProxyProtoError> {
    if !enabled {
        return Ok(peer_addr);
    }

    if !trusted.is_trusted(peer_addr.ip()) {
        // Peek briefly to verify if an untrusted peer sent a spoofed v2 preamble;
        // either way, reject untrusted peers when PROXY protocol is enabled.
        return Err(ProxyProtoError::UntrustedPeer(peer_addr.ip()));
    }

    let read_fut = async {
        let mut header = [0_u8; V2_HEADER_LEN];
        stream
            .read_exact(&mut header)
            .await
            .map_err(ProxyProtoError::Io)?;

        if header[..12] != V2_SIGNATURE {
            return Err(ProxyProtoError::InvalidHeader("bad v2 signature"));
        }

        let addr_len = usize::from(u16::from_be_bytes([header[14], header[15]]));
        if addr_len > MAX_V2_ADDR_LEN {
            return Err(ProxyProtoError::InvalidHeader("address payload too large"));
        }

        let mut buf = Vec::with_capacity(V2_HEADER_LEN + addr_len);
        buf.extend_from_slice(&header);
        if addr_len > 0 {
            buf.resize(V2_HEADER_LEN + addr_len, 0);
            stream
                .read_exact(&mut buf[V2_HEADER_LEN..])
                .await
                .map_err(ProxyProtoError::Io)?;
        }

        let (resolved, _) = parse_v2_header(&buf)?;
        Ok(resolved.unwrap_or(peer_addr))
    };

    timeout(timeout_dur, read_fut)
        .await
        .map_err(|_| ProxyProtoError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Must, MustErr};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn encode_v2_ipv4(src: SocketAddr, dst: SocketAddr) -> Result<Vec<u8>, String> {
        let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
            return Err("expected IPv4".to_string());
        };
        let mut out = Vec::with_capacity(V2_HEADER_LEN + 12);
        out.extend_from_slice(&V2_SIGNATURE);
        out.push(0x21); // v2, PROXY
        out.push(0x11); // IPv4, TCP
        out.extend_from_slice(&12_u16.to_be_bytes());
        out.extend_from_slice(&src_ip.octets());
        out.extend_from_slice(&dst_ip.octets());
        out.extend_from_slice(&src.port().to_be_bytes());
        out.extend_from_slice(&dst.port().to_be_bytes());
        Ok(out)
    }

    fn encode_v2_ipv6(src: SocketAddr, dst: SocketAddr) -> Result<Vec<u8>, String> {
        let (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) = (src.ip(), dst.ip()) else {
            return Err("expected IPv6".to_string());
        };
        let mut out = Vec::with_capacity(V2_HEADER_LEN + 36);
        out.extend_from_slice(&V2_SIGNATURE);
        out.push(0x21); // v2, PROXY
        out.push(0x21); // IPv6, TCP
        out.extend_from_slice(&36_u16.to_be_bytes());
        out.extend_from_slice(&src_ip.octets());
        out.extend_from_slice(&dst_ip.octets());
        out.extend_from_slice(&src.port().to_be_bytes());
        out.extend_from_slice(&dst.port().to_be_bytes());
        Ok(out)
    }

    #[test]
    fn parses_v4_and_v6_headers() -> Result<(), String> {
        let src4: SocketAddr = "203.0.113.42:54321".parse().must()?;
        let dst4: SocketAddr = "10.0.0.1:5223".parse().must()?;
        let pkt4 = encode_v2_ipv4(src4, dst4)?;
        let (parsed4, len4) = parse_v2_header(&pkt4).must()?;
        assert_eq!(parsed4, Some(src4));
        assert_eq!(len4, V2_HEADER_LEN + 12);

        let src6: SocketAddr = "[2001:db8::9]:44444".parse().must()?;
        let dst6: SocketAddr = "[::1]:5223".parse().must()?;
        let pkt6 = encode_v2_ipv6(src6, dst6)?;
        let (parsed6, len6) = parse_v2_header(&pkt6).must()?;
        assert_eq!(parsed6, Some(src6));
        assert_eq!(len6, V2_HEADER_LEN + 36);
        Ok(())
    }

    #[tokio::test]
    async fn accepts_trusted_and_rejects_untrusted_peer() -> Result<(), String> {
        let real_client: SocketAddr = "198.51.100.7:50123".parse().must()?;
        let server_dst: SocketAddr = "127.0.0.1:5223".parse().must()?;
        let pkt = encode_v2_ipv4(real_client, server_dst)?;

        let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
        let addr = listener.local_addr().must()?;

        let pkt_clone = pkt.clone();
        let client_ok = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.must()?;
            s.write_all(&pkt_clone).await.must()?;
            s.write_all(b"hello").await.must()?;
            s.flush().await.must()?;
            Ok::<_, String>(())
        });

        let trusted = TrustedProxies::parse(&["127.0.0.1/32".to_string()]).must()?;
        let (mut server_stream, peer) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .must()?
            .must()?;
        let resolved = resolve_client_addr(
            &mut server_stream,
            peer,
            true,
            &trusted,
            Duration::from_secs(2),
        )
        .await
        .must()?;
        assert_eq!(resolved, real_client);
        client_ok.await.must()??;

        let untrusted = TrustedProxies::parse(&["10.0.0.0/8".to_string()]).must()?;
        let pkt_clone2 = pkt;
        let client_bad = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.must()?;
            s.write_all(&pkt_clone2).await.must()?;
            s.flush().await.must()?;
            Ok::<_, String>(())
        });

        let (mut server_stream2, peer2) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .must()?
            .must()?;
        let err = resolve_client_addr(
            &mut server_stream2,
            peer2,
            true,
            &untrusted,
            Duration::from_secs(2),
        )
        .await
        .must_err()?;
        assert!(matches!(err, ProxyProtoError::UntrustedPeer(_)));
        client_bad.await.must()??;
        Ok(())
    }
}
