//! Client addresses behind load balancers (PLAN §6.3): the PROXY protocol v2 header of TCP-mode
//! balancers and `X-Forwarded-For` of trusted HTTP-mode balancers and edge nodes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use http::HeaderMap;
use opngw_core::net::Network;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Signature that starts every PROXY protocol v2 header.
const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Largest address block accepted (addresses plus TLVs); balancers send far less.
const MAX_BLOCK: usize = 1024;

/// The PROXY protocol header is missing or malformed.
#[derive(Debug, thiserror::Error)]
pub enum ProxyHeaderError {
    /// The connection did not start with a version 2 header.
    #[error("no PROXY protocol v2 header")]
    Missing,
    /// Version, command, family or length are invalid.
    #[error("malformed PROXY protocol header")]
    Malformed,
    /// Reading the header failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads a PROXY protocol v2 header and returns the client address it carries. `LOCAL`
/// connections (health checks of the balancer) and unknown families keep `peer`.
///
/// Reads exactly the header, so the TLS handshake that follows is untouched.
///
/// # Errors
///
/// Returns an error if the connection does not start with a valid version 2 header.
pub async fn read_proxy_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
) -> Result<SocketAddr, ProxyHeaderError> {
    let mut head = [0u8; 16];
    stream.read_exact(&mut head).await?;
    if head[..12] != SIGNATURE {
        return Err(ProxyHeaderError::Missing);
    }
    let (version, command) = (head[12] >> 4, head[12] & 0x0f);
    let length = usize::from(u16::from_be_bytes([head[14], head[15]]));
    if version != 2 || command > 1 || length > MAX_BLOCK {
        return Err(ProxyHeaderError::Malformed);
    }
    let mut block = vec![0u8; length];
    stream.read_exact(&mut block).await?;
    if command == 0 {
        return Ok(peer);
    }
    parse_addresses(head[13], &block).ok_or(ProxyHeaderError::Malformed)
}

/// Source address of a `PROXY` command; `peer`-less families (UNIX, UNSPEC) are rejected.
fn parse_addresses(family: u8, block: &[u8]) -> Option<SocketAddr> {
    let port = |at: usize| Some(u16::from_be_bytes([*block.get(at)?, *block.get(at + 1)?]));
    match family >> 4 {
        // AF_INET: src, dst, src port, dst port.
        1 if block.len() >= 12 => {
            let ip = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
            Some(SocketAddr::new(IpAddr::V4(ip), port(8)?))
        }
        // AF_INET6.
        2 if block.len() >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&block[..16]);
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port(32)?,
            ))
        }
        _ => None,
    }
}

/// The client address of a request that arrived from `peer`: when `peer` is a trusted proxy, the
/// rightmost `X-Forwarded-For` address outside `trusted` (or the leftmost one when all are
/// trusted). Missing or malformed headers keep `peer`.
#[must_use]
pub fn forwarded_client(headers: &HeaderMap, peer: SocketAddr, trusted: &[Network]) -> SocketAddr {
    if !Network::any_contains(trusted, peer.ip()) {
        return peer;
    }
    let Some(chain) = forwarded_chain(headers) else {
        return peer;
    };
    let client = chain
        .iter()
        .rev()
        .find(|ip| !Network::any_contains(trusted, **ip))
        .or_else(|| chain.first())
        .copied();
    client.map_or(peer, |ip| SocketAddr::new(ip, 0))
}

/// The address an authenticated edge node forwarded (rightmost `X-Forwarded-For` entry).
#[must_use]
pub fn edge_client(headers: &HeaderMap, peer: SocketAddr) -> SocketAddr {
    forwarded_chain(headers)
        .and_then(|chain| chain.last().copied())
        .map_or(peer, |ip| SocketAddr::new(ip, 0))
}

/// All `X-Forwarded-For` addresses in order; `None` if any entry is not an address.
fn forwarded_chain(headers: &HeaderMap) -> Option<Vec<IpAddr>> {
    let mut chain = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        for entry in value.to_str().ok()?.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            chain.push(entry.parse().ok()?);
        }
    }
    (!chain.is_empty()).then_some(chain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(command: u8, family: u8, block: &[u8]) -> Vec<u8> {
        let mut bytes = SIGNATURE.to_vec();
        bytes.push(0x20 | command);
        bytes.push(family);
        bytes.extend_from_slice(&u16::try_from(block.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(block);
        bytes
    }

    async fn read(bytes: &[u8]) -> Result<(SocketAddr, Vec<u8>), ProxyHeaderError> {
        let peer: SocketAddr = "10.0.0.2:40000".parse().unwrap();
        let mut stream = bytes;
        let client = read_proxy_header(&mut stream, peer).await?;
        Ok((client, stream.to_vec()))
    }

    #[tokio::test]
    async fn reads_v2_headers() {
        // TCP over IPv4 with a TLV, followed by the TLS ClientHello.
        let mut block = vec![203, 0, 113, 7, 10, 0, 0, 5, 0xc3, 0x50, 0x01, 0xbb];
        block.extend_from_slice(&[0x04, 0x00, 0x01, 0x00]);
        let mut bytes = v2(1, 0x11, &block);
        bytes.extend_from_slice(b"\x16\x03\x01");
        let (client, rest) = read(&bytes).await.unwrap();
        assert_eq!(client, "203.0.113.7:50000".parse().unwrap());
        assert_eq!(rest, b"\x16\x03\x01", "only the header is consumed");

        let mut block = vec![0u8; 36];
        block[..16].copy_from_slice(&"2001:db8::9".parse::<Ipv6Addr>().unwrap().octets());
        block[32..34].copy_from_slice(&443u16.to_be_bytes());
        let (client, _) = read(&v2(1, 0x21, &block)).await.unwrap();
        assert_eq!(client, "[2001:db8::9]:443".parse().unwrap());

        // LOCAL (balancer health check) keeps the peer.
        let (client, _) = read(&v2(0, 0x00, &[])).await.unwrap();
        assert_eq!(client, "10.0.0.2:40000".parse().unwrap());
    }

    #[tokio::test]
    async fn rejects_invalid_headers() {
        assert!(matches!(
            read(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x00\x00\x00\x00\x00").await,
            Err(ProxyHeaderError::Missing)
        ));
        assert!(matches!(
            read(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n").await,
            Err(ProxyHeaderError::Missing)
        ));
        let mut wrong_version = v2(1, 0x11, &[0; 12]);
        wrong_version[12] = 0x11;
        assert!(matches!(
            read(&wrong_version).await,
            Err(ProxyHeaderError::Malformed)
        ));
        assert!(matches!(
            read(&v2(1, 0x11, &[0; 4])).await,
            Err(ProxyHeaderError::Malformed)
        ));
        assert!(matches!(
            read(&v2(1, 0x31, &[0; 216])).await,
            Err(ProxyHeaderError::Malformed),
        ));
        let mut oversized = v2(1, 0x11, &[]);
        oversized[14..16].copy_from_slice(&2000u16.to_be_bytes());
        assert!(matches!(
            read(&oversized).await,
            Err(ProxyHeaderError::Malformed)
        ));
        // Truncated.
        assert!(matches!(
            read(&v2(1, 0x11, &[0; 12])[..20]).await,
            Err(ProxyHeaderError::Io(_))
        ));
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for v in values {
            map.append("x-forwarded-for", v.parse().unwrap());
        }
        map
    }

    #[test]
    fn trusts_forwarded_for_only_from_proxies() {
        let trusted: Vec<Network> = vec!["10.0.0.0/8".parse().unwrap()];
        let lb: SocketAddr = "10.0.0.2:40000".parse().unwrap();
        let direct: SocketAddr = "198.51.100.1:40000".parse().unwrap();
        let ip = |a: SocketAddr| a.ip().to_string();

        assert_eq!(
            ip(forwarded_client(&headers(&["203.0.113.7"]), lb, &trusted)),
            "203.0.113.7"
        );
        // Spoofed entries on the left are ignored; inner proxies are skipped.
        assert_eq!(
            ip(forwarded_client(
                &headers(&["6.6.6.6, 203.0.113.7", "10.1.1.1"]),
                lb,
                &trusted
            )),
            "203.0.113.7"
        );
        assert_eq!(
            ip(forwarded_client(&headers(&["10.9.9.9"]), lb, &trusted)),
            "10.9.9.9"
        );
        // Direct clients and malformed headers keep the peer.
        assert_eq!(
            forwarded_client(&headers(&["203.0.113.7"]), direct, &trusted),
            direct
        );
        assert_eq!(
            forwarded_client(&headers(&["203.0.113.7, junk"]), lb, &trusted),
            lb
        );
        assert_eq!(forwarded_client(&headers(&[]), lb, &trusted), lb);

        assert_eq!(
            ip(edge_client(&headers(&["6.6.6.6", "203.0.113.7"]), lb)),
            "203.0.113.7"
        );
        assert_eq!(edge_client(&headers(&[]), lb), lb);
    }
}
