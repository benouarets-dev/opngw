//! Optional authoritative DNS server with `DNSSEC` (`ECDSAP256SHA256`, RFC 6605) and
//! health-based record resolution over UDP and TCP (PLAN §9.1, M14).
//!
//! Pure Rust (`unsafe_code = "forbid"`), zero extra dependencies: uses `ring` P-256 fixed-width
//! ECDSA signatures and `tokio` UDP/TCP sockets.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use opngw_core::dns::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_FLAGS_CSK, DnsRecordConfig, DnsRecordType, DnsServerConfig,
    DnsZoneConfig, DnssecZoneKey,
};
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::routing::Routing;
use crate::server::ServerError;

/// DNS class IN.
const CLASS_IN: u16 = 1;
/// RR type codes beyond [`DnsRecordType`].
const TYPE_SOA: u16 = 6;
const TYPE_OPT: u16 = 41;
const TYPE_RRSIG: u16 = 46;
const TYPE_NSEC: u16 = 47;
const TYPE_DNSKEY: u16 = 48;
const TYPE_ANY: u16 = 255;

/// DNS response codes.
const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

/// Maximum concurrent DNS-over-TCP connections.
const MAX_TCP_CONNECTIONS: usize = 256;
/// Per-message read/write timeout on DNS-over-TCP connections.
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum incoming DNS message size over TCP.
const MAX_TCP_QUERY_BYTES: usize = 4096;
/// Maximum incoming DNS message size over UDP.
const MAX_UDP_QUERY_BYTES: usize = 4096;
/// `RRSIG` validity window (1 hour behind, 24 hours ahead of signing time).
const RRSIG_INCEPTION_SKEW_SECS: u64 = 3600;
const RRSIG_LIFETIME_SECS: u64 = 86_400;

/// Health callback used to filter `health_pool`-backed `A`/`AAAA` records.
/// Returns `Some(healthy_ips)` when the pool exists, or `None` when unknown.
pub type HealthLookup<'a> = &'a dyn Fn(&str) -> Option<Vec<IpAddr>>;

/// Generates a new `ECDSAP256SHA256` (`DNSSEC` algorithm 13) combined signing key (CSK, flags 257)
/// and its RFC 4034 `key_tag` and SHA-256 `DS` record for `zone_name`.
///
/// # Errors
///
/// Returns an error if key generation fails.
pub fn generate_dnssec_key(zone_name: &str) -> Result<DnssecZoneKey, String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "P-256 DNSSEC key generation failed".to_owned())?;
    dnssec_key_from_pkcs8(zone_name, pkcs8.as_ref())
}

/// Derives [`DnssecZoneKey`] metadata (`key_tag`, `public_key_b64`, `ds_record`) from PKCS#8 bytes.
///
/// # Errors
///
/// Returns an error if `pkcs8` is not a valid P-256 PKCS#8 private key.
pub fn dnssec_key_from_pkcs8(zone_name: &str, pkcs8: &[u8]) -> Result<DnssecZoneKey, String> {
    let rng = SystemRandom::new();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
        .map_err(|_| "invalid P-256 PKCS#8 DNSSEC key".to_owned())?;
    let raw_pub = pair.public_key().as_ref();
    // Uncompressed SEC1 point is 0x04 || X (32) || Y (32); RFC 6605 DNSKEY uses X || Y (64 bytes).
    if raw_pub.len() != 65 || raw_pub[0] != 0x04 {
        return Err("unexpected P-256 public key encoding".to_owned());
    }
    let xy = &raw_pub[1..];
    let rdata = dnskey_rdata(DNSSEC_FLAGS_CSK, DNSSEC_ALG_ECDSAP256SHA256, xy);
    let key_tag = compute_key_tag(&rdata);
    let ds_hex = compute_ds_sha256_hex(zone_name, &rdata);
    Ok(DnssecZoneKey {
        key_tag,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        flags: DNSSEC_FLAGS_CSK,
        public_key_b64: B64.encode(xy),
        ds_record: format!("{key_tag} {DNSSEC_ALG_ECDSAP256SHA256} 2 {ds_hex}"),
        private_pkcs8_b64: B64.encode(pkcs8),
    })
}

/// Computes the RFC 4034 Appendix B key tag over a `DNSKEY` RDATA payload.
#[must_use]
pub fn compute_key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 {
            u32::from(b)
        } else {
            u32::from(b) << 8
        };
    }
    ac += (ac >> 16) & 0xffff;
    u16::try_from(ac & 0xffff).unwrap_or(0)
}

fn dnskey_rdata(flags: u16, algorithm: u8, public_xy: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + public_xy.len());
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(3); // DNSSEC protocol = 3 (RFC 4034 §2.1.2)
    out.push(algorithm);
    out.extend_from_slice(public_xy);
    out
}

fn compute_ds_sha256_hex(zone_name: &str, dnskey_rdata: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut input = encode_name(zone_name);
    input.extend_from_slice(dnskey_rdata);
    let hash = digest(&SHA256, &input);
    let mut hex = String::with_capacity(64);
    for b in hash.as_ref() {
        let _ = write!(hex, "{b:02X}");
    }
    hex
}

/// Compiled `DNSSEC` signer for one zone.
struct CompiledDnssec {
    key_tag: u16,
    algorithm: u8,
    dnskey_rdata: Vec<u8>,
    signer: EcdsaKeyPair,
}

impl std::fmt::Debug for CompiledDnssec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledDnssec")
            .field("key_tag", &self.key_tag)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// Compiled authoritative zone ready for lock-free query resolution.
#[derive(Debug)]
struct CompiledZone {
    name: String,
    ttl: u32,
    soa_serial: u32,
    soa_mname: String,
    soa_rname: String,
    dnssec: Option<CompiledDnssec>,
    /// Owner FQDN (lowercase, no trailing dot) -> type -> record config.
    records: BTreeMap<String, BTreeMap<DnsRecordType, DnsRecordConfig>>,
}

impl CompiledZone {
    fn compile(cfg: &DnsZoneConfig) -> Self {
        let name = cfg.name.trim_end_matches('.').to_ascii_lowercase();
        let primary_ns = if cfg.soa_mname.is_empty() {
            format!("ns1.{name}")
        } else {
            cfg.soa_mname.trim_end_matches('.').to_ascii_lowercase()
        };
        let admin_email = if cfg.soa_rname.is_empty() {
            format!("hostmaster.{name}")
        } else {
            cfg.soa_rname.trim_end_matches('.').to_ascii_lowercase()
        };
        let dnssec = cfg.dnssec.as_ref().and_then(compile_dnssec);
        let mut records: BTreeMap<String, BTreeMap<DnsRecordType, DnsRecordConfig>> =
            BTreeMap::new();
        for rec in &cfg.records {
            let owner = if rec.name == "@" || rec.name.is_empty() {
                name.clone()
            } else {
                format!(
                    "{}.{name}",
                    rec.name.trim_end_matches('.').to_ascii_lowercase()
                )
            };
            records
                .entry(owner)
                .or_default()
                .insert(rec.rtype, rec.clone());
        }
        Self {
            name,
            ttl: cfg.ttl,
            soa_serial: cfg.soa_serial,
            soa_mname: primary_ns,
            soa_rname: admin_email,
            dnssec,
            records,
        }
    }

    fn soa_rr(&self) -> WireRr {
        let mut rdata = encode_name(&self.soa_mname);
        rdata.extend_from_slice(&encode_name(&self.soa_rname));
        rdata.extend_from_slice(&self.soa_serial.to_be_bytes());
        rdata.extend_from_slice(&3600_u32.to_be_bytes()); // refresh
        rdata.extend_from_slice(&600_u32.to_be_bytes()); // retry
        rdata.extend_from_slice(&604_800_u32.to_be_bytes()); // expire
        rdata.extend_from_slice(&self.ttl.to_be_bytes()); // minimum
        WireRr {
            name: self.name.clone(),
            rtype: TYPE_SOA,
            class: CLASS_IN,
            ttl: self.ttl,
            rdata,
        }
    }

    fn dnskey_rr(&self) -> Option<WireRr> {
        let key = self.dnssec.as_ref()?;
        Some(WireRr {
            name: self.name.clone(),
            rtype: TYPE_DNSKEY,
            class: CLASS_IN,
            ttl: self.ttl,
            rdata: key.dnskey_rdata.clone(),
        })
    }

    /// Signs a canonical `RRset` with the zone's `ECDSAP256SHA256` key (RFC 4034 §3 / RFC 6605).
    fn sign_rrset(&self, rrset: &[WireRr], now: u64) -> Option<WireRr> {
        let key = self.dnssec.as_ref()?;
        let first = rrset.first()?;
        let labels = count_labels(&first.name);
        let inception = u32::try_from(now.saturating_sub(RRSIG_INCEPTION_SKEW_SECS)).unwrap_or(0);
        let expiration = u32::try_from(now.saturating_add(RRSIG_LIFETIME_SECS)).unwrap_or(u32::MAX);
        let signer_wire = encode_name(&self.name);

        let mut header = Vec::with_capacity(18 + signer_wire.len());
        header.extend_from_slice(&first.rtype.to_be_bytes());
        header.push(key.algorithm);
        header.push(labels);
        header.extend_from_slice(&first.ttl.to_be_bytes());
        header.extend_from_slice(&expiration.to_be_bytes());
        header.extend_from_slice(&inception.to_be_bytes());
        header.extend_from_slice(&key.key_tag.to_be_bytes());
        header.extend_from_slice(&signer_wire);

        // Canonical RRset ordering: sort by wire RDATA lexicographically (RFC 4034 §6.3).
        let mut rdatas: Vec<&[u8]> = rrset.iter().map(|r| r.rdata.as_slice()).collect();
        rdatas.sort_unstable();
        let owner_wire = encode_name(&first.name);
        let mut tbs = header.clone();
        for rd in rdatas {
            tbs.extend_from_slice(&owner_wire);
            tbs.extend_from_slice(&first.rtype.to_be_bytes());
            tbs.extend_from_slice(&first.class.to_be_bytes());
            tbs.extend_from_slice(&first.ttl.to_be_bytes());
            let rdlen = u16::try_from(rd.len()).ok()?;
            tbs.extend_from_slice(&rdlen.to_be_bytes());
            tbs.extend_from_slice(rd);
        }
        let rng = SystemRandom::new();
        let sig = key.signer.sign(&rng, &tbs).ok()?;
        let mut rdata = header;
        rdata.extend_from_slice(sig.as_ref());
        Some(WireRr {
            name: first.name.clone(),
            rtype: TYPE_RRSIG,
            class: CLASS_IN,
            ttl: first.ttl,
            rdata,
        })
    }

    /// Minimal `NSEC` record proving the exact types present at `owner` (for NODATA) or absence of
    /// `owner` (for NXDOMAIN, RFC 4470 minimal covering).
    fn nsec_rr(&self, owner: &str, types: &[u16]) -> WireRr {
        let next_name = format!("\\000.{owner}");
        let mut rdata = encode_nsec_next_name(&next_name);
        let mut bitmap_types: BTreeSet<u16> = types.iter().copied().collect();
        bitmap_types.insert(TYPE_NSEC);
        bitmap_types.insert(TYPE_RRSIG);
        rdata.extend_from_slice(&encode_type_bitmap(&bitmap_types));
        WireRr {
            name: owner.to_owned(),
            rtype: TYPE_NSEC,
            class: CLASS_IN,
            ttl: self.ttl,
            rdata,
        }
    }

    fn present_types(&self, owner: &str) -> Vec<u16> {
        let mut out = Vec::new();
        if owner == self.name {
            out.push(TYPE_SOA);
            if self.dnssec.is_some() {
                out.push(TYPE_DNSKEY);
            }
        }
        if let Some(map) = self.records.get(owner) {
            for rtype in map.keys() {
                out.push(rtype.wire_code());
            }
        }
        out
    }
}

fn compile_dnssec(key: &DnssecZoneKey) -> Option<CompiledDnssec> {
    let pkcs8 = B64.decode(&key.private_pkcs8_b64).ok()?;
    let pub_xy = B64.decode(&key.public_key_b64).ok()?;
    let rng = SystemRandom::new();
    let signer = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).ok()?;
    let rdata = dnskey_rdata(key.flags, key.algorithm, &pub_xy);
    Some(CompiledDnssec {
        key_tag: key.key_tag,
        algorithm: key.algorithm,
        dnskey_rdata: rdata,
        signer,
    })
}

/// Authoritative zone table swapped atomically on snapshot updates.
#[derive(Debug, Default)]
pub struct DnsZones {
    zones: Vec<CompiledZone>,
}

impl DnsZones {
    /// Compiles all zones from a routing snapshot (longest suffix matched first).
    #[must_use]
    pub fn from_configs(configs: &[DnsZoneConfig]) -> Self {
        let mut zones: Vec<CompiledZone> = configs.iter().map(CompiledZone::compile).collect();
        zones.sort_by_key(|z| std::cmp::Reverse(z.name.len()));
        Self { zones }
    }

    /// Number of loaded authoritative zones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.zones.len()
    }

    /// Whether no authoritative zones are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    fn find_zone(&self, qname: &str) -> Option<&CompiledZone> {
        self.zones.iter().find(|z| {
            qname == z.name
                || (qname.len() > z.name.len()
                    && qname.ends_with(&z.name)
                    && qname.as_bytes()[qname.len() - z.name.len() - 1] == b'.')
        })
    }

    /// Processes a single raw DNS wire query and produces the raw wire response.
    #[must_use]
    pub fn handle_query(
        &self,
        packet: &[u8],
        max_udp_payload: usize,
        tcp: bool,
        health: HealthLookup<'_>,
        now: u64,
    ) -> Option<Vec<u8>> {
        let query = match parse_query(packet) {
            Ok(q) => q,
            Err(ParseError::TooShort) => return None,
            Err(ParseError::Format(id)) => return Some(build_error(id, RCODE_FORMERR)),
        };
        if query.opcode != 0 {
            return Some(build_error(query.id, RCODE_NOTIMP));
        }
        let Some(zone) = self.find_zone(&query.qname) else {
            return Some(build_error(query.id, RCODE_REFUSED));
        };
        let (rcode, answers, authority) = resolve_in_zone(zone, &query, health, now);
        let mut additional = Vec::new();
        if query.edns.is_some() {
            let udp_size = u16::try_from(max_udp_payload.clamp(512, 4096)).unwrap_or(1232);
            additional.push(opt_rr(udp_size, query.dnssec_ok));
        }
        let response = encode_response(
            &query,
            rcode,
            &answers,
            &authority,
            &additional,
            if tcp {
                65_535
            } else {
                query
                    .edns
                    .map_or(512, |e| usize::from(e.udp_size).clamp(512, max_udp_payload))
            },
        );
        Some(response)
    }
}

/// Bound authoritative DNS UDP (and optional TCP) server.
#[derive(Debug)]
pub struct DnsListener {
    udp: Arc<UdpSocket>,
    tcp: Option<TcpListener>,
    max_udp_payload: usize,
}

impl DnsListener {
    /// Binds the UDP socket (and TCP listener if `config.tcp` is true).
    ///
    /// With port 0 the system picks the UDP port; the same TCP port can already be taken by
    /// another socket, so another UDP port is tried a few times.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Bind`] if binding UDP or TCP fails.
    pub async fn bind(config: &DnsServerConfig) -> Result<Self, ServerError> {
        let bind_error =
            |address: String| move |source: std::io::Error| ServerError::Bind { address, source };
        let ephemeral = config
            .address
            .parse::<SocketAddr>()
            .is_ok_and(|a| a.port() == 0);
        let mut attempts = if ephemeral { 16 } else { 1 };
        let (udp, tcp) = loop {
            attempts -= 1;
            let udp = UdpSocket::bind(&config.address)
                .await
                .map_err(bind_error(config.address.clone()))?;
            let local = udp
                .local_addr()
                .map_err(bind_error(config.address.clone()))?;
            if !config.tcp {
                break (udp, None);
            }
            match TcpListener::bind(local).await {
                Ok(tcp) => break (udp, Some(tcp)),
                Err(source) if source.kind() == std::io::ErrorKind::AddrInUse && attempts > 0 => {}
                Err(source) => return Err(bind_error(local.to_string())(source)),
            }
        };
        Ok(Self {
            udp: Arc::new(udp),
            tcp,
            max_udp_payload: usize::from(config.max_udp_payload).clamp(512, 4096),
        })
    }

    /// Local bound socket address (UDP and TCP share the same port).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the socket address cannot be read.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    /// Serves authoritative DNS queries over UDP (and TCP if enabled) until `stop` becomes `true`.
    pub async fn serve(self, routing: Arc<Routing>, mut stop: watch::Receiver<bool>) {
        if let Ok(address) = self.udp.local_addr() {
            tracing::info!(%address, tcp = self.tcp.is_some(), "authoritative DNS listening");
        }
        let tcp_task = self.tcp.map(|listener| {
            let routing = Arc::clone(&routing);
            let stop_rx = stop.clone();
            let max_udp = self.max_udp_payload;
            tokio::spawn(serve_tcp(listener, routing, max_udp, stop_rx))
        });

        let mut buf = vec![0_u8; MAX_UDP_QUERY_BYTES];
        loop {
            let (len, peer) = tokio::select! {
                res = self.udp.recv_from(&mut buf) => match res {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::debug!(error = %err, "DNS UDP recv failed");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                },
                _ = stop.changed() => {
                    if *stop.borrow() {
                        break;
                    }
                    continue;
                }
            };
            let zones = routing.dns_zones();
            let health = |pool: &str| routing.healthy_pool_ips(pool);
            if let Some(reply) = zones.handle_query(
                &buf[..len],
                self.max_udp_payload,
                false,
                &health,
                unix_now(),
            ) {
                let _ = self.udp.send_to(&reply, peer).await;
            }
        }
        if let Some(handle) = tcp_task {
            let _ = handle.await;
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    routing: Arc<Routing>,
    max_udp_payload: usize,
    mut stop: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    loop {
        let (stream, _) = tokio::select! {
            res = listener.accept() => if let Ok(v) = res { v } else {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            },
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let routing = Arc::clone(&routing);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_tcp_conn(stream, routing, max_udp_payload).await;
        });
    }
}

async fn handle_tcp_conn(
    mut stream: TcpStream,
    routing: Arc<Routing>,
    max_udp_payload: usize,
) -> std::io::Result<()> {
    let mut len_buf = [0_u8; 2];
    loop {
        let read_res = tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut len_buf)).await;
        match read_res {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 || msg_len > MAX_TCP_QUERY_BYTES {
            return Ok(());
        }
        let mut msg = vec![0_u8; msg_len];
        if tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut msg))
            .await
            .is_err()
        {
            return Ok(());
        }
        let zones = routing.dns_zones();
        let health = |pool: &str| routing.healthy_pool_ips(pool);
        if let Some(reply) = zones.handle_query(&msg, max_udp_payload, true, &health, unix_now()) {
            let Ok(reply_len) = u16::try_from(reply.len()) else {
                return Ok(());
            };
            let mut framed = Vec::with_capacity(2 + reply.len());
            framed.extend_from_slice(&reply_len.to_be_bytes());
            framed.extend_from_slice(&reply);
            if tokio::time::timeout(TCP_IO_TIMEOUT, stream.write_all(&framed))
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// Zone resolution & health filtering
// ---------------------------------------------------------------------------

fn resolve_in_zone(
    zone: &CompiledZone,
    query: &ParsedQuery,
    health: HealthLookup<'_>,
    now: u64,
) -> (u8, Vec<WireRr>, Vec<WireRr>) {
    let sign = query.dnssec_ok && zone.dnssec.is_some();
    let mut answers = Vec::new();
    let mut authority = Vec::new();

    if query.qclass != CLASS_IN {
        return (RCODE_NOERROR, answers, authority);
    }

    // Handle zone apex special types (SOA, DNSKEY) directly.
    if query.qname == zone.name {
        if query.qtype == TYPE_SOA {
            let rr = zone.soa_rr();
            push_signed(zone, &mut answers, vec![rr], sign, now);
            return (RCODE_NOERROR, answers, authority);
        }
        if query.qtype == TYPE_DNSKEY {
            if let Some(rr) = zone.dnskey_rr() {
                push_signed(zone, &mut answers, vec![rr], sign, now);
                return (RCODE_NOERROR, answers, authority);
            }
            return nodata(zone, &query.qname, sign, now);
        }
    }

    // Exact match, else wildcard match (*.parent).
    let Some((owner_key, matched_map)) = lookup_owner(zone, &query.qname) else {
        if query.qname == zone.name {
            return nodata(zone, &query.qname, sign, now);
        }
        // Check empty non-terminal (subdomain exists beneath qname).
        let prefix = format!(".{}", query.qname);
        let is_ent = zone.records.keys().any(|k| k.ends_with(&prefix));
        if is_ent {
            return nodata(zone, &query.qname, sign, now);
        }
        let soa = zone.soa_rr();
        push_signed(zone, &mut authority, vec![soa], sign, now);
        if sign {
            let nsec = zone.nsec_rr(&query.qname, &[]);
            push_signed(zone, &mut authority, vec![nsec], true, now);
        }
        return (RCODE_NXDOMAIN, answers, authority);
    };

    // CNAME handling when querying any type other than CNAME.
    if query.qtype != DnsRecordType::Cname.wire_code()
        && let Some(cname_rec) = matched_map.get(&DnsRecordType::Cname)
    {
        let rrs = materialize_record(&query.qname, cname_rec, health);
        push_signed(zone, &mut answers, rrs, sign, now);
        return (RCODE_NOERROR, answers, authority);
    }

    if query.qtype == TYPE_ANY {
        for rec in matched_map.values() {
            let rrs = materialize_record(&query.qname, rec, health);
            push_signed(zone, &mut answers, rrs, sign, now);
        }
        if query.qname == zone.name {
            push_signed(zone, &mut answers, vec![zone.soa_rr()], sign, now);
            if let Some(dk) = zone.dnskey_rr() {
                push_signed(zone, &mut answers, vec![dk], sign, now);
            }
        }
        return (RCODE_NOERROR, answers, authority);
    }

    let wanted = wire_to_record_type(query.qtype);
    if let Some(rt) = wanted
        && let Some(rec) = matched_map.get(&rt)
    {
        let rrs = materialize_record(&query.qname, rec, health);
        push_signed(zone, &mut answers, rrs, sign, now);
        return (RCODE_NOERROR, answers, authority);
    }

    let _ = owner_key;
    nodata(zone, &query.qname, sign, now)
}

fn nodata(
    zone: &CompiledZone,
    owner: &str,
    sign: bool,
    now: u64,
) -> (u8, Vec<WireRr>, Vec<WireRr>) {
    let mut authority = Vec::new();
    push_signed(zone, &mut authority, vec![zone.soa_rr()], sign, now);
    if sign {
        let types = zone.present_types(owner);
        let nsec = zone.nsec_rr(owner, &types);
        push_signed(zone, &mut authority, vec![nsec], true, now);
    }
    (RCODE_NOERROR, Vec::new(), authority)
}

fn push_signed(
    zone: &CompiledZone,
    section: &mut Vec<WireRr>,
    rrset: Vec<WireRr>,
    sign: bool,
    now: u64,
) {
    if rrset.is_empty() {
        return;
    }
    let sig = if sign {
        zone.sign_rrset(&rrset, now)
    } else {
        None
    };
    section.extend(rrset);
    if let Some(sig) = sig {
        section.push(sig);
    }
}

fn lookup_owner<'a>(
    zone: &'a CompiledZone,
    qname: &str,
) -> Option<(&'a str, &'a BTreeMap<DnsRecordType, DnsRecordConfig>)> {
    if let Some((k, v)) = zone.records.get_key_value(qname) {
        return Some((k.as_str(), v));
    }
    // Walk wildcard labels within the zone: a.b.example.com -> *.b.example.com -> *.example.com.
    let mut cursor = qname;
    while let Some((_, parent)) = cursor.split_once('.') {
        if parent.len() < zone.name.len() {
            break;
        }
        let candidate = format!("*.{parent}");
        if let Some((k, v)) = zone.records.get_key_value(&candidate) {
            return Some((k.as_str(), v));
        }
        if parent == zone.name {
            break;
        }
        cursor = parent;
    }
    None
}

fn materialize_record(owner: &str, rec: &DnsRecordConfig, health: HealthLookup<'_>) -> Vec<WireRr> {
    let healthy_set: Option<HashSet<IpAddr>> = rec
        .health_pool
        .as_deref()
        .and_then(health)
        .map(|ips| ips.into_iter().collect());

    let filtered: Vec<&String> = if let Some(ref healthy) = healthy_set {
        let matching: Vec<&String> = rec
            .values
            .iter()
            .filter(|v| v.parse::<IpAddr>().is_ok_and(|ip| healthy.contains(&ip)))
            .collect();
        if matching.is_empty() {
            // Standard GSLB all-down fallback: return all configured addresses.
            rec.values.iter().collect()
        } else {
            matching
        }
    } else {
        rec.values.iter().collect()
    };

    filtered
        .into_iter()
        .filter_map(|v| {
            let rdata = encode_rdata(rec.rtype, v)?;
            Some(WireRr {
                name: owner.to_owned(),
                rtype: rec.rtype.wire_code(),
                class: CLASS_IN,
                ttl: rec.ttl,
                rdata,
            })
        })
        .collect()
}

const fn wire_to_record_type(code: u16) -> Option<DnsRecordType> {
    match code {
        1 => Some(DnsRecordType::A),
        2 => Some(DnsRecordType::Ns),
        5 => Some(DnsRecordType::Cname),
        15 => Some(DnsRecordType::Mx),
        16 => Some(DnsRecordType::Txt),
        28 => Some(DnsRecordType::Aaaa),
        33 => Some(DnsRecordType::Srv),
        257 => Some(DnsRecordType::Caa),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Wire format parser & encoder (RFC 1035 + EDNS0 + DNSSEC)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct WireRr {
    name: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct EdnsInfo {
    udp_size: u16,
}

#[derive(Debug)]
struct ParsedQuery {
    id: u16,
    opcode: u8,
    rd: bool,
    qname: String,
    qtype: u16,
    qclass: u16,
    edns: Option<EdnsInfo>,
    dnssec_ok: bool,
}

enum ParseError {
    TooShort,
    Format(u16),
}

fn parse_query(packet: &[u8]) -> Result<ParsedQuery, ParseError> {
    if packet.len() < 12 {
        return Err(ParseError::TooShort);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // Ignore responses (QR=1).
    if flags & 0x8000 != 0 {
        return Err(ParseError::TooShort);
    }
    let opcode = u8::try_from((flags >> 11) & 0x0f).unwrap_or(0);
    let rd = flags & 0x0100 != 0;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let additional_count = u16::from_be_bytes([packet[10], packet[11]]);
    if qdcount != 1 {
        return Err(ParseError::Format(id));
    }
    let (qname, mut offset) = decode_name(packet, 12).ok_or(ParseError::Format(id))?;
    if offset + 4 > packet.len() {
        return Err(ParseError::Format(id));
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    offset += 4;

    // Skip any answer/authority RRs and inspect additional section for EDNS0 OPT (RFC 6891).
    for _ in 0..(usize::from(answer_count) + usize::from(nscount)) {
        let (_, next) = decode_name(packet, offset).ok_or(ParseError::Format(id))?;
        if next + 10 > packet.len() {
            return Err(ParseError::Format(id));
        }
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        offset = next + 10 + rdlen;
        if offset > packet.len() {
            return Err(ParseError::Format(id));
        }
    }
    let mut edns = None;
    let mut dnssec_ok = false;
    for _ in 0..usize::from(additional_count) {
        let (_, next) = decode_name(packet, offset).ok_or(ParseError::Format(id))?;
        if next + 10 > packet.len() {
            return Err(ParseError::Format(id));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let class = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        offset = next + 10 + rdlen;
        if offset > packet.len() {
            return Err(ParseError::Format(id));
        }
        if rtype == TYPE_OPT {
            edns = Some(EdnsInfo { udp_size: class });
            dnssec_ok = (ttl & 0x8000) != 0;
        }
    }
    Ok(ParsedQuery {
        id,
        opcode,
        rd,
        qname,
        qtype,
        qclass,
        edns,
        dnssec_ok,
    })
}

fn decode_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0_u8;
    loop {
        let len_byte = *packet.get(pos)?;
        if len_byte == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if len_byte & 0xc0 == 0xc0 {
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            let next_byte = *packet.get(pos + 1)?;
            let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3f, next_byte]));
            if ptr >= packet.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if len_byte & 0xc0 != 0 {
            return None;
        }
        let len = usize::from(len_byte);
        let slice = packet.get(pos + 1..pos + 1 + len)?;
        let label = std::str::from_utf8(slice).ok()?.to_ascii_lowercase();
        labels.push(label);
        pos += 1 + len;
        if labels.len() > 127 {
            return None;
        }
    }
    Some((labels.join("."), end_pos.unwrap_or(pos)))
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if let Ok(len) = u8::try_from(label.len()) {
                out.push(len);
                out.extend_from_slice(label.to_ascii_lowercase().as_bytes());
            }
        }
    }
    out.push(0);
    out
}

fn encode_nsec_next_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.trim_end_matches('.').split('.') {
        if label == "\\000" {
            out.push(1);
            out.push(0);
        } else if let Ok(len) = u8::try_from(label.len()) {
            out.push(len);
            out.extend_from_slice(label.to_ascii_lowercase().as_bytes());
        }
    }
    out.push(0);
    out
}

fn count_labels(name: &str) -> u8 {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return 0;
    }
    let count = trimmed.split('.').filter(|l| *l != "*").count();
    u8::try_from(count).unwrap_or(0)
}

fn encode_type_bitmap(types: &BTreeSet<u16>) -> Vec<u8> {
    let mut windows: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for &t in types {
        let win = u8::try_from(t >> 8).unwrap_or(0);
        let low = usize::from(t & 0xff);
        let byte_idx = low / 8;
        let bit_mask = 0x80_u8 >> (low % 8);
        let buf = windows.entry(win).or_default();
        if buf.len() <= byte_idx {
            buf.resize(byte_idx + 1, 0);
        }
        buf[byte_idx] |= bit_mask;
    }
    let mut out = Vec::new();
    for (win, buf) in windows {
        if let Ok(len) = u8::try_from(buf.len()) {
            out.push(win);
            out.push(len);
            out.extend_from_slice(&buf);
        }
    }
    out
}

fn encode_rdata(rtype: DnsRecordType, value: &str) -> Option<Vec<u8>> {
    match rtype {
        DnsRecordType::A => Some(value.parse::<Ipv4Addr>().ok()?.octets().to_vec()),
        DnsRecordType::Aaaa => Some(value.parse::<Ipv6Addr>().ok()?.octets().to_vec()),
        DnsRecordType::Cname | DnsRecordType::Ns => Some(encode_name(value)),
        DnsRecordType::Txt => {
            let bytes = value.as_bytes();
            let mut out = Vec::with_capacity(bytes.len() + 4);
            for chunk in bytes.chunks(255) {
                out.push(u8::try_from(chunk.len()).ok()?);
                out.extend_from_slice(chunk);
            }
            Some(out)
        }
        DnsRecordType::Mx => {
            let mut parts = value.split_whitespace();
            let pref: u16 = parts.next()?.parse().ok()?;
            let host = parts.next()?;
            let mut out = Vec::new();
            out.extend_from_slice(&pref.to_be_bytes());
            out.extend_from_slice(&encode_name(host));
            Some(out)
        }
        DnsRecordType::Srv => {
            let mut parts = value.split_whitespace();
            let prio: u16 = parts.next()?.parse().ok()?;
            let weight: u16 = parts.next()?.parse().ok()?;
            let port: u16 = parts.next()?.parse().ok()?;
            let target = parts.next()?;
            let mut out = Vec::new();
            out.extend_from_slice(&prio.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(&encode_name(target));
            Some(out)
        }
        DnsRecordType::Caa => {
            let mut parts = value.splitn(3, ' ');
            let flags: u8 = parts.next()?.parse().ok()?;
            let tag = parts.next()?.as_bytes();
            let val = parts.next()?.as_bytes();
            let mut out = Vec::with_capacity(2 + tag.len() + val.len());
            out.push(flags);
            out.push(u8::try_from(tag.len()).ok()?);
            out.extend_from_slice(tag);
            out.extend_from_slice(val);
            Some(out)
        }
    }
}

fn opt_rr(udp_size: u16, dnssec_ok: bool) -> WireRr {
    WireRr {
        name: String::new(),
        rtype: TYPE_OPT,
        class: udp_size,
        ttl: if dnssec_ok { 0x8000 } else { 0 },
        rdata: Vec::new(),
    }
}

fn write_rr(out: &mut Vec<u8>, rr: &WireRr) {
    out.extend_from_slice(&encode_name(&rr.name));
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&rr.class.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    let rdlen = u16::try_from(rr.rdata.len()).unwrap_or(0);
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rr.rdata[..usize::from(rdlen)]);
}

fn build_error(id: u16, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = 0x8000 | u16::from(rcode & 0x0f);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0_u8; 8]);
    out
}

fn encode_response(
    query: &ParsedQuery,
    rcode: u8,
    answers: &[WireRr],
    authority: &[WireRr],
    additional: &[WireRr],
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let mut flags: u16 = 0x8400 | u16::from(rcode & 0x0f); // QR=1, AA=1
    if query.rd {
        flags |= 0x0100;
    }
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&u16::try_from(answers.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&u16::try_from(authority.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&u16::try_from(additional.len()).unwrap_or(0).to_be_bytes());

    // Question section.
    out.extend_from_slice(&encode_name(&query.qname));
    out.extend_from_slice(&query.qtype.to_be_bytes());
    out.extend_from_slice(&query.qclass.to_be_bytes());

    for rr in answers {
        write_rr(&mut out, rr);
    }
    for rr in authority {
        write_rr(&mut out, rr);
    }
    for rr in additional {
        write_rr(&mut out, rr);
    }

    if out.len() > max_bytes {
        // Set TC (truncation) bit and strip answer/authority so resolver retries over TCP.
        let mut trunc = Vec::with_capacity(128);
        let tc_flags = flags | 0x0200;
        trunc.extend_from_slice(&query.id.to_be_bytes());
        trunc.extend_from_slice(&tc_flags.to_be_bytes());
        trunc.extend_from_slice(&1_u16.to_be_bytes());
        trunc.extend_from_slice(&0_u16.to_be_bytes());
        trunc.extend_from_slice(&0_u16.to_be_bytes());
        trunc.extend_from_slice(&u16::try_from(additional.len()).unwrap_or(0).to_be_bytes());
        trunc.extend_from_slice(&encode_name(&query.qname));
        trunc.extend_from_slice(&query.qtype.to_be_bytes());
        trunc.extend_from_slice(&query.qclass.to_be_bytes());
        for rr in additional {
            write_rr(&mut trunc, rr);
        }
        return trunc;
    }
    out
}

/// Builds a standard DNS wire query packet (useful for tests and diagnostics).
#[must_use]
pub fn build_query_packet(id: u16, qname: &str, qtype: u16, dnssec_ok: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100_u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&u16::from(dnssec_ok).to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if dnssec_ok {
        write_rr(&mut out, &opt_rr(1232, true));
    }
    out
}

/// Parsed DNS response record for testing and cryptographic `DNSSEC` verification.
#[derive(Debug, Clone)]
pub struct ParsedRr {
    /// Owner name.
    pub name: String,
    /// RR type code.
    pub rtype: u16,
    /// RR class.
    pub class: u16,
    /// TTL.
    pub ttl: u32,
    /// Raw RDATA bytes.
    pub rdata: Vec<u8>,
}

/// Parsed DNS response packet (for tests and `DNSSEC` validation).
#[derive(Debug)]
pub struct ParsedResponse {
    /// Transaction ID.
    pub id: u16,
    /// Authoritative answer flag.
    pub aa: bool,
    /// Truncation flag.
    pub tc: bool,
    /// Response code (`0` = NOERROR, `3` = NXDOMAIN, `5` = REFUSED).
    pub rcode: u8,
    /// Answer section records.
    pub answers: Vec<ParsedRr>,
    /// Authority section records.
    pub authority: Vec<ParsedRr>,
    /// Additional section records.
    pub additional: Vec<ParsedRr>,
}

/// Parses a DNS wire response packet.
#[must_use]
pub fn parse_response_packet(packet: &[u8]) -> Option<ParsedResponse> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let aa = flags & 0x0400 != 0;
    let tc = flags & 0x0200 != 0;
    let rcode = u8::try_from(flags & 0x0f).unwrap_or(0);
    let qd = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let an = usize::from(u16::from_be_bytes([packet[6], packet[7]]));
    let ns = usize::from(u16::from_be_bytes([packet[8], packet[9]]));
    let ar = usize::from(u16::from_be_bytes([packet[10], packet[11]]));
    let mut pos = 12;
    for _ in 0..qd {
        let (_, next) = decode_name(packet, pos)?;
        pos = next + 4;
        if pos > packet.len() {
            return None;
        }
    }
    let mut read_rrs = |count: usize| -> Option<Vec<ParsedRr>> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let (name, next) = decode_name(packet, pos)?;
            if next + 10 > packet.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
            let class = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
            let ttl = u32::from_be_bytes([
                packet[next + 4],
                packet[next + 5],
                packet[next + 6],
                packet[next + 7],
            ]);
            let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
            let rdata = packet.get(next + 10..next + 10 + rdlen)?.to_vec();
            pos = next + 10 + rdlen;
            out.push(ParsedRr {
                name,
                rtype,
                class,
                ttl,
                rdata,
            });
        }
        Some(out)
    };
    let answers = read_rrs(an)?;
    let authority = read_rrs(ns)?;
    let additional = read_rrs(ar)?;
    Some(ParsedResponse {
        id,
        aa,
        tc,
        rcode,
        answers,
        authority,
        additional,
    })
}

/// Cryptographically verifies an `ECDSAP256SHA256` `RRSIG` over `rrset` against `public_key_b64`.
#[must_use]
pub fn verify_rrsig_p256(rrset: &[ParsedRr], rrsig: &ParsedRr, public_key_b64: &str) -> bool {
    if rrsig.rtype != TYPE_RRSIG || rrsig.rdata.len() < 18 + 64 {
        return false;
    }
    let Ok(pub_xy) = B64.decode(public_key_b64) else {
        return false;
    };
    if pub_xy.len() != 64 {
        return false;
    }
    let sig_start = rrsig.rdata.len() - 64;
    let rrsig_header = &rrsig.rdata[..sig_start];
    let signature = &rrsig.rdata[sig_start..];
    let mut rdatas: Vec<&[u8]> = rrset.iter().map(|r| r.rdata.as_slice()).collect();
    rdatas.sort_unstable();
    let Some(first) = rrset.first() else {
        return false;
    };
    let owner_wire = encode_name(&first.name);
    let mut tbs = rrsig_header.to_vec();
    for rd in rdatas {
        tbs.extend_from_slice(&owner_wire);
        tbs.extend_from_slice(&first.rtype.to_be_bytes());
        tbs.extend_from_slice(&first.class.to_be_bytes());
        tbs.extend_from_slice(&first.ttl.to_be_bytes());
        let Ok(rdlen) = u16::try_from(rd.len()) else {
            return false;
        };
        tbs.extend_from_slice(&rdlen.to_be_bytes());
        tbs.extend_from_slice(rd);
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&pub_xy);
    let key =
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, sec1);
    key.verify(&tbs, signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use opngw_core::dns::DnsRecordConfig;

    fn sample_zone() -> (DnsZoneConfig, DnssecZoneKey) {
        let key = generate_dnssec_key("example.com").unwrap();
        let zone = DnsZoneConfig {
            name: "example.com".into(),
            tenant: Some("t1".into()),
            ttl: 300,
            soa_serial: 42,
            soa_mname: "ns1.example.com".into(),
            soa_rname: "hostmaster.example.com".into(),
            dnssec: Some(key.clone()),
            records: vec![
                DnsRecordConfig {
                    name: "api".into(),
                    rtype: DnsRecordType::A,
                    ttl: 60,
                    values: vec!["203.0.113.10".into(), "203.0.113.11".into()],
                    health_pool: Some("api-pool".into()),
                },
                DnsRecordConfig {
                    name: "*.app".into(),
                    rtype: DnsRecordType::Aaaa,
                    ttl: 120,
                    values: vec!["2001:db8::1".into()],
                    health_pool: None,
                },
                DnsRecordConfig {
                    name: "@".into(),
                    rtype: DnsRecordType::Txt,
                    ttl: 300,
                    values: vec!["v=spf1 -all".into()],
                    health_pool: None,
                },
            ],
        };
        (zone, key)
    }

    #[test]
    fn resolves_dnssec_signed_rrset_and_verifies_ecdsa_p256_signature() {
        let (zone, key) = sample_zone();
        let zones = DnsZones::from_configs(&[zone]);
        let health = |pool: &str| {
            (pool == "api-pool").then(|| vec!["203.0.113.11".parse::<IpAddr>().unwrap()])
        };
        let q = build_query_packet(0x1234, "api.example.com", 1, true);
        let raw = zones
            .handle_query(&q, 1232, false, &health, 1_700_000_000)
            .unwrap();
        let resp = parse_response_packet(&raw).unwrap();
        assert_eq!(resp.id, 0x1234);
        assert!(resp.aa);
        assert_eq!(resp.rcode, RCODE_NOERROR);
        let a_records: Vec<ParsedRr> = resp
            .answers
            .iter()
            .filter(|r| r.rtype == 1)
            .cloned()
            .collect();
        let rrsigs: Vec<ParsedRr> = resp
            .answers
            .iter()
            .filter(|r| r.rtype == TYPE_RRSIG)
            .cloned()
            .collect();
        // Health-based filtering returned ONLY the healthy IP 203.0.113.11!
        assert_eq!(a_records.len(), 1);
        assert_eq!(a_records[0].rdata, vec![203, 0, 113, 11]);
        assert_eq!(rrsigs.len(), 1);
        assert!(verify_rrsig_p256(
            &a_records,
            &rrsigs[0],
            &key.public_key_b64
        ));
    }

    #[test]
    fn health_based_record_falls_back_when_all_targets_unhealthy() {
        let (zone, _) = sample_zone();
        let zones = DnsZones::from_configs(&[zone]);
        let none_healthy = |_pool: &str| Some(Vec::new());
        let q = build_query_packet(7, "api.example.com", 1, false);
        let raw = zones
            .handle_query(&q, 1232, false, &none_healthy, 1_700_000_000)
            .unwrap();
        let resp = parse_response_packet(&raw).unwrap();
        assert_eq!(resp.answers.len(), 2);
    }

    #[test]
    fn wildcard_nxdomain_with_signed_nsec_and_refused_outside_zone() {
        let (zone, key) = sample_zone();
        let zones = DnsZones::from_configs(&[zone]);
        let no_health = |_: &str| None;

        // Wildcard AAAA match.
        let q_wild = build_query_packet(11, "foo.app.example.com", 28, true);
        let r_wild = parse_response_packet(
            &zones
                .handle_query(&q_wild, 1232, false, &no_health, 1_700_000_000)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_wild.rcode, RCODE_NOERROR);
        assert!(r_wild.answers.iter().any(|r| r.rtype == 28));

        // NXDOMAIN carries signed SOA + signed NSEC.
        let q_nx = build_query_packet(12, "missing.example.com", 1, true);
        let r_nx = parse_response_packet(
            &zones
                .handle_query(&q_nx, 1232, false, &no_health, 1_700_000_000)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_nx.rcode, RCODE_NXDOMAIN);
        let nsecs: Vec<ParsedRr> = r_nx
            .authority
            .iter()
            .filter(|r| r.rtype == TYPE_NSEC)
            .cloned()
            .collect();
        let sigs: Vec<ParsedRr> = r_nx
            .authority
            .iter()
            .filter(|r| r.rtype == TYPE_RRSIG)
            .cloned()
            .collect();
        assert_eq!(nsecs.len(), 1);
        assert!(
            sigs.iter()
                .any(|s| verify_rrsig_p256(&nsecs, s, &key.public_key_b64))
        );

        // Out-of-zone query is REFUSED.
        let q_other = build_query_packet(13, "other.org", 1, false);
        let r_other = parse_response_packet(
            &zones
                .handle_query(&q_other, 1232, false, &no_health, 1_700_000_000)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r_other.rcode, RCODE_REFUSED);
    }

    #[tokio::test]
    async fn live_udp_and_tcp_dns_server_answers_queries() {
        let (zone, key) = sample_zone();
        let routing = Arc::new(Routing::new(Arc::new(crate::metrics::Metrics::default())));
        let mut snap = opngw_core::snapshot::RoutingSnapshot {
            version: 1,
            pools: Vec::new(),
            routes: Vec::new(),
            api_keys: Vec::new(),
            directories: Vec::new(),
            identity_keys: Vec::new(),
            upstream_trust: Vec::new(),
            listener_certificates: Vec::new(),
            acme_challenges: Vec::new(),
            acme_tls_alpn: Vec::new(),
            rules: Vec::new(),
            lists: Vec::new(),
            waf: Vec::new(),
            schemas: Vec::new(),
            node_trust: None,
            regional_retention: Vec::new(),
            client_trust: Vec::new(),
            dns_zones: vec![zone],
            bindings: Vec::new(),
            image_hosts: Vec::new(),
            turn: None,
        };
        opngw_core::dns::validate_dns_zones(&mut snap.dns_zones).unwrap();
        routing.apply(&snap).unwrap();

        let listener = DnsListener::bind(&DnsServerConfig {
            address: "127.0.0.1:0".into(),
            tcp: true,
            max_udp_payload: 1232,
        })
        .await
        .unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(listener.serve(Arc::clone(&routing), stop_rx));

        // UDP query for DNSKEY with DO bit.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let query = build_query_packet(0xBEEF, "example.com", TYPE_DNSKEY, true);
        sock.send_to(&query, addr).await.unwrap();
        let mut buf = [0_u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        let resp = parse_response_packet(&buf[..n]).unwrap();
        assert_eq!(resp.id, 0xBEEF);
        let dnskeys: Vec<ParsedRr> = resp
            .answers
            .iter()
            .filter(|r| r.rtype == TYPE_DNSKEY)
            .cloned()
            .collect();
        let sigs: Vec<ParsedRr> = resp
            .answers
            .iter()
            .filter(|r| r.rtype == TYPE_RRSIG)
            .cloned()
            .collect();
        assert_eq!(dnskeys.len(), 1);
        assert!(verify_rrsig_p256(&dnskeys, &sigs[0], &key.public_key_b64));

        // TCP query for TXT record.
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let q_txt = build_query_packet(0xCAFE, "example.com", 16, false);
        let qlen = u16::try_from(q_txt.len()).unwrap().to_be_bytes();
        tcp.write_all(&qlen).await.unwrap();
        tcp.write_all(&q_txt).await.unwrap();
        let mut rlen = [0_u8; 2];
        tcp.read_exact(&mut rlen).await.unwrap();
        let mut rbuf = vec![0_u8; usize::from(u16::from_be_bytes(rlen))];
        tcp.read_exact(&mut rbuf).await.unwrap();
        let tresp = parse_response_packet(&rbuf).unwrap();
        assert_eq!(tresp.id, 0xCAFE);
        assert_eq!(tresp.answers.len(), 1);
        assert!(tresp.answers[0].rdata.ends_with(b"v=spf1 -all"));

        let _ = stop_tx.send(true);
        let _ = task.await;
    }
}
