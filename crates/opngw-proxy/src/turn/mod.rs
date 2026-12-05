//! STUN and TURN relay of an edge (ADR-0154): UDP, TCP, TLS and TLS on the HTTPS listener;
//! UDP relays with a peer filter, credentials from the snapshot's keys and metering per key.

pub mod stun;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use opngw_core::net::Network;
use opngw_core::turn::{TurnServerConfig, TurnSnapshot};
use ring::hmac;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};

use self::stun::{Builder, ChannelData, Class, Kind, Message, attr, method};

const SOFTWARE: &[u8] = b"opngw";
const DEFAULT_LIFETIME: u32 = 600;
const MAX_LIFETIME: u32 = 3600;
const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
const CHANNEL_LIFETIME: Duration = Duration::from_secs(600);
const NONCE_LIFETIME: u64 = 3600;
const MAX_PER_SOURCE: usize = 10;
const MAX_PERMISSIONS: usize = 10;
const MAX_CHANNELS: usize = 10;
const STREAM_IDLE: Duration = Duration::from_secs(600);
const MAX_DATAGRAM: usize = 65_535;

/// The TURN part of the routing state: the snapshot's section and the relayed traffic counted
/// since the last usage report.
#[derive(Debug, Default)]
pub struct TurnState {
    snapshot: ArcSwapOption<TurnSnapshot>,
    meter: Mutex<HashMap<(String, String, String), Counts>>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Counts {
    allocations: u64,
    bytes_in: u64,
    bytes_out: u64,
}

impl TurnState {
    /// Takes the snapshot's TURN section.
    pub fn set(&self, snapshot: Option<&TurnSnapshot>) {
        self.snapshot.store(snapshot.cloned().map(Arc::new));
    }

    /// The snapshot's TURN section.
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<TurnSnapshot>> {
        self.snapshot.load_full()
    }

    fn add(&self, key: &str, tenant: &str, counts: Counts) {
        if counts == Counts::default() {
            return;
        }
        let day = today();
        let mut meter = self.meter.lock().unwrap_or_else(PoisonError::into_inner);
        // Bounded like the tenant meter: one entry per key and day in practice.
        if meter.len() >= 10_000
            && !meter.contains_key(&(key.to_owned(), tenant.to_owned(), day.clone()))
        {
            return;
        }
        let entry = meter
            .entry((key.to_owned(), tenant.to_owned(), day))
            .or_default();
        entry.allocations += counts.allocations;
        entry.bytes_in += counts.bytes_in;
        entry.bytes_out += counts.bytes_out;
    }

    /// The counts since the last report, for `UsageReport.turn`.
    #[must_use]
    pub fn take(&self) -> Vec<opngw_proto::sync::TurnUsage> {
        let mut meter = self.meter.lock().unwrap_or_else(PoisonError::into_inner);
        meter
            .drain()
            .map(|((key, tenant, day), c)| opngw_proto::sync::TurnUsage {
                key,
                tenant,
                day,
                allocations: c.allocations,
                bytes_in: c.bytes_in,
                bytes_out: c.bytes_out,
            })
            .collect()
    }

    /// Puts back counts whose report failed.
    pub fn restore(&self, usage: Vec<opngw_proto::sync::TurnUsage>) {
        let mut meter = self.meter.lock().unwrap_or_else(PoisonError::into_inner);
        for u in usage {
            let entry = meter.entry((u.key, u.tenant, u.day)).or_default();
            entry.allocations += u.allocations;
            entry.bytes_in += u.bytes_in;
            entry.bytes_out += u.bytes_out;
        }
    }
}

fn today() -> String {
    let date = time::OffsetDateTime::now_utc().date();
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whether a peer address is in a range relays never reach unless allowed (coturn's
/// `denied-peer-ip` defaults).
#[must_use]
pub fn is_restricted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => restricted_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return restricted_v4(v4);
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || s[0] == 0x2002 // 6to4
                || (s[0] == 0x2001 && s[1] == 0) // Teredo
                || (s[0..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible
        }
    }
}

fn restricted_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
}

/// The transport a client reached the relay over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClientKey {
    transport: Transport,
    local: SocketAddr,
    remote: SocketAddr,
    /// Distinguishes stream connections.
    conn: u64,
}

#[derive(Debug, Clone)]
enum Sink {
    Udp(Arc<UdpSocket>, SocketAddr),
    Stream(mpsc::Sender<Vec<u8>>),
}

impl Sink {
    async fn send(&self, data: Vec<u8>) {
        match self {
            Self::Udp(socket, to) => {
                let _ = socket.send_to(&data, to).await;
            }
            Self::Stream(tx) => {
                // Relayed data is dropped while the client's connection is backed up.
                let _ = tx.try_send(data);
            }
        }
    }

    const fn padded(&self) -> bool {
        matches!(self, Self::Stream(_))
    }
}

#[derive(Debug)]
struct Allocation {
    username: String,
    key_uid: String,
    tenant: String,
    hmac_key: [u8; 16],
    transaction: [u8; 12],
    relay: Arc<UdpSocket>,
    relayed: SocketAddr,
    sink: Sink,
    expires: Mutex<Instant>,
    permissions: Mutex<HashMap<IpAddr, Instant>>,
    channels: Mutex<Channels>,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    task: Mutex<Option<tokio::task::AbortHandle>>,
}

#[derive(Debug, Default)]
struct Channels {
    by_number: HashMap<u16, (SocketAddr, Instant)>,
    by_peer: HashMap<SocketAddr, u16>,
}

impl Allocation {
    fn permitted(&self, ip: IpAddr) -> bool {
        let permissions = self
            .permissions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        permissions
            .get(&ip)
            .is_some_and(|until| *until > Instant::now())
    }

    fn channel_for(&self, peer: SocketAddr) -> Option<u16> {
        let channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        let number = *channels.by_peer.get(&peer)?;
        channels
            .by_number
            .get(&number)
            .filter(|(_, until)| *until > Instant::now())
            .map(|_| number)
    }

    fn peer_of(&self, channel: u16) -> Option<SocketAddr> {
        let channels = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        channels
            .by_number
            .get(&channel)
            .filter(|(_, until)| *until > Instant::now())
            .map(|(peer, _)| *peer)
    }

    fn take_counts(&self) -> Counts {
        Counts {
            allocations: 0,
            bytes_in: self.bytes_in.swap(0, Ordering::Relaxed),
            bytes_out: self.bytes_out.swap(0, Ordering::Relaxed),
        }
    }

    fn stop(&self) {
        if let Some(task) = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// Bound listeners of the relay.
#[derive(Debug)]
pub struct TurnListeners {
    udp: Option<Arc<UdpSocket>>,
    tcp: Option<TcpListener>,
    tls: Option<TcpListener>,
}

impl TurnListeners {
    /// Binds the configured listeners.
    ///
    /// # Errors
    ///
    /// The address and the error of the first listener that cannot be bound.
    pub async fn bind(config: &TurnServerConfig) -> Result<Self, (String, std::io::Error)> {
        let udp = if config.udp.is_empty() {
            None
        } else {
            Some(Arc::new(
                UdpSocket::bind(&config.udp)
                    .await
                    .map_err(|e| (config.udp.clone(), e))?,
            ))
        };
        let tcp = if config.tcp.is_empty() {
            None
        } else {
            Some(
                TcpListener::bind(&config.tcp)
                    .await
                    .map_err(|e| (config.tcp.clone(), e))?,
            )
        };
        let tls = match &config.tls {
            Some(address) => Some(
                TcpListener::bind(address)
                    .await
                    .map_err(|e| (address.clone(), e))?,
            ),
            None => None,
        };
        Ok(Self { udp, tcp, tls })
    }

    /// Address of the UDP listener.
    #[must_use]
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp.as_ref().and_then(|s| s.local_addr().ok())
    }

    /// Address of the TCP listener.
    #[must_use]
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp.as_ref().and_then(|s| s.local_addr().ok())
    }

    /// Address of the TLS listener.
    #[must_use]
    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls.as_ref().and_then(|s| s.local_addr().ok())
    }
}

/// The relay: allocations of all transports.
#[derive(Debug)]
pub struct TurnServer {
    config: TurnServerConfig,
    state: Arc<TurnState>,
    secrets: Arc<crate::auth::introspect::Secrets>,
    relay_ip: IpAddr,
    relay_bind: IpAddr,
    nonce_key: hmac::Key,
    allocations: Mutex<HashMap<ClientKey, Arc<Allocation>>>,
    next_conn: AtomicU64,
}

impl TurnServer {
    /// A relay with the edge's configuration, reading keys from `state` and the master from
    /// `secrets`.
    #[must_use]
    pub fn new(
        config: TurnServerConfig,
        state: Arc<TurnState>,
        secrets: Arc<crate::auth::introspect::Secrets>,
    ) -> Arc<Self> {
        let relay_ip = config
            .relay_address
            .or(config.relay_bind)
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let relay_bind = config.relay_bind.unwrap_or(match relay_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        });
        let rng = ring::rand::SystemRandom::new();
        let nonce_key = hmac::Key::generate(hmac::HMAC_SHA256, &rng)
            .unwrap_or_else(|_| hmac::Key::new(hmac::HMAC_SHA256, &unix_now().to_be_bytes()));
        Arc::new(Self {
            config,
            state,
            secrets,
            relay_ip,
            relay_bind,
            nonce_key,
            allocations: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
        })
    }

    /// Serves the listeners until `stop` is set. `tls` serves the TLS listener.
    pub async fn serve(
        self: Arc<Self>,
        listeners: TurnListeners,
        tls: Arc<rustls::ServerConfig>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut tasks = Vec::new();
        if let Some(udp) = listeners.udp {
            tasks.push(tokio::spawn(Arc::clone(&self).serve_udp(udp)));
        }
        if let Some(tcp) = listeners.tcp {
            tasks.push(tokio::spawn(Arc::clone(&self).accept(tcp, None)));
        }
        if let Some(listener) = listeners.tls {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
            tasks.push(tokio::spawn(
                Arc::clone(&self).accept(listener, Some(acceptor)),
            ));
        }
        tasks.push(tokio::spawn(Arc::clone(&self).housekeeping()));
        let _ = stop.wait_for(|s| *s).await;
        for task in &tasks {
            task.abort();
        }
        let all: Vec<_> = self
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .collect();
        for (_, allocation) in all {
            self.close(&allocation);
        }
    }

    async fn serve_udp(self: Arc<Self>, socket: Arc<UdpSocket>) {
        let local = socket
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let client = ClientKey {
                transport: Transport::Udp,
                local,
                remote: from,
                conn: 0,
            };
            let sink = Sink::Udp(Arc::clone(&socket), from);
            if let Some(answer) = self.handle(&buf[..n], client, &sink).await {
                let _ = socket.send_to(&answer, from).await;
            }
        }
    }

    async fn accept(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) {
        loop {
            let Ok((stream, remote)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let _ = stream.set_nodelay(true);
            let local = stream.local_addr().unwrap_or(remote);
            let server = Arc::clone(&self);
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    None => {
                        server
                            .serve_stream(stream, local, remote, Transport::Tcp)
                            .await;
                    }
                    Some(acceptor) => {
                        let accepted =
                            tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                                .await;
                        if let Ok(Ok(stream)) = accepted {
                            server
                                .serve_stream(stream, local, remote, Transport::Tls)
                                .await;
                        }
                    }
                }
            });
        }
    }

    /// Serves one stream connection (TCP, TLS, or TLS from the HTTPS listener) until it closes.
    pub async fn serve_stream<S>(
        self: Arc<Self>,
        stream: S,
        local: SocketAddr,
        remote: SocketAddr,
        transport: Transport,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
        let write = tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if writer.write_all(&data).await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });
        let client = ClientKey {
            transport,
            local,
            remote,
            conn: self.next_conn.fetch_add(1, Ordering::Relaxed),
        };
        let sink = Sink::Stream(tx.clone());
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = vec![0u8; 16 * 1024];
        'read: loop {
            let read = tokio::time::timeout(STREAM_IDLE, reader.read(&mut chunk)).await;
            let n = match read {
                Ok(Ok(n)) if n > 0 => n,
                _ => break,
            };
            buf.extend_from_slice(&chunk[..n]);
            loop {
                let len = match stun::frame_len(&buf) {
                    Ok(Some(len)) => len,
                    Ok(None) => break,
                    Err(stun::Malformed) => break 'read,
                };
                if len > MAX_DATAGRAM + 4 {
                    break 'read;
                }
                if buf.len() < len {
                    break;
                }
                let frame: Vec<u8> = buf.drain(..len).collect();
                if let Some(answer) = self.handle(&frame, client, &sink).await
                    && tx.send(answer).await.is_err()
                {
                    break 'read;
                }
            }
        }
        if let Some(allocation) = self
            .allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&client)
        {
            self.close(&allocation);
        }
        drop(sink);
        drop(tx);
        let _ = write.await;
    }

    /// Removes expired allocations, permissions and channels and moves the traffic counters into
    /// the meter, every 5 s.
    async fn housekeeping(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let now = Instant::now();
            let expired: Vec<Arc<Allocation>> = {
                let mut all = self
                    .allocations
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let gone: Vec<ClientKey> = all
                    .iter()
                    .filter(|(_, a)| {
                        *a.expires.lock().unwrap_or_else(PoisonError::into_inner) <= now
                    })
                    .map(|(k, _)| *k)
                    .collect();
                gone.iter().filter_map(|k| all.remove(k)).collect()
            };
            for allocation in &expired {
                self.close(allocation);
            }
            let live: Vec<Arc<Allocation>> = self
                .allocations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect();
            for allocation in live {
                allocation
                    .permissions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .retain(|_, until| *until > now);
                {
                    let mut channels = allocation
                        .channels
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    channels.by_number.retain(|_, (_, until)| *until > now);
                    let numbers: Vec<u16> = channels.by_number.keys().copied().collect();
                    channels.by_peer.retain(|_, n| numbers.contains(n));
                }
                self.state.add(
                    &allocation.key_uid,
                    &allocation.tenant,
                    allocation.take_counts(),
                );
            }
        }
    }

    fn close(&self, allocation: &Allocation) {
        allocation.stop();
        self.state.add(
            &allocation.key_uid,
            &allocation.tenant,
            allocation.take_counts(),
        );
    }

    /// Whether TURN over TLS is served on the HTTPS listener.
    #[must_use]
    pub fn on_https(&self) -> bool {
        self.config.on_https
    }

    /// Number of live allocations.
    #[must_use]
    pub fn allocations(&self) -> usize {
        self.allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn allocation(&self, client: &ClientKey) -> Option<Arc<Allocation>> {
        self.allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(client)
            .cloned()
    }

    /// Handles one datagram or stream frame; answers what goes back to the client.
    async fn handle(
        self: &Arc<Self>,
        data: &[u8],
        client: ClientKey,
        sink: &Sink,
    ) -> Option<Vec<u8>> {
        match stun::kind(*data.first()?) {
            Kind::ChannelData => {
                let message = ChannelData::parse(data)?;
                let allocation = self.allocation(&client)?;
                let peer = allocation.peer_of(message.channel)?;
                if allocation.permitted(peer.ip()) {
                    allocation
                        .bytes_in
                        .fetch_add(message.data.len() as u64, Ordering::Relaxed);
                    let _ = allocation.relay.send_to(message.data, peer).await;
                }
                None
            }
            Kind::Stun => {
                let message = Message::parse(data).ok()?;
                if !stun::fingerprint_ok(&message) {
                    return None;
                }
                match (message.class, message.method) {
                    (Class::Request, method::BINDING) => Some(
                        Builder::response(&message, Class::Success)
                            .xor_address(attr::XOR_MAPPED_ADDRESS, client.remote)
                            .attr(attr::SOFTWARE, SOFTWARE)
                            .finish(),
                    ),
                    (Class::Indication, method::SEND) => {
                        self.send_indication(&message, &client).await;
                        None
                    }
                    (Class::Request, _) => Some(self.request(&message, client, sink).await),
                    _ => None,
                }
            }
            Kind::Other => None,
        }
    }

    async fn send_indication(&self, message: &Message, client: &ClientKey) {
        let Some(allocation) = self.allocation(client) else {
            return;
        };
        let (Some(peer), Some(payload)) = (
            message.xor_address(attr::XOR_PEER_ADDRESS),
            message.get(attr::DATA),
        ) else {
            return;
        };
        if allocation.permitted(peer.ip()) {
            allocation
                .bytes_in
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
            let _ = allocation.relay.send_to(payload, peer).await;
        }
    }

    fn nonce(&self, client: &ClientKey) -> String {
        let now = unix_now();
        let tag = hmac::sign(
            &self.nonce_key,
            format!("{now}:{}", client.remote.ip()).as_bytes(),
        );
        let mac: String = hex(&tag.as_ref()[..8]);
        format!("{now:x}-{mac}")
    }

    fn nonce_ok(&self, nonce: &str, client: &ClientKey) -> bool {
        let Some((ts, mac)) = nonce.split_once('-') else {
            return false;
        };
        let Ok(ts) = u64::from_str_radix(ts, 16) else {
            return false;
        };
        if unix_now().saturating_sub(ts) > NONCE_LIFETIME {
            return false;
        }
        let tag = hmac::sign(
            &self.nonce_key,
            format!("{ts}:{}", client.remote.ip()).as_bytes(),
        );
        let expected: String = hex(&tag.as_ref()[..8]);
        expected.len() == mac.len()
            && expected
                .bytes()
                .zip(mac.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }

    fn realm(&self) -> String {
        self.state
            .snapshot()
            .map_or_else(|| "opngw".to_owned(), |s| s.realm.clone())
    }

    fn challenge(&self, message: &Message, client: &ClientKey, code: u16, reason: &str) -> Vec<u8> {
        Builder::response(message, Class::Error)
            .error(code, reason)
            .attr(attr::REALM, self.realm().as_bytes())
            .attr(attr::NONCE, self.nonce(client).as_bytes())
            .attr(attr::SOFTWARE, SOFTWARE)
            .finish()
    }

    /// The long-term key of the message's username, if the username is valid now.
    fn credentials(&self, username: &str, realm: &str) -> Option<(String, String, [u8; 16])> {
        let snapshot = self.state.snapshot()?;
        let (expires, uid) = opngw_core::turn::parse_username(username)?;
        if expires <= i64::try_from(unix_now()).unwrap_or(i64::MAX) {
            return None;
        }
        let key = snapshot.keys.iter().find(|k| k.uid == uid)?;
        if snapshot.revoked.iter().any(|r| r.username == username) {
            return None;
        }
        let master = self.secrets.get(&snapshot.secret_id)?;
        let master = decode_hex(&master)?;
        let secret = opngw_core::turn::key_secret(&master, uid);
        let password = opngw_core::turn::credential(&secret, username);
        Some((
            key.uid.clone(),
            key.tenant.clone(),
            stun::long_term_key(username, realm, &password),
        ))
    }

    #[allow(clippy::too_many_lines)] // one branch per TURN method, kept together
    async fn request(
        self: &Arc<Self>,
        message: &Message,
        client: ClientKey,
        sink: &Sink,
    ) -> Vec<u8> {
        let unknown = message.unknown_required();
        if !unknown.is_empty() {
            let list: Vec<u8> = unknown.iter().flat_map(|t| t.to_be_bytes()).collect();
            return Builder::response(message, Class::Error)
                .error(420, "Unknown Attribute")
                .attr(attr::UNKNOWN_ATTRIBUTES, &list)
                .finish();
        }
        if !message.has_integrity() {
            return self.challenge(message, &client, 401, "Unauthorized");
        }
        let (Some(username), Some(realm), Some(nonce)) = (
            message.text(attr::USERNAME),
            message.text(attr::REALM),
            message.text(attr::NONCE),
        ) else {
            return Builder::response(message, Class::Error)
                .error(400, "Bad Request")
                .finish();
        };
        if !self.nonce_ok(nonce, &client) {
            return self.challenge(message, &client, 438, "Stale Nonce");
        }
        let Some((uid, tenant, key)) = self
            .credentials(username, realm)
            .filter(|_| realm == self.realm())
        else {
            return self.challenge(message, &client, 401, "Unauthorized");
        };
        if !message.integrity_ok(&key) {
            return self.challenge(message, &client, 401, "Unauthorized");
        }
        let ok = |b: Builder| b.attr(attr::SOFTWARE, SOFTWARE).integrity(&key).finish();
        let fail = |code: u16, reason: &str| {
            Builder::response(message, Class::Error)
                .error(code, reason)
                .attr(attr::SOFTWARE, SOFTWARE)
                .integrity(&key)
                .finish()
        };
        if message.method == method::ALLOCATE {
            return self
                .allocate(message, client, sink, (username, &uid, &tenant, key))
                .await;
        }
        let Some(allocation) = self.allocation(&client) else {
            return fail(437, "Allocation Mismatch");
        };
        if allocation.username != username {
            return fail(441, "Wrong Credentials");
        }
        match message.method {
            method::REFRESH => {
                let requested = message.u32(attr::LIFETIME).unwrap_or(DEFAULT_LIFETIME);
                if requested == 0 {
                    if let Some(a) = self
                        .allocations
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&client)
                    {
                        self.close(&a);
                    }
                    return ok(Builder::response(message, Class::Success).u32(attr::LIFETIME, 0));
                }
                let lifetime = requested.clamp(DEFAULT_LIFETIME, MAX_LIFETIME);
                *allocation
                    .expires
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) =
                    Instant::now() + Duration::from_secs(u64::from(lifetime));
                ok(Builder::response(message, Class::Success).u32(attr::LIFETIME, lifetime))
            }
            method::CREATE_PERMISSION => {
                let Some(peers) = message.peers().filter(|p| !p.is_empty()) else {
                    return fail(400, "Bad Request");
                };
                if peers.iter().any(|p| !self.peer_allowed(p.ip())) {
                    return fail(403, "Forbidden");
                }
                if peers
                    .iter()
                    .any(|p| p.is_ipv4() != allocation.relayed.is_ipv4())
                {
                    return fail(443, "Peer Address Family Mismatch");
                }
                let mut permissions = allocation
                    .permissions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for peer in &peers {
                    if permissions.len() >= MAX_PERMISSIONS && !permissions.contains_key(&peer.ip())
                    {
                        drop(permissions);
                        return fail(508, "Insufficient Capacity");
                    }
                    permissions.insert(peer.ip(), Instant::now() + PERMISSION_LIFETIME);
                }
                drop(permissions);
                ok(Builder::response(message, Class::Success))
            }
            method::CHANNEL_BIND => self.channel_bind(message, &allocation, ok, fail),
            _ => fail(400, "Bad Request"),
        }
    }

    fn channel_bind(
        &self,
        message: &Message,
        allocation: &Allocation,
        ok: impl Fn(Builder) -> Vec<u8>,
        fail: impl Fn(u16, &str) -> Vec<u8>,
    ) -> Vec<u8> {
        let number = message
            .get(attr::CHANNEL_NUMBER)
            .and_then(|v| v.get(..2))
            .map(|v| u16::from_be_bytes([v[0], v[1]]));
        let (Some(number), Some(peer)) = (number, message.xor_address(attr::XOR_PEER_ADDRESS))
        else {
            return fail(400, "Bad Request");
        };
        if !(0x4000..=0x4FFF).contains(&number) {
            return fail(400, "Bad Request");
        }
        if !self.peer_allowed(peer.ip()) {
            return fail(403, "Forbidden");
        }
        if peer.is_ipv4() != allocation.relayed.is_ipv4() {
            return fail(443, "Peer Address Family Mismatch");
        }
        let mut channels = allocation
            .channels
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let taken_by_other = channels
            .by_number
            .get(&number)
            .is_some_and(|(p, _)| *p != peer);
        let peer_on_other = channels.by_peer.get(&peer).is_some_and(|n| *n != number);
        if taken_by_other || peer_on_other {
            return fail(400, "Bad Request");
        }
        if channels.by_number.len() >= MAX_CHANNELS && !channels.by_number.contains_key(&number) {
            return fail(508, "Insufficient Capacity");
        }
        channels
            .by_number
            .insert(number, (peer, Instant::now() + CHANNEL_LIFETIME));
        channels.by_peer.insert(peer, number);
        drop(channels);
        allocation
            .permissions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer.ip(), Instant::now() + PERMISSION_LIFETIME);
        ok(Builder::response(message, Class::Success))
    }

    /// Whether relays may reach `ip`.
    fn peer_allowed(&self, ip: IpAddr) -> bool {
        if !is_restricted(ip) || ip == self.relay_ip {
            return true;
        }
        if Network::any_contains(&self.config.allowed_peers, ip) {
            return true;
        }
        self.state.snapshot().is_some_and(|s| {
            s.media_peers
                .iter()
                .filter_map(|p| p.parse::<SocketAddr>().ok())
                .any(|p| p.ip() == ip)
        })
    }

    async fn allocate(
        self: &Arc<Self>,
        message: &Message,
        client: ClientKey,
        sink: &Sink,
        (username, uid, tenant, key): (&str, &str, &str, [u8; 16]),
    ) -> Vec<u8> {
        let fail = |code: u16, reason: &str| {
            Builder::response(message, Class::Error)
                .error(code, reason)
                .attr(attr::SOFTWARE, SOFTWARE)
                .integrity(&key)
                .finish()
        };
        if let Some(existing) = self.allocation(&client) {
            if existing.transaction == message.transaction {
                return Self::allocated(message, &existing, &client, &key);
            }
            return fail(437, "Allocation Mismatch");
        }
        match message.get(attr::REQUESTED_TRANSPORT) {
            Some(v) if v.first() == Some(&17) => {}
            Some(_) => return fail(442, "Unsupported Transport Protocol"),
            None => return fail(400, "Bad Request"),
        }
        if message.get(attr::RESERVATION_TOKEN).is_some() {
            return fail(508, "Insufficient Capacity");
        }
        if let Some(family) = message.get(attr::REQUESTED_ADDRESS_FAMILY) {
            let wants_v4 = family.first() == Some(&0x01);
            if wants_v4 != self.relay_ip.is_ipv4() {
                return fail(440, "Address Family not Supported");
            }
        }
        {
            let all = self
                .allocations
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let per_key = all.values().filter(|a| a.key_uid == uid).count();
            let per_source = all
                .keys()
                .filter(|k| k.transport == Transport::Udp && k.remote.ip() == client.remote.ip())
                .count();
            if all.len() >= self.config.max_allocations
                || per_key >= self.config.max_allocations_per_key
                || (client.transport == Transport::Udp && per_source >= MAX_PER_SOURCE)
            {
                return fail(486, "Allocation Quota Reached");
            }
        }
        let Some(relay) = self.bind_relay().await else {
            return fail(508, "Insufficient Capacity");
        };
        let port = relay.local_addr().map_or(0, |a| a.port());
        let lifetime = message
            .u32(attr::LIFETIME)
            .unwrap_or(DEFAULT_LIFETIME)
            .clamp(DEFAULT_LIFETIME, MAX_LIFETIME);
        let allocation = Arc::new(Allocation {
            username: username.to_owned(),
            key_uid: uid.to_owned(),
            tenant: tenant.to_owned(),
            hmac_key: key,
            transaction: message.transaction,
            relay: Arc::new(relay),
            relayed: SocketAddr::new(self.relay_ip, port),
            sink: sink.clone(),
            expires: Mutex::new(Instant::now() + Duration::from_secs(u64::from(lifetime))),
            permissions: Mutex::new(HashMap::new()),
            channels: Mutex::new(Channels::default()),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            task: Mutex::new(None),
        });
        let task = tokio::spawn(relay_loop(Arc::clone(&allocation)));
        *allocation
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(task.abort_handle());
        self.allocations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(client, Arc::clone(&allocation));
        self.state.add(
            uid,
            tenant,
            Counts {
                allocations: 1,
                ..Counts::default()
            },
        );
        Self::allocated(message, &allocation, &client, &allocation.hmac_key)
    }

    fn allocated(
        message: &Message,
        allocation: &Allocation,
        client: &ClientKey,
        key: &[u8],
    ) -> Vec<u8> {
        let remaining = allocation
            .expires
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .saturating_duration_since(Instant::now())
            .as_millis()
            .div_ceil(1000);
        Builder::response(message, Class::Success)
            .xor_address(attr::XOR_RELAYED_ADDRESS, allocation.relayed)
            .xor_address(attr::XOR_MAPPED_ADDRESS, client.remote)
            .u32(
                attr::LIFETIME,
                u32::try_from(remaining).unwrap_or(DEFAULT_LIFETIME),
            )
            .attr(attr::SOFTWARE, SOFTWARE)
            .integrity(key)
            .finish()
    }

    async fn bind_relay(&self) -> Option<UdpSocket> {
        let (first, last) = self.config.relay_ports;
        let span = u32::from(last - first) + 1;
        let mut random = [0u8; 4];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random);
        let start = u32::from_be_bytes(random) % span;
        for i in 0..span.min(64) {
            let port = first + u16::try_from((start + i) % span).unwrap_or(0);
            if let Ok(socket) = UdpSocket::bind(SocketAddr::new(self.relay_bind, port)).await {
                return Some(socket);
            }
        }
        None
    }
}

/// Moves datagrams from peers to the client: on a channel as `ChannelData`, otherwise as a Data
/// indication; only from peers with a permission.
async fn relay_loop(allocation: Arc<Allocation>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let Ok((n, peer)) = allocation.relay.recv_from(&mut buf).await else {
            return;
        };
        if !allocation.permitted(peer.ip()) {
            continue;
        }
        let payload = &buf[..n];
        let out = if let Some(channel) = allocation.channel_for(peer) {
            ChannelData::encode(channel, payload, allocation.sink.padded())
        } else {
            let mut transaction = [0u8; 12];
            let _ =
                ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut transaction);
            Builder::new(method::DATA, Class::Indication, transaction)
                .xor_address(attr::XOR_PEER_ADDRESS, peer)
                .attr(attr::DATA, payload)
                .finish_plain()
        };
        allocation.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        allocation.sink.send(out).await;
    }
}

/// Lowercase hex of bytes.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A stream whose first bytes were already read (the HTTPS listener's protocol check).
#[derive(Debug)]
pub struct Rewind<S> {
    prefix: Option<Vec<u8>>,
    inner: S,
}

impl<S> Rewind<S> {
    /// `inner` with `prefix` read again first.
    #[must_use]
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: (!prefix.is_empty()).then_some(prefix),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(prefix) = self.prefix.take() {
            let n = prefix.len().min(buf.remaining());
            buf.put_slice(&prefix[..n]);
            if n < prefix.len() {
                self.prefix = Some(prefix[n..].to_vec());
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Reads the first byte of a TLS connection on the HTTPS listener: `Some(prefix)` with the bytes
/// read when it starts a STUN message (TURN over TLS), `None` with the bytes for HTTP.
///
/// # Errors
///
/// Reading fails or the connection closes before the first byte.
pub async fn sniff<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<(bool, Vec<u8>)> {
    let mut first = [0u8; 1];
    let n = stream.read(&mut first).await?;
    if n == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok((stun::kind(first[0]) == Kind::Stun, first.to_vec()))
}

#[cfg(test)]
mod tests;
