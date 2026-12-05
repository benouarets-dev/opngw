use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use opngw_core::turn::{TurnKey, TurnRevoked, TurnServerConfig, TurnSnapshot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

use super::stun::{Builder, ChannelData, Class, Message, attr, method};
use super::{TurnListeners, TurnServer, TurnState, is_restricted};
use crate::auth::introspect::Secrets;

const MASTER: [u8; 32] = [42; 32];

fn hex(bytes: &[u8]) -> String {
    super::hex(bytes)
}

fn username(uid: &str, valid_for: i64) -> String {
    let now = i64::try_from(super::unix_now()).unwrap();
    opngw_core::turn::username(now + valid_for, uid, "n0nce123")
}

fn password(username: &str) -> String {
    let (_, uid) = opngw_core::turn::parse_username(username).unwrap();
    opngw_core::turn::credential(&opngw_core::turn::key_secret(&MASTER, uid), username)
}

struct Relay {
    server: Arc<TurnServer>,
    state: Arc<TurnState>,
    udp: SocketAddr,
    tcp: SocketAddr,
    _stop: watch::Sender<bool>,
}

async fn relay(allowed: &[&str], revoked: Vec<TurnRevoked>) -> Relay {
    let state = Arc::new(TurnState::default());
    state.set(Some(&TurnSnapshot {
        realm: "opngw".into(),
        secret_id: "ab".into(),
        keys: vec![TurnKey {
            uid: "k1".into(),
            tenant: "t1".into(),
        }],
        revoked,
        media_peers: Vec::new(),
    }));
    let secrets = Arc::new(Secrets::default());
    secrets.insert("ab", &hex(&MASTER));
    let config = TurnServerConfig {
        udp: "127.0.0.1:0".into(),
        tcp: "127.0.0.1:0".into(),
        relay_address: Some("127.0.0.1".parse().unwrap()),
        relay_bind: Some("127.0.0.1".parse().unwrap()),
        allowed_peers: allowed.iter().map(|n| n.parse().unwrap()).collect(),
        ..TurnServerConfig::default()
    };
    let listeners = TurnListeners::bind(&config).await.unwrap();
    let (udp, tcp) = (listeners.udp_addr().unwrap(), listeners.tcp_addr().unwrap());
    let server = TurnServer::new(config, Arc::clone(&state), secrets);
    let (stop, stop_rx) = watch::channel(false);
    let tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new())),
    );
    tokio::spawn(Arc::clone(&server).serve(listeners, tls, stop_rx));
    Relay {
        server,
        state,
        udp,
        tcp,
        _stop: stop,
    }
}

/// A minimal TURN client over UDP.
struct Client {
    socket: UdpSocket,
    server: SocketAddr,
    username: String,
    key: [u8; 16],
    nonce: String,
    next: u8,
}

impl Client {
    async fn new(server: SocketAddr, username: &str, password: &str) -> Self {
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            server,
            username: username.into(),
            key: super::stun::long_term_key(username, "opngw", password),
            nonce: String::new(),
            next: 0,
        }
    }

    fn tid(&mut self) -> [u8; 12] {
        self.next += 1;
        [self.next; 12]
    }

    async fn recv(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), self.socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.truncate(n);
        buf
    }

    async fn exchange(&self, raw: Vec<u8>) -> Message {
        self.socket.send_to(&raw, self.server).await.unwrap();
        Message::parse(&self.recv().await).unwrap()
    }

    /// Sends an authenticated request (getting a nonce first), answers the response.
    async fn request(&mut self, method: u16, build: impl Fn(Builder) -> Builder) -> Message {
        if self.nonce.is_empty() {
            let tid = self.tid();
            let challenge = self
                .exchange(build(Builder::new(method, Class::Request, tid)).finish())
                .await;
            assert_eq!(challenge.class, Class::Error);
            assert_eq!(&challenge.get(attr::ERROR_CODE).unwrap()[2..4], &[4, 1]);
            self.nonce = challenge.text(attr::NONCE).unwrap().to_owned();
        }
        let tid = self.tid();
        let raw = build(Builder::new(method, Class::Request, tid))
            .attr(attr::USERNAME, self.username.as_bytes())
            .attr(attr::REALM, b"opngw")
            .attr(attr::NONCE, self.nonce.as_bytes())
            .integrity(&self.key)
            .finish();
        self.exchange(raw).await
    }
}

fn code(message: &Message) -> Option<u16> {
    message
        .get(attr::ERROR_CODE)
        .map(|v| u16::from(v[2]) * 100 + u16::from(v[3]))
}

#[tokio::test]
async fn relays_over_udp_with_permissions_channels_and_metering() {
    let relay = relay(&["127.0.0.0/8"], Vec::new()).await;
    let user = username("k1", 600);
    let mut client = Client::new(relay.udp, &user, &password(&user)).await;

    // STUN Binding needs no credentials.
    let tid = client.tid();
    let binding = client
        .exchange(Builder::new(method::BINDING, Class::Request, tid).finish())
        .await;
    assert_eq!(
        binding.xor_address(attr::XOR_MAPPED_ADDRESS),
        Some(client.socket.local_addr().unwrap())
    );

    let allocated = client
        .request(method::ALLOCATE, |b| {
            b.attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0])
        })
        .await;
    assert_eq!(allocated.class, Class::Success, "{:?}", code(&allocated));
    assert!(allocated.integrity_ok(&client.key));
    let relayed = allocated.xor_address(attr::XOR_RELAYED_ADDRESS).unwrap();
    assert_eq!(allocated.u32(attr::LIFETIME), Some(600));
    assert_eq!(relay.server.allocations(), 1);

    // A second Allocate on the same 5-tuple is a mismatch.
    let again = client
        .request(method::ALLOCATE, |b| {
            b.attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0])
        })
        .await;
    assert_eq!(code(&again), Some(437));

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    // Without a permission nothing passes.
    peer.send_to(b"early", relayed).await.unwrap();

    let permitted = client
        .request(method::CREATE_PERMISSION, |b| {
            b.xor_address(attr::XOR_PEER_ADDRESS, peer_addr)
        })
        .await;
    assert_eq!(permitted.class, Class::Success);

    // Send indication → peer.
    let tid = client.tid();
    let send = Builder::new(method::SEND, Class::Indication, tid)
        .xor_address(attr::XOR_PEER_ADDRESS, peer_addr)
        .attr(attr::DATA, b"hello peer")
        .finish();
    client.socket.send_to(&send, relay.udp).await.unwrap();
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((&buf[..n], from), (&b"hello peer"[..], relayed));

    // Peer → Data indication.
    peer.send_to(b"hello client", relayed).await.unwrap();
    let data = Message::parse(&client.recv().await).unwrap();
    assert_eq!((data.method, data.class), (method::DATA, Class::Indication));
    assert_eq!(data.get(attr::DATA), Some(&b"hello client"[..]));
    assert_eq!(data.xor_address(attr::XOR_PEER_ADDRESS), Some(peer_addr));

    // ChannelBind, then ChannelData both ways.
    let bound = client
        .request(method::CHANNEL_BIND, |b| {
            b.attr(attr::CHANNEL_NUMBER, &[0x40, 0x01, 0, 0])
                .xor_address(attr::XOR_PEER_ADDRESS, peer_addr)
        })
        .await;
    assert_eq!(bound.class, Class::Success, "{:?}", code(&bound));
    client
        .socket
        .send_to(
            &ChannelData::encode(0x4001, b"via channel", false),
            relay.udp,
        )
        .await
        .unwrap();
    let (n, _) = peer.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"via channel");
    peer.send_to(b"back", relayed).await.unwrap();
    let back = client.recv().await;
    let back = ChannelData::parse(&back).unwrap();
    assert_eq!((back.channel, back.data), (0x4001, &b"back"[..]));

    // Refresh with lifetime 0 ends the allocation and flushes the counters.
    let refreshed = client
        .request(method::REFRESH, |b| b.u32(attr::LIFETIME, 0))
        .await;
    assert_eq!(refreshed.class, Class::Success);
    assert_eq!(relay.server.allocations(), 0);
    let usage = relay.state.take();
    assert_eq!(usage.len(), 1);
    let u = &usage[0];
    assert_eq!((u.key.as_str(), u.tenant.as_str()), ("k1", "t1"));
    assert_eq!(u.allocations, 1);
    assert_eq!(u.bytes_in, 10 + 11);
    assert_eq!(u.bytes_out, 12 + 4);
    assert_eq!(relay.state.take(), Vec::new());
    relay.state.restore(usage);
    assert_eq!(relay.state.take().len(), 1);
}

#[tokio::test]
async fn refuses_bad_credentials_and_private_peers() {
    let revoked = username("k1", 600);
    let relay = relay(
        &[],
        vec![TurnRevoked {
            username: revoked.clone(),
            expires: i64::MAX,
        }],
    )
    .await;
    let allocate = |b: Builder| b.attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
    for user in [revoked, username("k1", -10), username("unknown", 600)] {
        let mut client = Client::new(relay.udp, &user, &password(&user)).await;
        let answer = client.request(method::ALLOCATE, allocate).await;
        assert_eq!(code(&answer), Some(401), "{user}");
    }
    let user = username("k1", 900);
    let mut wrong = Client::new(relay.udp, &user, "wrong").await;
    assert_eq!(
        code(&wrong.request(method::ALLOCATE, allocate).await),
        Some(401)
    );

    let mut client = Client::new(relay.udp, &user, &password(&user)).await;
    let udp_only = client
        .request(method::ALLOCATE, |b| {
            b.attr(attr::REQUESTED_TRANSPORT, &[6, 0, 0, 0])
        })
        .await;
    assert_eq!(code(&udp_only), Some(442));
    assert_eq!(
        client.request(method::ALLOCATE, allocate).await.class,
        Class::Success
    );
    for peer in ["10.0.0.1:9", "127.0.0.2:9", "169.254.1.1:9", "100.64.0.1:9"] {
        let peer: SocketAddr = peer.parse().unwrap();
        let answer = client
            .request(method::CREATE_PERMISSION, |b| {
                b.xor_address(attr::XOR_PEER_ADDRESS, peer)
            })
            .await;
        assert_eq!(code(&answer), Some(403), "{peer}");
    }
    // The relay's own address (relay to relay) is allowed.
    let own: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let answer = client
        .request(method::CREATE_PERMISSION, |b| {
            b.xor_address(attr::XOR_PEER_ADDRESS, own)
        })
        .await;
    assert_eq!(answer.class, Class::Success);
    assert!(is_restricted("192.168.1.1".parse().unwrap()));
    assert!(is_restricted("fd00::1".parse().unwrap()));
    assert!(is_restricted("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!is_restricted("8.8.8.8".parse().unwrap()));
    assert!(!is_restricted("2606:4700::1".parse().unwrap()));
}

async fn read_message(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.unwrap();
    let len = super::stun::frame_len(&header).unwrap().unwrap();
    let mut rest = vec![0u8; len - 4];
    stream.read_exact(&mut rest).await.unwrap();
    [header.to_vec(), rest].concat()
}

#[tokio::test]
async fn allocates_over_tcp_with_framing() {
    let relay = relay(&["127.0.0.0/8"], Vec::new()).await;
    let user = username("k1", 600);
    let key = super::stun::long_term_key(&user, "opngw", &password(&user));
    let mut stream = TcpStream::connect(relay.tcp).await.unwrap();
    let first = Builder::new(method::ALLOCATE, Class::Request, [1; 12])
        .attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0])
        .finish();
    stream.write_all(&first).await.unwrap();
    let challenge = Message::parse(&read_message(&mut stream).await).unwrap();
    let nonce = challenge.text(attr::NONCE).unwrap().to_owned();
    let second = Builder::new(method::ALLOCATE, Class::Request, [2; 12])
        .attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0])
        .attr(attr::USERNAME, user.as_bytes())
        .attr(attr::REALM, b"opngw")
        .attr(attr::NONCE, nonce.as_bytes())
        .integrity(&key)
        .finish();
    // Split writes still frame correctly.
    stream.write_all(&second[..7]).await.unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    stream.write_all(&second[7..]).await.unwrap();
    let allocated = Message::parse(&read_message(&mut stream).await).unwrap();
    assert_eq!(allocated.class, Class::Success);
    let relayed = allocated.xor_address(attr::XOR_RELAYED_ADDRESS).unwrap();

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bind = Builder::new(method::CHANNEL_BIND, Class::Request, [3; 12])
        .attr(attr::CHANNEL_NUMBER, &[0x40, 0x00, 0, 0])
        .xor_address(attr::XOR_PEER_ADDRESS, peer.local_addr().unwrap())
        .attr(attr::USERNAME, user.as_bytes())
        .attr(attr::REALM, b"opngw")
        .attr(attr::NONCE, nonce.as_bytes())
        .integrity(&key)
        .finish();
    stream.write_all(&bind).await.unwrap();
    assert_eq!(
        Message::parse(&read_message(&mut stream).await)
            .unwrap()
            .class,
        Class::Success
    );
    peer.send_to(b"odd", relayed).await.unwrap();
    // Padded to 4 bytes on streams.
    let framed = read_message(&mut stream).await;
    assert_eq!(framed.len(), 8);
    assert_eq!(ChannelData::parse(&framed).unwrap().data, b"odd");
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(relay.server.allocations(), 0);
}

#[tokio::test]
async fn sniff_tells_stun_from_http() {
    let mut stun: &[u8] = &[0x00, 0x03, 0, 0];
    assert!(super::sniff(&mut stun).await.unwrap().0);
    let mut http: &[u8] = b"GET / HTTP/1.1\r\n";
    let (is_stun, prefix) = super::sniff(&mut http).await.unwrap();
    assert!(!is_stun);
    let mut rewound = super::Rewind::new(prefix, std::io::Cursor::new(http.to_vec()));
    let mut text = String::new();
    rewound.read_to_string(&mut text).await.unwrap();
    assert_eq!(text, "GET / HTTP/1.1\r\n");
}
