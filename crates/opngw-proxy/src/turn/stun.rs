//! STUN messages (RFC 8489) with the TURN attributes (RFC 8656) and `ChannelData` framing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use md5::{Digest, Md5};
use ring::hmac;

/// The magic cookie of RFC 5389 and later.
pub const COOKIE: u32 = 0x2112_A442;
/// The upper half of the cookie, which XOR-ed ports use.
const COOKIE_HIGH: u16 = 0x2112;
const HEADER: usize = 20;
const FINGERPRINT_XOR: u32 = 0x5354_554e;

/// Methods.
pub mod method {
    pub const BINDING: u16 = 0x001;
    pub const ALLOCATE: u16 = 0x003;
    pub const REFRESH: u16 = 0x004;
    pub const SEND: u16 = 0x006;
    pub const DATA: u16 = 0x007;
    pub const CREATE_PERMISSION: u16 = 0x008;
    pub const CHANNEL_BIND: u16 = 0x009;
}

/// Classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Request,
    Indication,
    Success,
    Error,
}

/// Attribute types.
pub mod attr {
    pub const MAPPED_ADDRESS: u16 = 0x0001;
    pub const USERNAME: u16 = 0x0006;
    pub const MESSAGE_INTEGRITY: u16 = 0x0008;
    pub const ERROR_CODE: u16 = 0x0009;
    pub const UNKNOWN_ATTRIBUTES: u16 = 0x000A;
    pub const CHANNEL_NUMBER: u16 = 0x000C;
    pub const LIFETIME: u16 = 0x000D;
    pub const XOR_PEER_ADDRESS: u16 = 0x0012;
    pub const DATA: u16 = 0x0013;
    pub const REALM: u16 = 0x0014;
    pub const NONCE: u16 = 0x0015;
    pub const XOR_RELAYED_ADDRESS: u16 = 0x0016;
    pub const REQUESTED_ADDRESS_FAMILY: u16 = 0x0017;
    pub const EVEN_PORT: u16 = 0x0018;
    pub const REQUESTED_TRANSPORT: u16 = 0x0019;
    pub const DONT_FRAGMENT: u16 = 0x001A;
    pub const MESSAGE_INTEGRITY_SHA256: u16 = 0x001C;
    pub const PASSWORD_ALGORITHM: u16 = 0x001D;
    pub const USERHASH: u16 = 0x001E;
    pub const XOR_MAPPED_ADDRESS: u16 = 0x0020;
    pub const RESERVATION_TOKEN: u16 = 0x0022;
    pub const PRIORITY: u16 = 0x0024;
    pub const USE_CANDIDATE: u16 = 0x0025;
    pub const SOFTWARE: u16 = 0x8022;
    pub const FINGERPRINT: u16 = 0x8028;
    pub const ICE_CONTROLLED: u16 = 0x8029;
    pub const ICE_CONTROLLING: u16 = 0x802A;

    /// Comprehension-required attributes this server understands (others are answered 420).
    pub const KNOWN: &[u16] = &[
        MAPPED_ADDRESS,
        USERNAME,
        MESSAGE_INTEGRITY,
        ERROR_CODE,
        UNKNOWN_ATTRIBUTES,
        CHANNEL_NUMBER,
        LIFETIME,
        XOR_PEER_ADDRESS,
        DATA,
        REALM,
        NONCE,
        XOR_RELAYED_ADDRESS,
        REQUESTED_ADDRESS_FAMILY,
        EVEN_PORT,
        REQUESTED_TRANSPORT,
        DONT_FRAGMENT,
        MESSAGE_INTEGRITY_SHA256,
        PASSWORD_ALGORITHM,
        USERHASH,
        XOR_MAPPED_ADDRESS,
        RESERVATION_TOKEN,
        PRIORITY,
        USE_CANDIDATE,
    ];
}

/// What the first byte of a datagram or stream frame announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Stun,
    ChannelData,
    Other,
}

/// Classifies a packet by its first byte.
#[must_use]
pub fn kind(first: u8) -> Kind {
    match first {
        0x00..=0x3F => Kind::Stun,
        0x40..=0x4F => Kind::ChannelData,
        _ => Kind::Other,
    }
}

/// Length of the frame at the start of a stream buffer (STUN or `ChannelData` padded to 4 bytes,
/// RFC 8656 §12.5), or `None` while fewer than 4 bytes are known.
///
/// # Errors
///
/// The buffer starts with neither.
pub fn frame_len(buf: &[u8]) -> Result<Option<usize>, Malformed> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    match kind(buf[0]) {
        Kind::Stun => Ok(Some(HEADER + len)),
        Kind::ChannelData => Ok(Some(4 + len.div_ceil(4) * 4)),
        Kind::Other => Err(Malformed),
    }
}

/// A `ChannelData` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelData<'a> {
    pub channel: u16,
    pub data: &'a [u8],
}

impl<'a> ChannelData<'a> {
    /// Parses a `ChannelData` message (padding after the data is ignored).
    #[must_use]
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 4 || kind(buf[0]) != Kind::ChannelData {
            return None;
        }
        let channel = u16::from_be_bytes([buf[0], buf[1]]);
        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let data = buf.get(4..4 + len)?;
        Some(Self { channel, data })
    }

    /// Encodes the message, padded to a multiple of 4 bytes when `pad` (streams).
    #[must_use]
    pub fn encode(channel: u16, data: &[u8], pad: bool) -> Vec<u8> {
        let len = u16::try_from(data.len()).unwrap_or(u16::MAX);
        let mut out = Vec::with_capacity(4 + data.len() + 3);
        out.extend_from_slice(&channel.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&data[..usize::from(len)]);
        if pad {
            out.resize(out.len().div_ceil(4) * 4, 0);
        }
        out
    }
}

/// A raw attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub typ: u16,
    pub value: Vec<u8>,
    /// Offset of the attribute's header in the message.
    offset: usize,
}

/// A parsed STUN message; keeps the raw bytes for integrity checks.
#[derive(Debug, Clone)]
pub struct Message {
    pub method: u16,
    pub class: Class,
    pub transaction: [u8; 12],
    pub attributes: Vec<Attribute>,
    raw: Vec<u8>,
}

/// Why a message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

fn split_type(typ: u16) -> (u16, Class) {
    let method = (typ & 0x000F) | ((typ & 0x00E0) >> 1) | ((typ & 0x3E00) >> 2);
    let class = match ((typ & 0x0100) >> 7) | ((typ & 0x0010) >> 4) {
        0 => Class::Request,
        1 => Class::Indication,
        2 => Class::Success,
        _ => Class::Error,
    };
    (method, class)
}

fn join_type(method: u16, class: Class) -> u16 {
    let c: u16 = match class {
        Class::Request => 0,
        Class::Indication => 1,
        Class::Success => 2,
        Class::Error => 3,
    };
    (method & 0x000F)
        | ((method & 0x0070) << 1)
        | ((method & 0x0F80) << 2)
        | ((c & 1) << 4)
        | ((c & 2) << 7)
}

impl Message {
    /// Parses a STUN message (RFC 5389 or later: the magic cookie is required).
    ///
    /// # Errors
    ///
    /// `Malformed` for anything that is not a complete, well-formed message.
    pub fn parse(buf: &[u8]) -> Result<Self, Malformed> {
        if buf.len() < HEADER || kind(buf[0]) != Kind::Stun {
            return Err(Malformed);
        }
        let typ = u16::from_be_bytes([buf[0], buf[1]]);
        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if len % 4 != 0
            || buf.len() < HEADER + len
            || u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != COOKIE
        {
            return Err(Malformed);
        }
        let raw = buf[..HEADER + len].to_vec();
        let mut transaction = [0u8; 12];
        transaction.copy_from_slice(&raw[8..20]);
        let mut attributes = Vec::new();
        let mut at = HEADER;
        while at < raw.len() {
            let header = raw.get(at..at + 4).ok_or(Malformed)?;
            let typ = u16::from_be_bytes([header[0], header[1]]);
            let alen = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let value = raw.get(at + 4..at + 4 + alen).ok_or(Malformed)?.to_vec();
            attributes.push(Attribute {
                typ,
                value,
                offset: at,
            });
            at += 4 + alen.div_ceil(4) * 4;
        }
        if at != raw.len() {
            return Err(Malformed);
        }
        let (method, class) = split_type(typ);
        Ok(Self {
            method,
            class,
            transaction,
            attributes,
            raw,
        })
    }

    /// The first attribute of a type.
    #[must_use]
    pub fn get(&self, typ: u16) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|a| a.typ == typ)
            .map(|a| a.value.as_slice())
    }

    /// Every attribute of a type, in order.
    pub fn all(&self, typ: u16) -> impl Iterator<Item = &[u8]> {
        self.attributes
            .iter()
            .filter(move |a| a.typ == typ)
            .map(|a| a.value.as_slice())
    }

    /// A text attribute (USERNAME, REALM, NONCE, SOFTWARE).
    #[must_use]
    pub fn text(&self, typ: u16) -> Option<&str> {
        self.get(typ).and_then(|v| std::str::from_utf8(v).ok())
    }

    /// A 32-bit attribute (LIFETIME).
    #[must_use]
    pub fn u32(&self, typ: u16) -> Option<u32> {
        let v = self.get(typ)?;
        Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
    }

    /// An XOR address attribute.
    #[must_use]
    pub fn xor_address(&self, typ: u16) -> Option<SocketAddr> {
        decode_xor(self.get(typ)?, &self.transaction)
    }

    /// Every XOR-PEER-ADDRESS, `None` if one is malformed.
    #[must_use]
    pub fn peers(&self) -> Option<Vec<SocketAddr>> {
        self.all(attr::XOR_PEER_ADDRESS)
            .map(|v| decode_xor(v, &self.transaction))
            .collect()
    }

    /// Comprehension-required attributes this server does not know.
    #[must_use]
    pub fn unknown_required(&self) -> Vec<u16> {
        self.attributes
            .iter()
            .map(|a| a.typ)
            .filter(|t| *t < 0x8000 && !attr::KNOWN.contains(t))
            .collect()
    }

    /// Whether MESSAGE-INTEGRITY is present and matches `key` (RFC 8489 §14.5: computed over the
    /// message up to the attribute, with the length field covering it).
    #[must_use]
    pub fn integrity_ok(&self, key: &[u8]) -> bool {
        let Some(mi) = self
            .attributes
            .iter()
            .find(|a| a.typ == attr::MESSAGE_INTEGRITY)
        else {
            return false;
        };
        if mi.value.len() != 20 {
            return false;
        }
        let mut covered = self.raw[..mi.offset].to_vec();
        let len = u16::try_from(mi.offset + 24 - HEADER).unwrap_or(u16::MAX);
        covered[2..4].copy_from_slice(&len.to_be_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        hmac::verify(&key, &covered, &mi.value).is_ok()
    }

    /// Whether the message carries MESSAGE-INTEGRITY.
    #[must_use]
    pub fn has_integrity(&self) -> bool {
        self.get(attr::MESSAGE_INTEGRITY).is_some()
    }
}

/// The long-term credential key: MD5(username ":" realm ":" password).
#[must_use]
pub fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let digest = Md5::digest(format!("{username}:{realm}:{password}").as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(digest.as_slice());
    key
}

fn decode_xor(v: &[u8], transaction: &[u8; 12]) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let cookie = COOKIE.to_be_bytes();
    let port = u16::from_be_bytes([v[2], v[3]]) ^ COOKIE_HIGH;
    match v[1] {
        0x01 if v.len() == 8 => {
            let mut ip = [0u8; 4];
            for (i, b) in ip.iter_mut().enumerate() {
                *b = v[4 + i] ^ cookie[i];
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 if v.len() == 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie);
            mask[4..].copy_from_slice(transaction);
            let mut ip = [0u8; 16];
            for (i, b) in ip.iter_mut().enumerate() {
                *b = v[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

fn encode_xor(addr: SocketAddr, transaction: &[u8; 12]) -> Vec<u8> {
    let cookie = COOKIE.to_be_bytes();
    let port = addr.port() ^ COOKIE_HIGH;
    let mut out = vec![0u8, 0, 0, 0];
    out[2..4].copy_from_slice(&port.to_be_bytes());
    match addr.ip() {
        IpAddr::V4(ip) => {
            out[1] = 0x01;
            out.extend(ip.octets().iter().zip(cookie).map(|(a, b)| a ^ b));
        }
        IpAddr::V6(ip) => {
            out[1] = 0x02;
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie);
            mask[4..].copy_from_slice(transaction);
            out.extend(ip.octets().iter().zip(mask).map(|(a, b)| a ^ b));
        }
    }
    out
}

/// Builds a message attribute by attribute.
#[derive(Debug, Clone)]
pub struct Builder {
    buf: Vec<u8>,
    transaction: [u8; 12],
}

impl Builder {
    #[must_use]
    pub fn new(method: u16, class: Class, transaction: [u8; 12]) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&join_type(method, class).to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&COOKIE.to_be_bytes());
        buf.extend_from_slice(&transaction);
        Self { buf, transaction }
    }

    /// A response to `request` with its method and transaction.
    #[must_use]
    pub fn response(request: &Message, class: Class) -> Self {
        Self::new(request.method, class, request.transaction)
    }

    fn set_len(&mut self, len: usize) {
        let len = u16::try_from(len - HEADER).unwrap_or(u16::MAX);
        self.buf[2..4].copy_from_slice(&len.to_be_bytes());
    }

    #[must_use]
    pub fn attr(mut self, typ: u16, value: &[u8]) -> Self {
        self.buf.extend_from_slice(&typ.to_be_bytes());
        let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(&value[..usize::from(len)]);
        self.buf.resize(self.buf.len().div_ceil(4) * 4, 0);
        let end = self.buf.len();
        self.set_len(end);
        self
    }

    #[must_use]
    pub fn xor_address(self, typ: u16, addr: SocketAddr) -> Self {
        let value = encode_xor(addr, &self.transaction);
        self.attr(typ, &value)
    }

    #[must_use]
    pub fn u32(self, typ: u16, value: u32) -> Self {
        self.attr(typ, &value.to_be_bytes())
    }

    /// ERROR-CODE with its reason phrase.
    #[must_use]
    pub fn error(self, code: u16, reason: &str) -> Self {
        let mut value = vec![
            0,
            0,
            u8::try_from(code / 100).unwrap_or(5),
            u8::try_from(code % 100).unwrap_or(0),
        ];
        value.extend_from_slice(reason.as_bytes());
        self.attr(attr::ERROR_CODE, &value)
    }

    /// MESSAGE-INTEGRITY over everything added so far.
    #[must_use]
    pub fn integrity(mut self, key: &[u8]) -> Self {
        let end = self.buf.len() + 24;
        self.set_len(end);
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let tag = hmac::sign(&key, &self.buf);
        self.attr(attr::MESSAGE_INTEGRITY, tag.as_ref())
    }

    /// FINGERPRINT and the encoded message.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        let end = self.buf.len() + 8;
        self.set_len(end);
        let crc = crc32fast::hash(&self.buf) ^ FINGERPRINT_XOR;
        self.attr(attr::FINGERPRINT, &crc.to_be_bytes()).buf
    }

    /// The encoded message without FINGERPRINT.
    #[must_use]
    pub fn finish_plain(self) -> Vec<u8> {
        self.buf
    }
}

/// Whether the FINGERPRINT attribute, if present, matches.
#[must_use]
pub fn fingerprint_ok(message: &Message) -> bool {
    let Some(fp) = message
        .attributes
        .iter()
        .find(|a| a.typ == attr::FINGERPRINT)
    else {
        return true;
    };
    let Ok(value) = <[u8; 4]>::try_from(fp.value.as_slice()) else {
        return false;
    };
    let mut covered = message.raw[..fp.offset].to_vec();
    let len = u16::try_from(fp.offset + 8 - HEADER).unwrap_or(u16::MAX);
    covered[2..4].copy_from_slice(&len.to_be_bytes());
    crc32fast::hash(&covered) ^ FINGERPRINT_XOR == u32::from_be_bytes(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let clean: String = text.chars().filter(char::is_ascii_hexdigit).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 5769 §2.1: sample request with short-term authentication.
    #[test]
    fn rfc5769_request_integrity_and_fingerprint() {
        let raw = hex("00 01 00 58 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
             80 22 00 10 53 54 55 4e 20 74 65 73 74 20 63 6c 69 65 6e 74
             00 24 00 04 6e 00 01 ff 80 29 00 08 93 2f f9 b1 51 26 3b 36
             00 06 00 09 65 76 74 6a 3a 68 36 76 59 20 20 20 00 08 00 14
             9a ea a7 0c bf d8 cb 56 78 1e f2 b5 b2 d3 f2 49 c1 b5 71 a2
             80 28 00 04 e5 7a 3b cf");
        let message = Message::parse(&raw).unwrap();
        assert_eq!(
            (message.method, message.class),
            (method::BINDING, Class::Request)
        );
        assert_eq!(message.text(attr::USERNAME), Some("evtj:h6vY"));
        assert!(message.integrity_ok(b"VOkJxbRl1RmTxUk/WvJxBt"));
        assert!(!message.integrity_ok(b"wrong"));
        assert!(fingerprint_ok(&message));
        assert_eq!(message.unknown_required(), Vec::<u16>::new());
    }

    /// RFC 5769 §2.2: sample IPv4 response.
    #[test]
    fn rfc5769_ipv4_response() {
        let raw = hex("01 01 00 3c 21 12 a4 42 b7 e7 a7 01 bc 34 d6 86 fa 87 df ae
             80 22 00 0b 74 65 73 74 20 76 65 63 74 6f 72 20 00 20 00 08
             00 01 a1 47 e1 12 a6 43 00 08 00 14 2b 91 f5 99 fd 9e 90 c3
             8c 74 89 f9 2a f9 ba 53 f0 6b e7 d7 80 28 00 04 c0 7d 4c 96");
        let message = Message::parse(&raw).unwrap();
        assert_eq!(message.class, Class::Success);
        assert_eq!(
            message.xor_address(attr::XOR_MAPPED_ADDRESS),
            Some("192.0.2.1:32853".parse().unwrap())
        );
        assert!(message.integrity_ok(b"VOkJxbRl1RmTxUk/WvJxBt"));
        assert!(fingerprint_ok(&message));
    }

    /// RFC 5769 §2.4: long-term credentials (key = MD5(user:realm:pass)).
    #[test]
    fn rfc5769_long_term_key() {
        let raw = hex("00 01 00 60 21 12 a4 42 78 ad 34 33 c6 ad 72 c0 29 da 41 2e
             00 06 00 12 e3 83 9e e3 83 88 e3 83 aa e3 83 83 e3 82 af e3
             82 b9 00 00 00 15 00 1c 66 2f 2f 34 39 39 6b 39 35 34 64 36
             4f 4c 33 34 6f 4c 39 46 53 54 76 79 36 34 73 41 00 14 00 0b
             65 78 61 6d 70 6c 65 2e 6f 72 67 00 00 08 00 14 f6 70 24 65
             6d d6 4a 3e 02 b8 e0 71 2e 85 c9 a2 8c a8 96 66");
        let message = Message::parse(&raw).unwrap();
        let user = message.text(attr::USERNAME).unwrap();
        let realm = message.text(attr::REALM).unwrap();
        // The password after SASLprep ("TheMatrIX" in RFC 5769).
        let key = long_term_key(user, realm, "TheMatrIX");
        assert!(message.integrity_ok(&key));
    }

    #[test]
    fn builder_round_trips_with_integrity_and_xor_addresses() {
        let tid = [9u8; 12];
        let v6: SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        let v4: SocketAddr = "203.0.113.5:3478".parse().unwrap();
        let raw = Builder::new(method::ALLOCATE, Class::Success, tid)
            .xor_address(attr::XOR_RELAYED_ADDRESS, v6)
            .xor_address(attr::XOR_MAPPED_ADDRESS, v4)
            .u32(attr::LIFETIME, 600)
            .attr(attr::SOFTWARE, b"opngw")
            .integrity(b"key")
            .finish();
        let message = Message::parse(&raw).unwrap();
        assert_eq!(
            (message.method, message.class),
            (method::ALLOCATE, Class::Success)
        );
        assert_eq!(message.xor_address(attr::XOR_RELAYED_ADDRESS), Some(v6));
        assert_eq!(message.xor_address(attr::XOR_MAPPED_ADDRESS), Some(v4));
        assert_eq!(message.u32(attr::LIFETIME), Some(600));
        assert!(message.integrity_ok(b"key"));
        assert!(fingerprint_ok(&message));
        let error = Builder::new(method::REFRESH, Class::Error, tid)
            .error(437, "Allocation Mismatch")
            .finish_plain();
        let message = Message::parse(&error).unwrap();
        assert_eq!(message.class, Class::Error);
        assert_eq!(&message.get(attr::ERROR_CODE).unwrap()[2..4], &[4, 37]);
    }

    #[test]
    fn framing_and_channel_data() {
        assert_eq!(kind(0x00), Kind::Stun);
        assert_eq!(kind(0x40), Kind::ChannelData);
        for b in *b"GPDCOH" {
            // HTTP methods start at 0x41 and are never STUN.
            assert_ne!(kind(b), Kind::Stun);
        }
        let framed = ChannelData::encode(0x4001, b"hello", true);
        assert_eq!(framed.len(), 12);
        assert_eq!(frame_len(&framed), Ok(Some(12)));
        let parsed = ChannelData::parse(&framed).unwrap();
        assert_eq!((parsed.channel, parsed.data), (0x4001, &b"hello"[..]));
        assert_eq!(ChannelData::encode(0x4001, b"hello", false).len(), 9);
        assert_eq!(frame_len(&[0, 1, 0, 8]), Ok(Some(28)));
        assert_eq!(frame_len(&[0, 1]), Ok(None));
        // Bytes from 0x50 on are neither (HTTP methods from P on).
        assert_eq!(frame_len(b"PUT "), Err(Malformed));
        assert!(Message::parse(&[0u8; 19]).is_err());
        let mut bad = Builder::new(method::BINDING, Class::Request, [1; 12]).finish_plain();
        bad[4] = 0;
        assert!(Message::parse(&bad).is_err());
    }
}
