//! TLS client fingerprint (JA4, BSD-3-Clause specification by `FoxIO`) from the raw `ClientHello`.
//! The gateway peeks at the first bytes of a connection before the TLS handshake and passes them
//! here; nothing is consumed. The parser is bounded (at most [`MAX_HELLO`] bytes) and never
//! panics on malformed input (fuzzed).

use std::fmt::Write as _;

use ring::digest::{SHA256, digest};

/// Largest `ClientHello` (spanning records) that is parsed.
pub const MAX_HELLO: usize = 16 * 1024;

/// What the `ClientHello` reveals about the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// JA4 fingerprint, e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`.
    pub ja4: String,
    /// Offers GREASE values (all Chromium-based browsers and Safari do; most libraries do not).
    pub grease: bool,
    /// First ALPN protocol offered (`h2`, `http/1.1`), empty if none.
    pub alpn: String,
}

/// Result of looking at the first bytes of a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peek {
    /// The `ClientHello` is not complete yet; read at least this many bytes in total.
    NeedMore(usize),
    /// Parsed.
    Hello(ClientHello),
    /// Not a TLS `ClientHello` (or larger than [`MAX_HELLO`]).
    Invalid,
}

const fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.data.len() < n {
            return None;
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    fn u16s(data: &'a [u8]) -> impl Iterator<Item = u16> + 'a {
        data.as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_be_bytes(*b))
    }
}

/// Collects the handshake bytes from the TLS records at the start of `buf`.
fn handshake(buf: &[u8]) -> Result<Vec<u8>, Peek> {
    let mut body = Vec::new();
    let mut at = 0;
    loop {
        let Some(header) = buf.get(at..at + 5) else {
            return Err(Peek::NeedMore(at + 5));
        };
        if header[0] != 0x16 || header[1] != 0x03 {
            return Err(Peek::Invalid);
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0 || at + 5 + length > 2 * MAX_HELLO {
            return Err(Peek::Invalid);
        }
        let Some(fragment) = buf.get(at + 5..at + 5 + length) else {
            return Err(Peek::NeedMore(at + 5 + length));
        };
        body.extend_from_slice(fragment);
        at += 5 + length;
        if body.len() >= 4 {
            if body[0] != 0x01 {
                return Err(Peek::Invalid);
            }
            let message =
                usize::from(body[1]) << 16 | usize::from(body[2]) << 8 | usize::from(body[3]);
            if message > MAX_HELLO {
                return Err(Peek::Invalid);
            }
            if body.len() >= 4 + message {
                body.truncate(4 + message);
                return Ok(body);
            }
        }
    }
}

/// Parses the `ClientHello` at the start of a connection.
#[must_use]
pub fn peek(buf: &[u8]) -> Peek {
    match handshake(buf) {
        Ok(body) => parse(&body[4..]).map_or(Peek::Invalid, Peek::Hello),
        Err(peek) => peek,
    }
}

fn hash12(text: &str) -> String {
    if text.is_empty() {
        return "000000000000".to_owned();
    }
    let mut out = String::with_capacity(12);
    for b in digest(&SHA256, text.as_bytes()).as_ref().iter().take(6) {
        // Writing into a String cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_list(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn alpn_code(alpn: &[u8]) -> String {
    match (alpn.first(), alpn.last()) {
        (Some(&first), Some(&last))
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() =>
        {
            format!("{}{}", char::from(first), char::from(last))
        }
        (Some(&first), Some(&last)) => {
            let first = format!("{first:02x}");
            let last = format!("{last:02x}");
            format!("{}{}", &first[..1], &last[1..])
        }
        _ => "00".to_owned(),
    }
}

fn parse(hello: &[u8]) -> Option<ClientHello> {
    let mut r = Reader { data: hello };
    let legacy_version = r.u16()?;
    r.take(32)?; // random
    r.vec8()?; // session id
    let suites = r.vec16()?;
    r.vec8()?; // compression methods
    let mut grease = false;
    let mut ciphers: Vec<u16> = Vec::new();
    for c in Reader::u16s(suites) {
        if is_grease(c) {
            grease = true;
        } else {
            ciphers.push(c);
        }
    }

    let mut extensions: Vec<u16> = Vec::new();
    let mut sni = false;
    let mut alpn: Vec<u8> = Vec::new();
    let mut signature_algorithms: Vec<u16> = Vec::new();
    let mut highest = legacy_version;
    let mut ext = Reader {
        data: if r.data.is_empty() { &[] } else { r.vec16()? },
    };
    while !ext.data.is_empty() {
        let kind = ext.u16()?;
        let data = ext.vec16()?;
        if is_grease(kind) {
            grease = true;
            continue;
        }
        extensions.push(kind);
        let mut d = Reader { data };
        match kind {
            0x0000 => sni = true,
            0x0010 => {
                let mut list = Reader { data: d.vec16()? };
                alpn = list.vec8().unwrap_or_default().to_vec();
            }
            0x000d => {
                signature_algorithms = Reader::u16s(d.vec16()?).collect();
            }
            0x002b => {
                let versions = d.vec8()?;
                if let Some(v) = Reader::u16s(versions).filter(|v| !is_grease(*v)).max() {
                    highest = v;
                }
            }
            _ => {}
        }
    }

    let version = match highest {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let a = format!(
        "t{version}{}{:02}{:02}{}",
        if sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        extensions.len().min(99),
        alpn_code(&alpn)
    );
    let mut sorted_ciphers = ciphers;
    sorted_ciphers.sort_unstable();
    let mut sorted_ext: Vec<u16> = extensions
        .into_iter()
        .filter(|e| *e != 0x0000 && *e != 0x0010)
        .collect();
    sorted_ext.sort_unstable();
    let mut c = hex_list(&sorted_ext);
    if !signature_algorithms.is_empty() {
        c.push('_');
        c.push_str(&hex_list(&signature_algorithms));
    }
    Some(ClientHello {
        ja4: format!("{a}_{}_{}", hash12(&hex_list(&sorted_ciphers)), hash12(&c)),
        grease,
        alpn: String::from_utf8_lossy(&alpn).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn list16(values: &[u16]) -> Vec<u8> {
        let mut out = u16::try_from(values.len() * 2)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        for v in values {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// The example of the JA4 specification (Chrome): 15 ciphers, 16 extensions, h2, GREASE.
    fn chrome_hello() -> Vec<u8> {
        let ciphers = [
            0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let sigs = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let mut sni = vec![0, 14, 0, 0, 11];
        sni.extend_from_slice(b"example.com");
        let mut alpn = vec![0, 12, 2];
        alpn.extend_from_slice(b"h2");
        alpn.push(8);
        alpn.extend_from_slice(b"http/1.1");
        let mut exts = Vec::new();
        for e in [
            ext(0x3a3a, &[]),
            ext(0x0000, &sni),
            ext(0x0017, &[]),
            ext(0xff01, &[0]),
            ext(0x000a, &list16(&[0x1a1a, 0x001d, 0x0017])),
            ext(0x000b, &[1, 0]),
            ext(0x0023, &[]),
            ext(0x0010, &alpn),
            ext(0x0005, &[1, 0, 0, 0, 0]),
            ext(0x000d, &list16(&sigs)),
            ext(0x0012, &[]),
            ext(0x0033, &[0, 0]),
            ext(0x002d, &[1, 1]),
            ext(0x002b, &[6, 0x4a, 0x4a, 0x03, 0x04, 0x03, 0x03]),
            ext(0x001b, &[2, 0, 2]),
            ext(0x4469, &[0, 3, 2, b'h', b'2']),
            ext(0x0015, &[0; 8]),
        ] {
            exts.extend(e);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend(list16(&ciphers));
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        body.extend(exts);
        let mut handshake = vec![0x01, 0];
        handshake.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        handshake.extend(body);
        handshake
    }

    fn records(handshake: &[u8], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in handshake.chunks(size) {
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn computes_the_specification_example() {
        let bytes = records(&chrome_hello(), 16_384);
        let Peek::Hello(hello) = peek(&bytes) else {
            panic!("not parsed");
        };
        assert_eq!(hello.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert!(hello.grease);
        assert_eq!(hello.alpn, "h2");
    }

    #[test]
    fn asks_for_more_bytes_and_spans_records() {
        let bytes = records(&chrome_hello(), 100);
        assert_eq!(peek(&bytes[..3]), Peek::NeedMore(5));
        assert!(matches!(peek(&bytes[..50]), Peek::NeedMore(105)));
        let Peek::Hello(hello) = peek(&bytes) else {
            panic!("records not joined");
        };
        assert!(hello.ja4.starts_with("t13d1516h2_"));
        assert_eq!(peek(b"GET / HTTP/1.1\r\n"), Peek::Invalid);
        assert_eq!(
            peek(&[0x16, 0x03, 0x01, 0, 4, 0x02, 0, 0, 0]),
            Peek::Invalid
        );
    }

    #[test]
    fn minimal_hello_without_extensions() {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend(list16(&[0x1301]));
        body.extend_from_slice(&[1, 0]);
        let mut handshake = vec![0x01, 0];
        handshake.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        handshake.extend(body);
        let Peek::Hello(hello) = peek(&records(&handshake, 1000)) else {
            panic!("not parsed");
        };
        assert!(hello.ja4.starts_with("t12i010000_"), "{}", hello.ja4);
        assert!(hello.ja4.ends_with("_000000000000"));
        assert!(!hello.grease);
        assert_eq!(alpn_code(b"\x01ab\xff"), "0f");
    }
}
