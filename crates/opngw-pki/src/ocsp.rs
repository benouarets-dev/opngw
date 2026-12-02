//! OCSP responder (RFC 6960): request parsing and signed responses.
//!
//! The issuing CA signs the responses itself (no delegated responder certificate), so clients need
//! nothing beyond the CA they already trust. Only the subset of DER that OCSP needs is implemented
//! here; requests are size-limited by the caller and parsed without recursion.

use rcgen::{
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PublicKeyData, SigningKey,
};
use ring::digest;
use time::{Duration, OffsetDateTime};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{Authority, PkiError};

/// Upper bound of certificate IDs answered per request.
pub const MAX_IDS: usize = 32;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const ENUMERATED: u8 = 0x0a;
const BIT_STRING: u8 = 0x03;
const GENERALIZED_TIME: u8 = 0x18;

// DER contents of the object identifiers in use.
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_OCSP_NONCE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];

/// Status of an `OCSPResponse` that carries no signed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorStatus {
    /// The request could not be parsed.
    MalformedRequest = 1,
    /// The responder failed internally.
    InternalError = 2,
    /// The responder cannot answer right now (e.g. the CA key is offline).
    TryLater = 3,
    /// The responder is not authoritative for the CA.
    Unauthorized = 6,
}

/// Unsigned error response.
#[must_use]
pub fn error_response(status: ErrorStatus) -> Vec<u8> {
    tlv(SEQUENCE, &tlv(ENUMERATED, &[status as u8]))
}

/// Hash algorithm of a certificate ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn from_oid(oid: &[u8]) -> Option<Self> {
        match oid {
            OID_SHA1 => Some(Self::Sha1),
            OID_SHA256 => Some(Self::Sha256),
            OID_SHA384 => Some(Self::Sha384),
            OID_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        };
        digest::digest(alg, data).as_ref().to_vec()
    }
}

/// One certificate asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertId {
    /// `CertID` as sent (echoed verbatim in the response).
    raw: Vec<u8>,
    /// `None` if the hash algorithm is not supported (answered with `unknown`).
    hash: Option<HashAlg>,
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    /// Serial number (hex, without leading zero bytes, padded to the 16 bytes this CA issues).
    pub serial: String,
}

/// A parsed OCSP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Certificates asked about (at most [`MAX_IDS`]).
    pub ids: Vec<CertId>,
    /// Nonce extension value (echoed in the response).
    nonce: Option<Vec<u8>>,
}

/// Answer for one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    /// Issued by this CA and not revoked.
    Good,
    /// Revoked at the given time.
    Revoked(OffsetDateTime),
    /// Not issued by this CA (or unknown serial).
    Unknown,
}

/// Parses a DER `OCSPRequest`. Request signatures are ignored (RFC 6960 makes them optional).
///
/// # Errors
///
/// Returns an error if the request is not valid DER of the expected shape.
pub fn parse_request(der: &[u8]) -> Result<Request, PkiError> {
    let bad = || PkiError::Invalid("malformed OCSP request".into());
    let (request, rest) = expect(der, SEQUENCE).ok_or_else(bad)?;
    if !rest.is_empty() {
        return Err(bad());
    }
    let (tbs, _signature) = expect(request, SEQUENCE).ok_or_else(bad)?;
    let mut body = tbs;
    // version [0] and requestorName [1] are optional.
    for tag in [0xa0, 0xa1] {
        if let Some((_, rest)) = expect(body, tag) {
            body = rest;
        }
    }
    let (list, rest) = expect(body, SEQUENCE).ok_or_else(bad)?;
    let mut nonce = None;
    if let Some((extensions, _)) = expect(rest, 0xa2) {
        nonce = find_extension(extensions, OID_OCSP_NONCE);
    }
    let mut ids = Vec::new();
    let mut items = list;
    while !items.is_empty() {
        if ids.len() == MAX_IDS {
            return Err(PkiError::Invalid(format!(
                "at most {MAX_IDS} certificates per OCSP request"
            )));
        }
        let (item, rest) = expect(items, SEQUENCE).ok_or_else(bad)?;
        items = rest;
        let (cert_id, raw_len) = {
            let (content, after) = expect(item, SEQUENCE).ok_or_else(bad)?;
            (content, item.len() - after.len())
        };
        let (algorithm, rest) = expect(cert_id, SEQUENCE).ok_or_else(bad)?;
        let (oid, _params) = expect(algorithm, OID).ok_or_else(bad)?;
        let (name_hash, rest) = expect(rest, OCTET_STRING).ok_or_else(bad)?;
        let (key_hash, rest) = expect(rest, OCTET_STRING).ok_or_else(bad)?;
        let (serial, rest) = expect(rest, INTEGER).ok_or_else(bad)?;
        if !rest.is_empty() || serial.is_empty() || serial.len() > 20 {
            return Err(bad());
        }
        ids.push(CertId {
            raw: item[..raw_len].to_vec(),
            hash: HashAlg::from_oid(oid),
            issuer_name_hash: name_hash.to_vec(),
            issuer_key_hash: key_hash.to_vec(),
            serial: serial_hex(serial),
        });
    }
    if ids.is_empty() {
        return Err(bad());
    }
    Ok(Request { ids, nonce })
}

/// Hex form used by the store: leading zero bytes removed, then padded to 16 bytes.
fn serial_hex(serial: &[u8]) -> String {
    let trimmed: Vec<u8> = serial.iter().copied().skip_while(|b| *b == 0).collect();
    let mut bytes = vec![0u8; 16usize.saturating_sub(trimmed.len())];
    bytes.extend(trimmed);
    crate::hex(&bytes)
}

/// Value of the extension with the given OID in an `Extensions` sequence.
fn find_extension(extensions: &[u8], wanted: &[u8]) -> Option<Vec<u8>> {
    let (mut list, _) = expect(extensions, SEQUENCE)?;
    while !list.is_empty() {
        let (extension, rest) = expect(list, SEQUENCE)?;
        list = rest;
        let (oid, mut rest) = expect(extension, OID)?;
        if let Some((_, after)) = expect(rest, 0x01) {
            rest = after; // critical BOOLEAN
        }
        let (value, _) = expect(rest, OCTET_STRING)?;
        if oid == wanted {
            return Some(value.to_vec());
        }
    }
    None
}

impl Authority {
    /// Whether a certificate ID names this CA as issuer.
    #[must_use]
    pub fn issued(&self, id: &CertId) -> bool {
        let Some(hash) = id.hash else { return false };
        let Ok((_, cert)) = X509Certificate::from_der(&self.cert) else {
            return false;
        };
        hash.digest(cert.subject().as_raw()) == id.issuer_name_hash
            && hash.digest(&cert.public_key().subject_public_key.data) == id.issuer_key_hash
    }

    /// Signs a `successful` OCSP response with one answer per certificate ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the CA key type has no OCSP signature algorithm here or signing fails.
    pub fn ocsp_response(
        &self,
        request: &Request,
        answers: &[CertStatus],
        valid_hours: i64,
    ) -> Result<Vec<u8>, PkiError> {
        let signature_oid = match self.key.algorithm() {
            a if a == &PKCS_ECDSA_P256_SHA256 => OID_ECDSA_SHA256,
            a if a == &PKCS_ECDSA_P384_SHA384 => OID_ECDSA_SHA384,
            a if a == &PKCS_ED25519 => OID_ED25519,
            _ => return Err(PkiError::Invalid("unsupported CA key for OCSP".into())),
        };
        let now = OffsetDateTime::now_utc();
        let this_update = generalized_time(now);
        let next_update = generalized_time(now + Duration::hours(valid_hours));
        let mut responses = Vec::new();
        for (id, answer) in request.ids.iter().zip(answers) {
            let status = match answer {
                CertStatus::Good => vec![0x80, 0x00],
                CertStatus::Revoked(at) => tlv(0xa1, &generalized_time(*at)),
                CertStatus::Unknown => vec![0x82, 0x00],
            };
            responses.extend(tlv(
                SEQUENCE,
                &[
                    id.raw.as_slice(),
                    &status,
                    &this_update,
                    &tlv(0xa0, &next_update),
                ]
                .concat(),
            ));
        }
        let key_hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, self.key.der_bytes());
        let mut data = [
            tlv(0xa2, &tlv(OCTET_STRING, key_hash.as_ref())),
            this_update.clone(),
            tlv(SEQUENCE, &responses),
        ]
        .concat();
        if let Some(nonce) = &request.nonce {
            let extension = tlv(
                SEQUENCE,
                &[tlv(OID, OID_OCSP_NONCE), tlv(OCTET_STRING, nonce)].concat(),
            );
            data.extend(tlv(0xa1, &tlv(SEQUENCE, &extension)));
        }
        let tbs = tlv(SEQUENCE, &data);
        let signature = self.key.sign(&tbs)?;
        let basic = tlv(
            SEQUENCE,
            &[
                tbs,
                tlv(SEQUENCE, &tlv(OID, signature_oid)),
                tlv(BIT_STRING, &[&[0u8][..], &signature].concat()),
            ]
            .concat(),
        );
        let bytes = tlv(
            SEQUENCE,
            &[tlv(OID, OID_OCSP_BASIC), tlv(OCTET_STRING, &basic)].concat(),
        );
        Ok(tlv(
            SEQUENCE,
            &[tlv(ENUMERATED, &[0]), tlv(0xa0, &bytes)].concat(),
        ))
    }
}

/// `GeneralizedTime` in the `YYYYMMDDHHMMSSZ` form DER requires.
fn generalized_time(at: OffsetDateTime) -> Vec<u8> {
    let at = at.to_offset(time::UtcOffset::UTC);
    let text = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    tlv(GENERALIZED_TIME, text.as_bytes())
}

/// Encodes one DER element.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or_default());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or_default());
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// Reads one DER element with the given tag: `(content, rest)`.
fn expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, input) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, mut input) = input.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || input.len() < count {
            return None;
        }
        let (bytes, rest) = input.split_at(count);
        input = rest;
        let len = bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
        // DER: long form only when needed, minimal length bytes.
        if len < 0x80 || bytes[0] == 0 {
            return None;
        }
        len
    };
    (input.len() >= len).then(|| input.split_at(len))
}

/// Authority information access extension pointing at an OCSP responder.
pub(crate) fn aia_extension(url: &str) -> rcgen::CustomExtension {
    const ID_AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    let access = tlv(
        SEQUENCE,
        &[tlv(OID, ID_AD_OCSP), tlv(0x86, url.as_bytes())].concat(),
    );
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], tlv(SEQUENCE, &access))
}

/// Builds a request (SHA-256 certificate IDs) for serials of an issuer.
///
/// # Errors
///
/// Returns an error if the issuer certificate cannot be parsed or a serial is not hex.
pub fn request_for(
    issuer_der: &[u8],
    serials_hex: &[&str],
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, PkiError> {
    let (_, cert) = X509Certificate::from_der(issuer_der)
        .map_err(|_| PkiError::Invalid("cannot parse the issuer certificate".into()))?;
    let name_hash = HashAlg::Sha256.digest(cert.subject().as_raw());
    let key_hash = HashAlg::Sha256.digest(&cert.public_key().subject_public_key.data);
    let mut list = Vec::new();
    for serial in serials_hex {
        let mut bytes = crate::parse_hex(serial)?;
        if bytes.first().is_some_and(|b| *b >= 0x80) {
            bytes.insert(0, 0);
        }
        let cert_id = tlv(
            SEQUENCE,
            &[
                tlv(SEQUENCE, &[tlv(OID, OID_SHA256), vec![0x05, 0x00]].concat()),
                tlv(OCTET_STRING, &name_hash),
                tlv(OCTET_STRING, &key_hash),
                tlv(INTEGER, &bytes),
            ]
            .concat(),
        );
        list.extend(tlv(SEQUENCE, &cert_id));
    }
    let mut tbs = tlv(SEQUENCE, &list);
    if let Some(nonce) = nonce {
        let extension = tlv(
            SEQUENCE,
            &[
                tlv(OID, OID_OCSP_NONCE),
                tlv(OCTET_STRING, &tlv(OCTET_STRING, nonce)),
            ]
            .concat(),
        );
        tbs.extend(tlv(0xa2, &tlv(SEQUENCE, &extension)));
    }
    Ok(tlv(SEQUENCE, &tlv(SEQUENCE, &tbs)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::generate;
    use crate::{KeyAlgorithm, Profile, Revocation};

    fn ca(algorithm: KeyAlgorithm) -> Authority {
        let root = Authority::new_root("root", algorithm, 365).unwrap();
        root.new_intermediate("tenant", algorithm, 90).unwrap()
    }

    #[test]
    fn answers_good_revoked_and_unknown_with_a_valid_signature() {
        for algorithm in [
            KeyAlgorithm::EcdsaP256,
            KeyAlgorithm::EcdsaP384,
            KeyAlgorithm::Ed25519,
        ] {
            let tenant = ca(algorithm);
            let good = tenant
                .issue(
                    &generate(Profile::Server, "a", &["a.example"]),
                    &Revocation::default(),
                )
                .unwrap();
            let revoked = tenant
                .issue(
                    &generate(Profile::Server, "b", &["b.example"]),
                    &Revocation::default(),
                )
                .unwrap();
            let der = request_for(
                &tenant.cert,
                &[&good.serial, &revoked.serial, "0123"],
                Some(b"nonce-1234"),
            )
            .unwrap();
            let request = parse_request(&der).unwrap();
            assert_eq!(request.ids.len(), 3);
            assert!(request.ids.iter().all(|id| tenant.issued(id)));
            assert_eq!(request.ids[0].serial, good.serial);
            let at = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
            let response = tenant
                .ocsp_response(
                    &request,
                    &[
                        CertStatus::Good,
                        CertStatus::Revoked(at),
                        CertStatus::Unknown,
                    ],
                    4,
                )
                .unwrap();

            // OCSPResponse → successful, basic response
            let (outer, _) = expect(&response, SEQUENCE).unwrap();
            let (status, rest) = expect(outer, ENUMERATED).unwrap();
            assert_eq!(status, [0]);
            let (bytes, _) = expect(rest, 0xa0).unwrap();
            let (bytes, _) = expect(bytes, SEQUENCE).unwrap();
            let (oid, rest) = expect(bytes, OID).unwrap();
            assert_eq!(oid, OID_OCSP_BASIC);
            let (basic, _) = expect(rest, OCTET_STRING).unwrap();
            let (basic, _) = expect(basic, SEQUENCE).unwrap();
            let tbs_len = basic.len() - expect(basic, SEQUENCE).unwrap().1.len();
            let (tbs_der, rest) = basic.split_at(tbs_len);
            let (_, rest) = expect(rest, SEQUENCE).unwrap();
            let (signature, _) = expect(rest, BIT_STRING).unwrap();
            let verify = match algorithm {
                KeyAlgorithm::EcdsaP256 => {
                    &ring::signature::ECDSA_P256_SHA256_ASN1
                        as &dyn ring::signature::VerificationAlgorithm
                }
                KeyAlgorithm::EcdsaP384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
                KeyAlgorithm::Ed25519 => &ring::signature::ED25519,
            };
            ring::signature::UnparsedPublicKey::new(verify, tenant.key.der_bytes())
                .verify(tbs_der, &signature[1..])
                .unwrap();
            let text = String::from_utf8_lossy(tbs_der);
            assert!(text.contains("nonce-1234"));
            assert!(text.contains("20231114221320Z"));
        }
    }

    #[test]
    fn rejects_malformed_and_foreign_requests() {
        assert!(parse_request(b"").is_err());
        assert!(parse_request(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_request(&tlv(SEQUENCE, &tlv(SEQUENCE, &tlv(SEQUENCE, &[])))).is_err());
        let serials: Vec<String> = (0..=MAX_IDS).map(|i| format!("{i:02x}")).collect();
        let refs: Vec<&str> = serials.iter().map(String::as_str).collect();
        let tenant = ca(KeyAlgorithm::EcdsaP256);
        assert!(parse_request(&request_for(&tenant.cert, &refs, None).unwrap()).is_err());
        let other = ca(KeyAlgorithm::EcdsaP256);
        let request = parse_request(&request_for(&other.cert, &["01"], None).unwrap()).unwrap();
        assert!(!tenant.issued(&request.ids[0]));
        assert_eq!(request.ids[0].serial, "00000000000000000000000000000001");
        assert_eq!(
            error_response(ErrorStatus::Unauthorized),
            [0x30, 0x03, 0x0a, 0x01, 0x06]
        );
    }
}
