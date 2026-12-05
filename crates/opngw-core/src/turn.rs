//! TURN relay on edges (ADR-0154): the edge's `[turn]` configuration, the snapshot section and the
//! time-limited credentials both the control plane (issuing) and the edges (checking) compute.
//!
//! A credential follows the TURN REST scheme: `username = "<expiry>:<key uid>:<random>"`,
//! `credential = base64(HMAC-SHA1(key secret, username))`, where the key secret is
//! `HMAC-SHA256(master, "opngw-turn-key:" + uid)` and the master is the installation's TURN secret.

use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::net::Network;

/// Longest time a credential may be valid (48 hours, as Cloudflare).
pub const MAX_TTL_SECONDS: u64 = 172_800;
/// Validity when the request names none (24 hours, as Cloudflare).
pub const DEFAULT_TTL_SECONDS: u64 = 86_400;

/// The TURN section of a routing snapshot. Left out while no key exists, so older nodes accept
/// snapshots without it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnSnapshot {
    /// REALM of the long-term credential mechanism.
    pub realm: String,
    /// Id of the installation's TURN master, fetched over the sync API like introspection
    /// secrets (only by edges).
    pub secret_id: String,
    /// Keys whose credentials are accepted.
    pub keys: Vec<TurnKey>,
    /// Usernames revoked before they expire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<TurnRevoked>,
    /// Media addresses (`ip:port`) of media nodes (ADR-0155) that relays may reach although they
    /// are private.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_peers: Vec<String>,
}

/// One TURN key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnKey {
    pub uid: String,
    pub tenant: String,
}

/// A revoked username, kept until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnRevoked {
    pub username: String,
    /// Unix seconds.
    pub expires: i64,
}

/// `[turn]` of an edge: STUN and TURN listeners and the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnServerConfig {
    /// STUN/TURN over UDP; empty turns it off.
    #[serde(default = "default_port")]
    pub udp: String,
    /// STUN/TURN over TCP; empty turns it off.
    #[serde(default = "default_port")]
    pub tcp: String,
    /// TURN over TLS on its own port (e.g. `[::]:5349`) with the listener certificates.
    #[serde(default)]
    pub tls: Option<String>,
    /// TURN over TLS on the HTTPS listener, told apart from HTTP by the first byte.
    #[serde(default = "yes")]
    pub on_https: bool,
    /// Address announced as the relayed address (the edge's public address); defaults to the
    /// address the relay sockets are bound to, which must then be specific.
    #[serde(default)]
    pub relay_address: Option<IpAddr>,
    /// Address the relay sockets bind to (default: unspecified of `relay_address`'s family).
    #[serde(default)]
    pub relay_bind: Option<IpAddr>,
    /// First and last relay port.
    #[serde(default = "default_relay_ports")]
    pub relay_ports: (u16, u16),
    /// Private networks relays may reach (loopback, private, link-local and similar addresses are
    /// refused otherwise).
    #[serde(default)]
    pub allowed_peers: Vec<Network>,
    /// Allocations per key on this edge.
    #[serde(default = "default_per_key")]
    pub max_allocations_per_key: usize,
    /// Allocations on this edge.
    #[serde(default = "default_total")]
    pub max_allocations: usize,
}

fn default_port() -> String {
    "[::]:3478".to_owned()
}
const fn yes() -> bool {
    true
}
const fn default_relay_ports() -> (u16, u16) {
    (49152, 65535)
}
const fn default_per_key() -> usize {
    1000
}
const fn default_total() -> usize {
    10_000
}

impl Default for TurnServerConfig {
    fn default() -> Self {
        Self {
            udp: default_port(),
            tcp: default_port(),
            tls: None,
            on_https: true,
            relay_address: None,
            relay_bind: None,
            relay_ports: default_relay_ports(),
            allowed_peers: Vec::new(),
            max_allocations_per_key: default_per_key(),
            max_allocations: default_total(),
        }
    }
}

impl TurnServerConfig {
    /// Checks the relay settings.
    ///
    /// # Errors
    ///
    /// Describes the first invalid setting.
    pub fn validate(&self) -> Result<(), String> {
        let (first, last) = self.relay_ports;
        if first == 0 || first > last {
            return Err(format!("turn.relay_ports: invalid range {first}-{last}"));
        }
        let announced = self.relay_address.or(self.relay_bind);
        match announced {
            None => Err("turn.relay_address is required (the edge's public address)".to_owned()),
            Some(ip) if ip.is_unspecified() => {
                Err("turn.relay_address must not be unspecified".to_owned())
            }
            Some(_) if self.max_allocations == 0 || self.max_allocations_per_key == 0 => {
                Err("turn: allocation limits must be positive".to_owned())
            }
            Some(_) => Ok(()),
        }
    }
}

/// The secret of one key, derived from the installation's master.
#[must_use]
pub fn key_secret(master: &[u8], uid: &str) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, master);
    hmac::sign(&key, format!("opngw-turn-key:{uid}").as_bytes())
        .as_ref()
        .to_vec()
}

/// The password of a username under a key secret.
#[must_use]
pub fn credential(key_secret: &[u8], username: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key_secret);
    STANDARD.encode(hmac::sign(&key, username.as_bytes()).as_ref())
}

/// A username for a key, valid until `expires` (Unix seconds); `nonce` makes it unique.
#[must_use]
pub fn username(expires: i64, uid: &str, nonce: &str) -> String {
    format!("{expires}:{uid}:{nonce}")
}

/// Expiry and key uid of a username, if it has the issued form.
#[must_use]
pub fn parse_username(username: &str) -> Option<(i64, &str)> {
    let mut parts = username.splitn(3, ':');
    let expires = parts.next()?.parse::<i64>().ok()?;
    let uid = parts.next()?;
    let nonce = parts.next()?;
    (!uid.is_empty() && !nonce.is_empty() && !nonce.contains(':')).then_some((expires, uid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_round_trip_and_differ_per_key() {
        let master = [7u8; 32];
        let a = key_secret(&master, "k1");
        let b = key_secret(&master, "k2");
        assert_ne!(a, b);
        let user = username(1_900_000_000, "k1", "AbCdEf12");
        assert_eq!(parse_username(&user), Some((1_900_000_000, "k1")));
        assert_eq!(credential(&a, &user), credential(&a, &user));
        assert_ne!(credential(&a, &user), credential(&b, &user));
        // 20 bytes of HMAC-SHA1 in base64.
        assert_eq!(credential(&a, &user).len(), 28);
        for bad in ["", "x:k1:n", "1:k1", "1::n", "1:k1:", "1:k1:a:b"] {
            assert_eq!(parse_username(bad), None, "{bad}");
        }
    }

    #[test]
    fn config_defaults_and_validation() {
        let config: TurnServerConfig = toml::from_str("relay_address = \"203.0.113.7\"").unwrap();
        assert_eq!(config.udp, "[::]:3478");
        assert!(config.on_https && config.tls.is_none());
        assert_eq!(config.relay_ports, (49152, 65535));
        assert!(config.validate().is_ok());
        assert!(TurnServerConfig::default().validate().is_err());
        let config: TurnServerConfig =
            toml::from_str("relay_address = \"0.0.0.0\"\nrelay_ports = [10, 5]").unwrap();
        assert!(config.validate().is_err());
    }
}
