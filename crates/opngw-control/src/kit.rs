//! Meetings like `RealtimeKit` (ADR-0156): participant tokens and the rooms of joined
//! participants. Each participant has one SFU session (ADR-0155) on the app's media node; the
//! room relays publishes, subscriptions, chat and departures between them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;

/// What a participant token says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub app: String,
    pub tenant: String,
    pub meeting: String,
    pub participant: String,
    /// The participant's token version; a newer token ends older ones.
    pub version: i64,
    /// Unix seconds.
    pub exp: i64,
}

/// Validity of a participant token.
pub const TOKEN_SECONDS: i64 = 86_400;

fn key(master: &[u8]) -> hmac::Key {
    let derived = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, master),
        b"opngw-realtime-kit",
    );
    hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref())
}

/// A token for `claims`: a JWT signed with HS256 under a key derived from the installation's
/// realtime master.
#[must_use]
pub fn token(master: &[u8], claims: &Claims) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap_or_default());
    let signed = format!("{header}.{body}");
    let mac = hmac::sign(&key(master), signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref()))
}

/// The claims of a valid, unexpired token.
#[must_use]
pub fn verify(master: &[u8], token: &str, now: i64) -> Option<Claims> {
    let (signed, mac) = token.rsplit_once('.')?;
    let mac = URL_SAFE_NO_PAD.decode(mac).ok()?;
    hmac::verify(&key(master), signed.as_bytes(), &mac).ok()?;
    let (_, body) = signed.split_once('.')?;
    let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()?;
    (claims.exp > now).then_some(claims)
}

/// The permissions of a preset (missing ones are false).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // RealtimeKit's permission flags as they are on the wire
pub struct Permissions {
    pub can_produce_audio: bool,
    pub can_produce_video: bool,
    pub can_produce_screenshare: bool,
    pub can_send_chat: bool,
    pub can_kick: bool,
    pub can_record: bool,
    pub can_end_meeting: bool,
    /// `skip` or `wait`.
    pub waiting_room: String,
}

impl Permissions {
    /// Whether a track from `source` (`mic`, `camera`, `screen`) may be published.
    #[must_use]
    pub fn may_publish(&self, source: &str) -> bool {
        match source {
            "mic" => self.can_produce_audio,
            "camera" => self.can_produce_video,
            "screen" => self.can_produce_screenshare,
            _ => false,
        }
    }
}

/// A published track.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Track {
    pub participant: String,
    #[serde(rename = "trackName")]
    pub track_name: String,
    pub kind: String,
    pub source: String,
    #[serde(skip)]
    pub mid: String,
}

/// A joined participant.
#[derive(Debug)]
pub struct Member {
    pub name: String,
    pub preset: String,
    pub permissions: Permissions,
    pub tx: mpsc::Sender<Value>,
    /// The participant's SFU session.
    pub session: Option<String>,
}

/// One meeting's joined participants and tracks.
#[derive(Debug, Default)]
pub struct Room {
    pub members: HashMap<String, Member>,
    pub tracks: Vec<Track>,
}

impl Room {
    /// Sends `message` to everyone but `except`.
    pub fn broadcast(&self, except: &str, message: &Value) {
        for (id, member) in &self.members {
            if id != except {
                let _ = member.tx.try_send(message.clone());
            }
        }
    }

    /// Participants as the `joined` message lists them.
    #[must_use]
    pub fn roster(&self) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .members
            .iter()
            .map(|(id, m)| json!({ "id": id, "name": m.name, "preset": m.preset }))
            .collect();
        out.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        out
    }
}

/// All rooms of this control plane.
#[derive(Debug, Default)]
pub struct Rooms {
    rooms: Mutex<HashMap<String, Room>>,
}

impl Rooms {
    /// Runs `f` on the meeting's room (created on first use).
    pub fn with<T>(&self, meeting: &str, f: impl FnOnce(&mut Room) -> T) -> T {
        let mut rooms = self.rooms.lock().unwrap_or_else(PoisonError::into_inner);
        let room = rooms.entry(meeting.to_owned()).or_default();
        let out = f(room);
        if room.members.is_empty() {
            rooms.remove(meeting);
        }
        out
    }

    /// Number of participants joined to a meeting.
    #[must_use]
    pub fn joined(&self, meeting: &str) -> usize {
        self.rooms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(meeting)
            .map_or(0, |r| r.members.len())
    }
}

/// Shared handle.
pub type SharedRooms = Arc<Rooms>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_verify_and_expire() {
        let claims = Claims {
            app: "a".into(),
            tenant: "t".into(),
            meeting: "m".into(),
            participant: "p".into(),
            version: 1,
            exp: 2_000,
        };
        let t = token(&[1; 32], &claims);
        assert_eq!(t.split('.').count(), 3);
        assert_eq!(verify(&[1; 32], &t, 1_000), Some(claims));
        assert_eq!(verify(&[1; 32], &t, 2_000), None);
        assert_eq!(verify(&[2; 32], &t, 1_000), None);
        let tampered = t.replacen('.', ".x", 1);
        assert_eq!(verify(&[1; 32], &tampered, 1_000), None);
    }

    #[test]
    fn permissions_by_source() {
        let p: Permissions =
            serde_json::from_str(r#"{"can_produce_audio":true,"waiting_room":"skip"}"#).unwrap();
        assert!(p.may_publish("mic") && !p.may_publish("camera") && !p.may_publish("x"));
        let rooms = Rooms::default();
        let (tx, mut rx) = mpsc::channel(4);
        rooms.with("m", |r| {
            r.members.insert(
                "p1".into(),
                Member {
                    name: "A".into(),
                    preset: "host".into(),
                    permissions: p.clone(),
                    tx,
                    session: None,
                },
            );
            r.broadcast("p2", &json!({"type": "chat"}));
        });
        assert_eq!(rooms.joined("m"), 1);
        assert_eq!(rx.try_recv().unwrap()["type"], "chat");
        rooms.with("m", |r| r.members.clear());
        assert_eq!(rooms.joined("m"), 0);
    }
}
