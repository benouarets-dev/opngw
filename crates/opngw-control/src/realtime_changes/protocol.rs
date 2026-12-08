//! Phoenix channels as `@supabase/realtime-js` speaks them (ADR-0170 §1): the two JSON
//! serializers (`vsn=1.0.0`: objects, `vsn=2.0.0`: arrays; binary frames are not spoken) and
//! the frames the server sends. What a frame means is [`super::socket`]'s business.

use serde_json::{Value, json};

/// The serializer a client asked for with `vsn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vsn {
    /// `1.0.0`: `{join_ref, ref, topic, event, payload}`.
    V1,
    /// `2.0.0`: `[join_ref, ref, topic, event, payload]`.
    V2,
}

impl Vsn {
    /// `vsn` of the URL; none is `1.0.0`, as Phoenix and realtime-js before 2.11 assume.
    ///
    /// # Errors
    ///
    /// Another version.
    pub fn parse(vsn: Option<&str>) -> Result<Self, String> {
        match vsn {
            None | Some("1.0.0") => Ok(Self::V1),
            Some("2.0.0") => Ok(Self::V2),
            Some(other) => Err(format!(
                "unsupported vsn {other:?}: 1.0.0 or 2.0.0 (JSON frames)"
            )),
        }
    }

    /// A frame of the client.
    ///
    /// # Errors
    ///
    /// Not a frame of this serializer.
    pub fn decode(self, text: &str) -> Result<Frame, String> {
        let value: Value =
            serde_json::from_str(text).map_err(|e| format!("not a JSON frame: {e}"))?;
        let (join_ref, reference, topic, event, payload) = match (self, value) {
            (Self::V1, Value::Object(mut o)) => (
                o.remove("join_ref").unwrap_or_default(),
                o.remove("ref").unwrap_or_default(),
                o.remove("topic").unwrap_or_default(),
                o.remove("event").unwrap_or_default(),
                o.remove("payload").unwrap_or_default(),
            ),
            (Self::V2, Value::Array(items)) if items.len() == 5 => {
                let mut items = items.into_iter();
                let mut next = || items.next().unwrap_or_default();
                (next(), next(), next(), next(), next())
            }
            (Self::V1, _) => return Err("vsn 1.0.0 frames are JSON objects".into()),
            (Self::V2, _) => return Err("vsn 2.0.0 frames are JSON arrays of five".into()),
        };
        let (Value::String(topic), Value::String(event)) = (topic, event) else {
            return Err("a frame needs a topic and an event".into());
        };
        Ok(Frame {
            join_ref: reference_of(join_ref),
            reference: reference_of(reference),
            topic,
            event,
            payload,
        })
    }

    /// A frame for the client.
    #[must_use]
    pub fn encode(self, frame: &Frame) -> String {
        match self {
            Self::V1 => json!({
                "join_ref": frame.join_ref,
                "ref": frame.reference,
                "topic": frame.topic,
                "event": frame.event,
                "payload": frame.payload,
            }),
            Self::V2 => json!([
                frame.join_ref,
                frame.reference,
                frame.topic,
                frame.event,
                frame.payload
            ]),
        }
        .to_string()
    }
}

/// Phoenix's refs are strings; numbers are taken as their text.
fn reference_of(value: Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// One Phoenix message.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub join_ref: Option<String>,
    pub reference: Option<String>,
    pub topic: String,
    pub event: String,
    pub payload: Value,
}

impl Frame {
    /// `phx_reply {status, response}` to the client's frame `to`.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // called with json! literals
    pub fn reply(to: &Self, ok: bool, response: Value) -> Self {
        Self {
            join_ref: to.join_ref.clone(),
            reference: to.reference.clone(),
            topic: to.topic.clone(),
            event: "phx_reply".into(),
            payload: json!({ "status": if ok { "ok" } else { "error" }, "response": response }),
        }
    }

    /// A message the server pushes on a channel (no `ref`).
    #[must_use]
    pub fn push(join_ref: Option<&str>, topic: &str, event: &str, payload: Value) -> Self {
        Self {
            join_ref: join_ref.map(str::to_owned),
            reference: None,
            topic: topic.to_owned(),
            event: event.to_owned(),
            payload,
        }
    }

    /// `system {status, extension, channel, code, message, …details}` (§1 notices).
    #[must_use]
    pub fn system(
        join_ref: Option<&str>,
        topic: &str,
        (ok, code, message): (bool, &str, &str),
        details: &Value,
    ) -> Self {
        let mut payload = json!({
            "status": if ok { "ok" } else { "error" },
            "extension": "postgres_changes",
            "channel": topic.strip_prefix("realtime:").unwrap_or(topic),
            "code": code,
            "message": message,
        });
        if let (Some(out), Some(extra)) = (payload.as_object_mut(), details.as_object()) {
            for (k, v) in extra {
                out.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        Self::push(join_ref, topic, "system", payload)
    }

    /// `phx_close`: the server ended the channel.
    #[must_use]
    pub fn close(join_ref: Option<&str>, topic: &str) -> Self {
        Self::push(join_ref, topic, "phx_close", json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_serializers_round_trip() {
        let frame = Frame {
            join_ref: Some("1".into()),
            reference: Some("2".into()),
            topic: "realtime:room".into(),
            event: "phx_join".into(),
            payload: json!({ "config": {} }),
        };
        for vsn in [Vsn::V1, Vsn::V2] {
            assert_eq!(vsn.decode(&vsn.encode(&frame)), Ok(frame.clone()));
        }
        assert_eq!(
            Vsn::V2.encode(&frame),
            r#"["1","2","realtime:room","phx_join",{"config":{}}]"#
        );
        // Numbers as refs, null join_ref.
        let decoded = Vsn::V1
            .decode(r#"{"topic":"phoenix","event":"heartbeat","payload":{},"ref":7}"#)
            .unwrap();
        assert_eq!(
            (decoded.join_ref, decoded.reference.as_deref()),
            (None, Some("7"))
        );
        assert!(Vsn::V1.decode("[null,null,\"t\",\"e\",{}]").is_err());
        assert!(Vsn::V2.decode(r#"{"topic":"t","event":"e"}"#).is_err());
        assert!(Vsn::V2.decode("[null,null,\"t\",\"e\"]").is_err());
        assert!(Vsn::V1.decode(r#"{"topic":1,"event":"e"}"#).is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(Vsn::parse(None), Ok(Vsn::V1));
        assert_eq!(Vsn::parse(Some("2.0.0")), Ok(Vsn::V2));
        assert!(Vsn::parse(Some("3.0.0")).is_err());
    }

    #[test]
    fn system_notices_keep_their_own_fields() {
        let f = Frame::system(
            Some("1"),
            "realtime:room",
            (true, "refetch", "reload"),
            &json!({ "reason": "truncate", "code": "x" }),
        );
        assert_eq!(f.event, "system");
        assert_eq!(f.payload["channel"], "room");
        assert_eq!(f.payload["reason"], "truncate");
        assert_eq!(f.payload["code"], "refetch", "details do not override");
    }
}
