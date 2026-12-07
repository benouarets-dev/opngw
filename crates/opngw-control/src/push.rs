//! Native push of the mobile apps (ADR-0163 §3): APNs directly with the installation's `.p8` key,
//! or the opngw relay. Every push is the same content-free alert; the apps fetch the content.

pub mod apns;
pub mod live;
pub mod relay;

/// The only payload any device receives, whatever happened.
pub const PAYLOAD: &str = r#"{"aps":{"alert":{"title":"opngw","body":"New activity"},"mutable-content":1,"sound":"default","interruption-level":"time-sensitive"},"opngw":{}}"#;

/// What a push service said about a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Accepted.
    Delivered,
    /// The device is gone (unregistered, bad token): forget it.
    Gone,
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_payload_is_content_free_json() {
        let value: serde_json::Value = serde_json::from_str(super::PAYLOAD).unwrap();
        assert_eq!(value["aps"]["alert"]["body"], "New activity");
        assert_eq!(value["aps"]["mutable-content"], 1);
        assert_eq!(value["aps"]["interruption-level"], "time-sensitive");
        assert_eq!(value["opngw"], serde_json::json!({}));
    }
}
