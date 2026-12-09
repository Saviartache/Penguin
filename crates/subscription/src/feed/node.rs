//! Общая проверка и перевод параметров VLESS в схему Penguin.

use penguin_config::schema::outbound::RawOutbound;
use penguin_core::address::{Address, SocketAddress};
use penguin_core::base64;
use penguin_core::uuid::Uuid;
use serde_json::json;

use super::FeedError;

pub(super) struct Node<'a> {
    pub label: &'a str,
    pub server: &'a SocketAddress,
    pub uuid: &'a str,
    pub flow: &'a str,
    pub encryption: &'a str,
    pub public_key: &'a str,
    pub short_id: &'a str,
    pub server_name: &'a str,
    pub fingerprint: &'a str,
}

impl Node<'_> {
    pub(super) fn outbound(&self) -> Result<RawOutbound, FeedError> {
        let uuid = self.uuid.parse::<Uuid>().map_err(|_| FeedError::Invalid)?;
        if uuid.is_nil() || self.server.port == 0 {
            return Err(FeedError::Invalid);
        }
        if let Address::Domain(host) = &self.server.host
            && !valid_domain(host)
        {
            return Err(FeedError::Invalid);
        }
        if !matches!(self.flow, "" | "xtls-rprx-vision") || !matches!(self.encryption, "" | "none")
        {
            return Err(FeedError::Unsupported);
        }

        let mut params = json!({
            "server": self.server.to_wire(),
            "uuid": uuid,
            "transport": "tcp",
            "security": "reality",
            "reality": self.reality()?,
        });
        if !self.flow.is_empty() {
            params["flow"] = json!(self.flow);
        }
        Ok(RawOutbound::new("vless", params))
    }

    fn reality(&self) -> Result<serde_json::Value, FeedError> {
        if !valid_domain(self.server_name)
            || !matches!(self.server_name.parse::<Address>(), Ok(Address::Domain(_)))
            || self.public_key.len() > 44
            || self.short_id.len() > 16
            || !self.short_id.len().is_multiple_of(2)
            || !self.short_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(FeedError::Invalid);
        }
        let key =
            base64::decode_exact(self.public_key, 32, "Reality").map_err(|_| FeedError::Invalid)?;
        let fingerprint = self.fingerprint.to_ascii_lowercase();
        let fingerprint = match fingerprint.as_str() {
            "" => "chrome",
            browser @ ("chrome" | "firefox" | "safari") => browser,
            _ => return Err(FeedError::Unsupported),
        };
        Ok(json!({
            "public_key": base64::encode_url(&key),
            "short_id": self.short_id,
            "server_name": self.server_name,
            "fingerprint": fingerprint,
        }))
    }
}

fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
