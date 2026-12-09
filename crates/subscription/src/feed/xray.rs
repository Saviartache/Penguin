//! Xray-core: infra/conf/vless.go, transport_internet.go и transport_security.go.
//! Берём только настройки выхода, без чужих правил, DNS и входящих портов.

use penguin_core::address::{Address, SocketAddress};
use serde_json::Value;

use super::FeedError::{self, Invalid, Unsupported};
use super::node::Node;
use super::parse::Feed;

pub(super) fn read(text: &str, feed: &mut Feed<'_>) -> Result<(), FeedError> {
    let root: Value = serde_json::from_str(text).map_err(|_| Invalid)?;
    for config in list(root.get("configs").unwrap_or(&root)) {
        let label = field(config, "remarks")?;
        if let Some(outbounds) = config.get("outbounds") {
            for outbound in outbounds.as_array().ok_or(Invalid)? {
                read_outbound(outbound, label, feed)?;
            }
        } else {
            read_outbound(config, label, feed)?;
        }
    }
    Ok(())
}

fn read_outbound(outbound: &Value, label: &str, feed: &mut Feed<'_>) -> Result<(), FeedError> {
    let stream = &outbound["streamSettings"];
    if field(outbound, "protocol")? != "vless"
        || field(stream, "security")? != "reality"
        || !matches!(field(stream, "network")?, "" | "tcp" | "raw")
    {
        return Ok(());
    }
    let reality = &stream["realitySettings"];
    if !field(reality, "mldsa65Verify")?.is_empty() {
        return Err(Unsupported);
    }
    for key in ["tcpSettings", "rawSettings"] {
        if !matches!(field(&stream[key]["header"], "type")?, "" | "none") {
            return Err(Unsupported);
        }
    }

    let label = if label.is_empty() {
        field(outbound, "tag")?
    } else {
        label
    };
    let settings = &outbound["settings"];
    // В ранних версиях адрес и параметры пользователя лежат в vnext[].users[],
    // в новых — непосредственно в settings.
    let servers = settings.get("vnext").unwrap_or(settings);
    if list(servers).is_empty() {
        return Err(Invalid);
    }
    for server in list(servers) {
        read_server(server, reality, label, feed)?;
    }
    Ok(())
}

fn read_server(
    server: &Value,
    reality: &Value,
    label: &str,
    feed: &mut Feed<'_>,
) -> Result<(), FeedError> {
    let host = field(server, "address")?
        .parse::<Address>()
        .map_err(|_| Invalid)?;
    let port = match &server["port"] {
        Value::String(value) => value.parse::<u16>().map_err(|_| Invalid)?,
        value => u16::try_from(value.as_u64().ok_or(Invalid)?).map_err(|_| Invalid)?,
    };
    let public_key = match field(reality, "password")? {
        "" => field(reality, "publicKey")?,
        key => key,
    };
    let users = list(server.get("users").unwrap_or(server));
    if users.is_empty() {
        return Err(Invalid);
    }
    let address = SocketAddress::new(host, port);
    for user in users {
        feed.push(Node {
            label,
            server: &address,
            uuid: field(user, "id")?,
            flow: field(user, "flow")?,
            encryption: field(user, "encryption")?,
            public_key,
            short_id: field(reality, "shortId")?,
            server_name: field(reality, "serverName")?,
            fingerprint: field(reality, "fingerprint")?,
        })?;
    }
    Ok(())
}

fn list(value: &Value) -> &[Value] {
    match value {
        Value::Array(values) => values,
        _ => std::slice::from_ref(value),
    }
}

fn field<'a>(object: &'a Value, key: &str) -> Result<&'a str, FeedError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(value)) if value.len() <= 512 => Ok(value.trim()),
        _ => Err(Invalid),
    }
}
