//! Запасной формат выдачи подписки: ссылки по XTLS/Xray-core#716.

use std::borrow::Cow;
use std::collections::BTreeMap;

use penguin_core::address::SocketAddress;

use super::FeedError::{self, Invalid, Limit, Unsupported};
use super::node::Node;
use super::parse::Feed;

pub(super) fn read(text: &str, feed: &mut Feed<'_>) -> Result<(), FeedError> {
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (scheme, address) = line.split_once("://").ok_or(Invalid)?;
        if scheme.eq_ignore_ascii_case("vless") {
            read_link(address, feed)?;
        }
    }
    Ok(())
}

fn read_link(address: &str, feed: &mut Feed<'_>) -> Result<(), FeedError> {
    if address.len() > 8192 {
        return Err(Limit);
    }
    let (main, fragment) = address.split_once('#').unwrap_or((address, ""));
    let (authority, query) = main.split_once('?').unwrap_or((main, ""));
    let (uuid, server) = authority.split_once('@').ok_or(Invalid)?;
    let mut params = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').ok_or(Invalid)?;
        if params.insert(key, decode(value)?).is_some() {
            return Err(Invalid);
        }
    }
    let get = |key: &str| params.get(key).map_or("", |v| v.as_ref());
    if get("security") != "reality" || !matches!(get("type"), "" | "tcp" | "raw") {
        return Ok(());
    }
    if !matches!(get("headerType"), "" | "none") || !get("pqv").is_empty() {
        return Err(Unsupported);
    }
    let server =
        SocketAddress::parse_or_port(server.trim_end_matches('/'), 443).map_err(|_| Invalid)?;
    let server_name = match params.get("sni") {
        Some(sni) => sni.as_ref(),
        None => server.host.as_domain().ok_or(Invalid)?,
    };
    feed.push(Node {
        label: &decode(fragment)?,
        server: &server,
        uuid: &decode(uuid)?,
        flow: get("flow"),
        encryption: get("encryption"),
        public_key: get("pbk"),
        short_id: get("sid"),
        server_name,
        fingerprint: get("fp"),
    })
}

fn decode(text: &str) -> Result<Cow<'_, str>, FeedError> {
    if !text.contains('%') {
        return Ok(Cow::Borrowed(text));
    }
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = hex(bytes.next())?;
            decoded.push(high << 4 | hex(bytes.next())?);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded)
        .map(Cow::Owned)
        .map_err(|_| Invalid)
}

fn hex(byte: Option<u8>) -> Result<u8, FeedError> {
    char::from(byte.ok_or(Invalid)?)
        .to_digit(16)
        .map(|digit| digit as u8)
        .ok_or(Invalid)
}
