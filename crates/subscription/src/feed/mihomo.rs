//! Koala Clash получает конфигурацию Mihomo. Импортируем только локальные записи proxies.

use penguin_core::address::{Address, SocketAddress};
use serde::Deserialize;

use super::FeedError::{self, Invalid};
use super::node::Node;
use super::parse::Feed;

#[derive(Deserialize)]
struct Config {
    proxies: Vec<Proxy>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Proxy {
    name: String,
    #[serde(rename = "type")]
    protocol: String,
    server: String,
    port: u16,
    uuid: String,
    network: String,
    flow: String,
    encryption: String,
    tls: bool,
    servername: String,
    client_fingerprint: String,
    reality_opts: Option<Reality>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Reality {
    public_key: String,
    #[serde(default)]
    short_id: String,
}

pub(super) fn has_proxies(text: &str) -> bool {
    text.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, _)| matches!(key.trim(), "proxies" | "'proxies'" | "\"proxies\""))
    })
}

pub(super) fn read(text: &str, feed: &mut Feed<'_>) -> Result<(), FeedError> {
    let options = serde_saphyr::options! {
        with_snippet: false,
        reject_unsupported_tags: true,
        budget: serde_saphyr::budget! {
            max_depth: 32,
            max_documents: 1,
            max_events: 100_000,
            max_recorded_anchor_bytes: 64 * 1024,
            max_aliases: 128,
            max_total_scalar_bytes: super::MAX_BODY_BYTES,
        },
    };
    let config: Config = serde_saphyr::from_str_with_options(text, options).map_err(|_| Invalid)?;
    for proxy in config.proxies {
        let Some(reality) = &proxy.reality_opts else {
            continue;
        };
        if proxy.protocol != "vless" || !proxy.tls || !matches!(proxy.network.as_str(), "" | "tcp")
        {
            continue;
        }
        let host = proxy.server.parse::<Address>().map_err(|_| Invalid)?;
        feed.push(Node {
            label: &proxy.name,
            server: &SocketAddress::new(host, proxy.port),
            uuid: &proxy.uuid,
            flow: &proxy.flow,
            encryption: &proxy.encryption,
            public_key: &reality.public_key,
            short_id: &reality.short_id,
            server_name: &proxy.servername,
            fingerprint: &proxy.client_fingerprint,
        })?;
    }
    Ok(())
}
