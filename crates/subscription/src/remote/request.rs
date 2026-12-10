//! Формат заголовков Remnawave и совместимый с Happ режим Cookie.

use std::net::IpAddr;

use ureq::http::{HeaderValue, Request, Uri};

use super::{Client, RemoteError, resolver};

/// Данные устройства для одного запроса, включая его возможный повтор.
#[derive(Clone, Copy)]
pub struct DeviceInfo<'a> {
    /// Стабильный идентификатор устройства.
    pub hwid: &'a str,
    /// Псевдоним компьютера для панели поставщика.
    pub model: &'a str,
    /// Версия системы, если она доступна.
    pub os_version: &'a str,
}

fn user_agent(client: Client) -> &'static str {
    match client {
        Client::SafariIos => {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) \
            AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
        }
        Client::SafariMacos => {
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
            AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15"
        }
        Client::FirefoxWin => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) \
            Gecko/20100101 Firefox/144.0"
        }
        Client::FirefoxLinux => {
            "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) \
            Gecko/20100101 Firefox/144.0"
        }
        Client::ChromeWin => penguin_core::browser::CHROME_USER_AGENT,
        Client::ChromeAndroid => {
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 \
            (KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36"
        }
        Client::Happ => concat!("Happ/compatible Penguin/", env!("CARGO_PKG_VERSION")),
        // Koala Clash: src/main/config/profile.ts и src/main/utils/userAgent.ts.
        Client::KoalaClash => "koala-clash/1.6.1",
        Client::Penguin => concat!("penguin/", env!("CARGO_PKG_VERSION")),
    }
}

pub(super) fn build(
    client: Client,
    url: &str,
    device: Option<DeviceInfo<'_>>,
    cookie: bool,
) -> Result<Request<()>, RemoteError> {
    let mut request = Request::get(https(url)?)
        .header("User-Agent", user_agent(client))
        .header("Accept", "application/json, text/plain, */*")
        .header("Accept-Encoding", "gzip, deflate");
    if let Some(info) = device {
        let name = if cookie { "Cookie" } else { "x-hwid" };
        request = request
            .header(name, device_id(info.hwid)?)
            .header("x-device-os", device_os());
        for (name, value) in [
            ("x-ver-os", info.os_version),
            ("x-device-model", info.model),
        ] {
            if !value.is_empty() {
                let mut value =
                    HeaderValue::from_str(value).map_err(|_| RemoteError::InvalidDevice)?;
                value.set_sensitive(true);
                request = request.header(name, value);
            }
        }
    }
    request.body(()).map_err(|_| RemoteError::Url)
}

pub(super) fn geofile(url: &str) -> Result<Request<()>, RemoteError> {
    Request::get(https(url)?)
        .header("Accept", "application/octet-stream, */*")
        .header("Accept-Encoding", "gzip, deflate")
        .body(())
        .map_err(|_| RemoteError::Url)
}

fn https(url: &str) -> Result<Uri, RemoteError> {
    if url.len() > 8192 || url.contains(['#', '\\']) || url.contains(char::is_whitespace) {
        return Err(RemoteError::Url);
    }
    let uri = url.parse::<Uri>().map_err(|_| RemoteError::Url)?;
    let authority = uri.authority().ok_or(RemoteError::Url)?;
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return Err(RemoteError::Url);
    }
    let host = authority.host();
    if authority.as_str() != host && authority.port_u16().is_none_or(|port| port == 0) {
        return Err(RemoteError::Url);
    }
    let literal = host.trim_matches(['[', ']']).parse::<IpAddr>();
    let allowed = match literal {
        Ok(ip) => resolver::public(ip),
        Err(_) => {
            host.trim_end_matches('.').contains('.')
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        }
    };
    allowed.then_some(uri).ok_or(RemoteError::Url)
}

fn device_id(id: &str) -> Result<HeaderValue, RemoteError> {
    if !(10..=64).contains(&id.len())
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'-'))
    {
        return Err(RemoteError::InvalidDevice);
    }
    let mut value = HeaderValue::from_str(id).map_err(|_| RemoteError::InvalidDevice)?;
    value.set_sensitive(true);
    Ok(value)
}

fn device_os() -> &'static str {
    match std::env::consts::OS {
        "windows" => "Windows",
        "macos" => "macOS",
        "linux" => "Linux",
        other => other,
    }
}
