//! Формат заголовков Remnawave и совместимый с Happ режим Cookie.

use std::net::IpAddr;

use ureq::http::{HeaderValue, Request, Uri};

use super::{RemoteError, resolver};

/// По User-Agent поставщик выбирает формат и набор серверов.
#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Client {
    /// Подписки до появления поддержки Mihomo сохраняют прежний запрос Xray.
    #[default]
    Happ,
    /// Заголовки Koala Clash из src/main/config/profile.ts и src/main/utils/userAgent.ts.
    KoalaClash,
}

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

pub(super) fn build(
    client: Client,
    url: &str,
    device: Option<DeviceInfo<'_>>,
    cookie: bool,
) -> Result<Request<()>, RemoteError> {
    let user_agent = match client {
        Client::Happ => concat!("Happ/compatible Penguin/", env!("CARGO_PKG_VERSION")),
        Client::KoalaClash => "koala-clash/1.6.1",
    };
    let mut request = Request::get(https(url)?)
        .header("User-Agent", user_agent)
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
