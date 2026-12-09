//! Формат заголовков Remnawave и совместимый с Happ режим Cookie.

use std::net::IpAddr;

use ureq::http::{HeaderValue, Request, Uri};

use super::{RemoteError, resolver};

// Провайдеры выбирают Xray JSON по префиксу User-Agent.
const USER_AGENT: &str = concat!("Happ/compatible Penguin/", env!("CARGO_PKG_VERSION"));

pub(super) fn build(
    url: &str,
    hwid: Option<&str>,
    cookie: bool,
) -> Result<Request<()>, RemoteError> {
    let mut request = Request::get(https(url)?)
        .header("User-Agent", USER_AGENT)
        .header("Accept", "application/json, text/plain;q=0.9, */*;q=0.1")
        .header("Accept-Encoding", "identity");
    if let Some(id) = hwid {
        let name = if cookie { "Cookie" } else { "x-hwid" };
        request = request
            .header(name, device_id(id)?)
            .header("x-device-os", device_os())
            .header("x-device-model", std::env::consts::ARCH);
    }
    request.body(()).map_err(|_| RemoteError::Url)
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
