//! Метаданные подписки. Инструкция маршрутизации применяется отдельно по выбору пользователя.

use std::io::Read;

use flate2::read::{MultiGzDecoder, ZlibDecoder};
use penguin_core::base64;
use ureq::Body;
use ureq::http::{HeaderMap, StatusCode};

use super::RemoteError;
use crate::feed::MAX_BODY_BYTES;

/// Результат одного запроса. Тело содержит секреты подключения.
pub struct Response {
    /// Непроверенная инструкция Happ, не выводится в журнал.
    pub(super) routing: Option<String>,
    /// Список серверов для разбора через [`crate::feed::parse`].
    pub body: Vec<u8>,
    /// Название от поставщика.
    pub title: Option<String>,
    /// Рекомендуемый интервал обновления в часах.
    pub interval_hours: Option<u16>,
}

pub(super) fn read(response: ureq::http::Response<Body>) -> Result<Response, RemoteError> {
    let (parts, mut body) = response.into_parts();
    let headers = &parts.headers;
    check_device(headers)?;
    if parts.status != StatusCode::OK {
        return Err(RemoteError::Status(parts.status.as_u16()));
    }
    if let Some(mime) = text(headers, "content-type").and_then(|v| v.split(';').next())
        && ["text/html", "text/xml", "application/xml"]
            .iter()
            .any(|kind| mime.trim().eq_ignore_ascii_case(kind))
    {
        return Err(RemoteError::Html);
    }
    let interval_hours = metadata(headers, "profile-update-interval")
        .and_then(|value| value.parse().ok())
        .filter(|hours| (1..=168).contains(hours));
    let title = metadata(headers, "profile-title").and_then(title);
    let routing = metadata(headers, "routing").map(str::to_owned);
    let body = read_body(&mut body, text(headers, "content-encoding"), MAX_BODY_BYTES)?;
    let data = body.trim_ascii_start();
    if data.is_empty() {
        return Err(RemoteError::Empty);
    }
    if data.starts_with(b"<") {
        return Err(RemoteError::Html);
    }
    Ok(Response {
        routing,
        body,
        title,
        interval_hours,
    })
}

pub(super) fn geofile(response: ureq::http::Response<Body>) -> Result<Vec<u8>, RemoteError> {
    let (parts, mut body) = response.into_parts();
    if parts.status != StatusCode::OK {
        return Err(RemoteError::Status(parts.status.as_u16()));
    }
    read_body(
        &mut body,
        text(&parts.headers, "content-encoding"),
        crate::geodata::MAX_DAT_BYTES,
    )
}

fn read_body(
    body: &mut Body,
    encoding: Option<&str>,
    limit: usize,
) -> Result<Vec<u8>, RemoteError> {
    // Ограничиваем и сетевой поток, и результат распаковки.
    let input = body.with_config().limit(limit as u64 + 1).reader();
    match encoding {
        Some(v) if v.eq_ignore_ascii_case("gzip") => bounded(MultiGzDecoder::new(input), limit),
        Some(v) if v.eq_ignore_ascii_case("deflate") => bounded(ZlibDecoder::new(input), limit),
        Some(v) if !v.eq_ignore_ascii_case("identity") => Err(RemoteError::Encoding),
        _ => bounded(input, limit),
    }
}

fn bounded(input: impl Read, limit: usize) -> Result<Vec<u8>, RemoteError> {
    let mut bytes = Vec::new();
    input
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| match RemoteError::from(ureq::Error::from(err)) {
            RemoteError::Timeout => RemoteError::BodyTimeout,
            other => other,
        })?;
    if bytes.len() > limit {
        return Err(RemoteError::TooLarge);
    }
    Ok(bytes)
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    std::str::from_utf8(headers.get(name)?.as_bytes())
        .ok()
        .map(str::trim)
}

fn metadata<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    text(headers, name).or_else(|| {
        let key = headers.keys().find(|key| {
            key.as_str()
                .strip_suffix(name)
                .is_some_and(|prefix| prefix.ends_with('-'))
        })?;
        text(headers, key.as_str())
    })
}

fn title(value: &str) -> Option<String> {
    if value.len() > 1024 {
        return None;
    }
    let decoded;
    let name = if let Some(encoded) = value.strip_prefix("base64:") {
        decoded = base64::decode(encoded).ok()?;
        std::str::from_utf8(&decoded).ok()?.trim()
    } else {
        value
    };
    (!name.is_empty() && name.chars().count() <= 128 && !name.contains(char::is_control))
        .then(|| name.to_owned())
}

fn check_device(headers: &HeaderMap) -> Result<(), RemoteError> {
    let set = |name| metadata(headers, name).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    // Remnawave также ставит общий x-hwid-limit при отказе принять HWID.
    if set("x-hwid-not-supported") {
        return Err(RemoteError::DeviceRequired);
    }
    if set("x-hwid-max-devices-reached") || set("x-hwid-limit") {
        return Err(RemoteError::DeviceLimit);
    }
    Ok(())
}
