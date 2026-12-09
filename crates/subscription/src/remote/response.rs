//! Доверяем только самому списку и подсказкам о названии и расписании.

use penguin_core::base64;
use ureq::Body;
use ureq::http::{HeaderMap, StatusCode};

use super::RemoteError;
use crate::feed::MAX_BODY_BYTES;

/// Результат одного запроса. Тело содержит секреты подключения.
pub struct Response {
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
    let interval_hours = text(headers, "profile-update-interval")
        .and_then(|value| value.parse().ok())
        .filter(|hours| (1..=168).contains(hours));
    let title = text(headers, "profile-title").and_then(title);
    // У ureq достижение самого лимита уже ошибка при следующем чтении EOF.
    let body = body
        .with_config()
        .limit(MAX_BODY_BYTES as u64 + 1)
        .read_to_vec()?;
    if body.len() > MAX_BODY_BYTES {
        return Err(RemoteError::TooLarge);
    }
    Ok(Response {
        body,
        title,
        interval_hours,
    })
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    std::str::from_utf8(headers.get(name)?.as_bytes())
        .ok()
        .map(str::trim)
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
    let set = |name| text(headers, name).is_some_and(|value| value.eq_ignore_ascii_case("true"));
    if set("x-hwid-limit") || set("x-hwid-max-devices-reached") {
        return Err(RemoteError::DeviceLimit);
    }
    if set("x-hwid-not-supported") {
        return Err(RemoteError::DeviceRequired);
    }
    Ok(())
}
