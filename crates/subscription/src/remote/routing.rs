//! Инструкция Happ определяет действия. Файлы GeoSite/GeoIP содержат лишь наборы.

use std::sync::Arc;
use std::time::Instant;

use penguin_config::schema::{SubscriptionRouting, SubscriptionSettings};
use penguin_core::base64;

use super::resolver::PublicResolver;
use super::{RemoteError, Response, TunnelDns, client};
use crate::geodata::GeoError;

mod profile;
mod rules;

#[cfg(test)]
mod tests;

const WEEK: u64 = 7 * 24 * 60 * 60;
const MAX_INSTRUCTION: usize = 64 * 1024;

/// Ошибки маршрутизации без содержимого подписки и адресов баз.
#[derive(Debug, thiserror::Error)]
pub enum RoutingError {
    /// Включён импорт, но источник не передал инструкцию.
    #[error("провайдер не передал правила Happ")]
    Missing,
    /// Не удалось безопасно интерпретировать все условия.
    #[error("неподдерживаемые или повреждённые правила Happ")]
    Invalid,
    /// Файл не загружен. Снимок не заменяется частично.
    #[error("не удалось загрузить {0} — {reason}", reason = download_reason(.1))]
    Download(&'static str, #[source] RemoteError),
    /// Неверный файл или отсутствующая категория.
    #[error(transparent)]
    Geo(#[from] GeoError),
    /// Превышены ограничения на сжатые данные.
    #[error("правила подписки превышают допустимый размер")]
    Limit,
}

fn download_reason(error: &RemoteError) -> String {
    match error {
        RemoteError::Status(status) => format!("HTTP {status}"),
        RemoteError::Url => "требуется публичная HTTPS-ссылка на базу".into(),
        RemoteError::BodyTimeout => "истекло время загрузки базы".into(),
        RemoteError::TooLarge => "размер базы превышает 32 МиБ".into(),
        RemoteError::Encoding => "неподдерживаемое сжатие базы".into(),
        _ => error.to_string(),
    }
}

impl Response {
    /// Обновляет только явно разрешённые правила после успешного разбора серверов.
    pub fn update_routing(
        &self,
        settings: &mut SubscriptionSettings,
        now: u64,
        dns: Option<Arc<dyn TunnelDns>>,
    ) -> Result<(), RoutingError> {
        if !settings.use_routing {
            settings.routing = None;
            return Ok(());
        }
        let started = Instant::now();
        let result = self.refresh(settings.routing.as_ref(), now, |url| {
            client::geofile(url, PublicResolver(dns.clone()))
        });
        tracing::info!(
            stage = "subscription_routing",
            elapsed_ms = started.elapsed().as_millis() as u64,
            success = result.is_ok(),
            code = result.as_ref().err().map_or("ok", RoutingError::code),
            "обработка правил подписки"
        );
        settings.routing = result?;
        Ok(())
    }

    fn refresh(
        &self,
        previous: Option<&SubscriptionRouting>,
        now: u64,
        load: impl FnMut(&str) -> Result<Vec<u8>, RemoteError>,
    ) -> Result<Option<SubscriptionRouting>, RoutingError> {
        let link = self
            .routing
            .as_deref()
            .map(std::borrow::Cow::Borrowed)
            .or_else(|| body_link(&self.body))
            .ok_or(RoutingError::Missing)?;
        if link == "happ://routing/off" {
            return Ok(None);
        }
        let raw = link
            .strip_prefix("happ://routing/onadd/")
            .or_else(|| link.strip_prefix("happ://routing/add/"))
            .filter(|s| s.len() <= MAX_INSTRUCTION)
            .ok_or(RoutingError::Invalid)?;
        let json = base64::decode(raw).map_err(|_| RoutingError::Invalid)?;
        let fingerprint = format!("{:032x}", crate::feed::hash(raw));
        if let Some(old) = previous
            && old.fingerprint == fingerprint
            && now
                .checked_sub(old.updated_at)
                .is_some_and(|age| age < WEEK)
        {
            return Ok(Some(old.clone()));
        }
        let profile = profile::Profile::parse(&json)?;
        let mut routes = SubscriptionRouting {
            strategy: profile.domain_strategy,
            global_proxy: profile.global_proxy,
            rules: rules::build(&profile, load)?,
            fingerprint,
            updated_at: now,
        };
        if !routes.valid() {
            return Err(RoutingError::Limit);
        }
        if let Some(old) = previous {
            for rule in &mut routes.rules {
                if let Some(saved) = old
                    .rules
                    .iter()
                    .find(|r| r.name == rule.name && r.action == rule.action)
                {
                    rule.enabled = saved.enabled;
                }
            }
        }
        Ok(Some(routes))
    }
}

impl RoutingError {
    fn code(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::Download(..) => "download",
            Self::Geo(_) => "geodata",
            Self::Limit => "limit",
        }
    }
}

fn body_link(body: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    let text = std::str::from_utf8(body).ok()?.trim();
    let find = |s: &str| s.trim().starts_with("happ://routing/");
    if text.contains(':') {
        return text.lines().find(|s| find(s)).map(|s| s.trim().into());
    }
    let compact: String = text.split_ascii_whitespace().collect();
    let bytes = base64::decode(&compact).ok()?;
    let link = std::str::from_utf8(&bytes)
        .ok()?
        .lines()
        .find(|s| find(s))?;
    Some(link.trim().to_owned().into())
}
