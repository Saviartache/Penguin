//! Профили старой схемы сохраняют имена и ссылки из правил.

use penguin_core::dpi::{DpiSettings, DpiStrategy};
use serde::Deserialize;

use crate::schema::outbound::RawOutbound;
use crate::{ConfigError, ConfigResult, RootConfig};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Legacy {
    desync: LegacyPlan,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LegacyPlan {
    strategy: DpiStrategy,
    split_pos: Vec<String>,
    ttl: u8,
    delay_ms: u16,
    #[serde(rename = "repeats")]
    _repeats: u8,
}

pub(crate) fn upgrade(config: &mut RootConfig, raw: &str) -> ConfigResult<()> {
    let active = config.active().map(|p| p.id.clone());
    let mut selected = None;
    for profile in &mut config.profiles {
        if profile.outbound.protocol != "dpi" {
            continue;
        }
        let legacy = Legacy::deserialize(&profile.outbound.params)
            .map_err(|_| ConfigError::invalid("profiles.outbound", "неверный профиль DPI"))?;
        let plan = legacy.desync;
        let settings = DpiSettings {
            enabled: true,
            direct_only: true,
            strategy: plan.strategy,
            http_case: Default::default(),
            split_pos: plan.split_pos,
            delay_ms: plan.delay_ms,
            ttl: if plan.ttl == 0 {
                DpiSettings::default().ttl
            } else {
                plan.ttl
            },
        };
        settings
            .validate()
            .map_err(|e| ConfigError::invalid("profiles.outbound.desync", e))?;
        if selected.is_none() || active.as_ref() == Some(&profile.id) {
            selected = Some(settings);
        }
        profile.outbound = RawOutbound::new("direct", serde_json::json!({}));
    }
    if let Some(settings) = selected {
        // Явное отключение в смешанном файле сильнее старого профиля.
        let doc = toml::from_str::<toml::Table>(raw)
            .map_err(|_| ConfigError::invalid("network.dpi", "ошибка разбора настроек"))?;
        if doc.get("network").and_then(|v| v.get("dpi")).is_none() {
            config.network.dpi = settings;
        }
        tracing::info!(
            stage = "dpi.migrate",
            success = true,
            "профили DPI перенесены"
        );
    }
    Ok(())
}
