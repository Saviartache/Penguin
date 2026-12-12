//! Выбор источника и привязка полученных профилей к одной подписке.

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use penguin_config::Paths;
use penguin_config::schema::{SubscriptionBatch, SubscriptionSettings};
use penguin_dns::DnsConfig;
use penguin_engine::direct::SystemDialer;
use penguin_engine::outbounds::OutboundPool;
use penguin_subscription::{Device, Options, SubscriptionKey, feed, remote};

use super::{Entry, load_devices, lock_devices, save_devices};

pub(super) fn identify(key: &str) -> Result<String> {
    ensure!(
        key.len() <= penguin_subscription::key::MAX_KEY_BYTES && !key.contains(['\r', '\n']),
        "недопустимый ключ подписки"
    );
    if key.starts_with("https://") {
        return Ok(feed::source_id(key));
    }
    ensure!(key.starts_with("vpn://"), "ожидается vpn:// или https://");
    Ok(parse_key(key)?.id().to_owned())
}

fn parse_key(key: &str) -> Result<SubscriptionKey> {
    SubscriptionKey::parse(key).map_err(|_| anyhow::anyhow!("ожидается ключ Amnezia или HTTPS"))
}

fn register(paths: &Paths, id: &str, key: &str) -> Result<Entry> {
    if key.starts_with("https://") {
        return Ok(Entry::Https {
            url: key.into(),
            client: remote::Client::FOR_NEW,
        });
    }
    let _lock = lock_devices(paths)?;
    let mut store = load_devices(paths)?;
    let device = match store.subscriptions.remove(id) {
        Some(Entry::Amnezia { device, .. }) => device,
        Some(_) => bail!("несовместимый источник"),
        None => Device::generate()?,
    };
    let entry = Entry::Amnezia {
        device,
        key: key.into(),
    };
    // Устройство нужно закрепить до запроса, даже если ответ шлюза потеряется.
    store.subscriptions.insert(id.into(), entry.clone());
    save_devices(paths, &store)?;
    Ok(entry)
}

pub(super) fn add(
    paths: &Paths,
    id: String,
    key: &str,
    settings: SubscriptionSettings,
    options: &Options<'_>,
    dns: &DnsConfig,
) -> Result<SubscriptionBatch> {
    ensure!(settings.valid(), "некорректные настройки подписки");
    let entry = register(paths, &id, key)?;
    let batch = download(id, &entry, settings, options, dns, false)?;
    if matches!(entry, Entry::Https { .. }) {
        let _lock = lock_devices(paths)?;
        let mut store = load_devices(paths)?;
        store.subscriptions.insert(batch.id.clone(), entry);
        save_devices(paths, &store)?;
    }
    Ok(batch)
}

pub(super) fn download(
    id: String,
    entry: &Entry,
    settings: SubscriptionSettings,
    options: &Options<'_>,
    dns: &DnsConfig,
    recovery: bool,
) -> Result<SubscriptionBatch> {
    ensure!(settings.valid(), "некорректные настройки подписки");
    let started = Instant::now();
    let result = fetch(id, entry, settings, options, dns, recovery);
    tracing::info!(
        stage = "subscription",
        elapsed_ms = started.elapsed().as_millis() as u64,
        success = result.is_ok(),
        code = if result.is_ok() { "ok" } else { "fetch" },
        "запрос подписки завершён"
    );
    result
}

fn fetch(
    id: String,
    entry: &Entry,
    mut settings: SubscriptionSettings,
    options: &Options<'_>,
    dns: &DnsConfig,
    recovery: bool,
) -> Result<SubscriptionBatch> {
    let (profiles, partial) = match entry {
        Entry::Amnezia { device, key } => {
            let parsed = parse_key(key)?;
            ensure!(parsed.id() == id, "ключ подписки изменился");
            let result = penguin_subscription::refresh_locations(&parsed, device, options)
                .map_err(|_| anyhow::anyhow!("не удалось получить конфигурацию Amnezia"))?;
            (result.profiles, result.partial)
        }
        Entry::Https { url, client } => {
            ensure!(feed::source_id(url) == id, "источник подписки изменился");
            ensure!(
                !options.connect_event && options.country.is_none(),
                "событие подключения и страна доступны только для Amnezia"
            );
            let device = settings
                .send_hwid
                .then(penguin_platform::subscription_device)
                .transpose()
                .map_err(|_| anyhow::anyhow!("не удалось определить HWID компьютера"))?;
            let resolver = super::dns::resolver(dns, recovery.then_some(id.as_str()));
            let rules_dns = if recovery { None } else { resolver.clone() };
            let response = remote::fetch(
                settings.user_agent.unwrap_or(*client),
                url,
                device.as_ref().map(|device| remote::DeviceInfo {
                    hwid: &device.hwid,
                    model: &device.model,
                    os_version: &device.os_version,
                }),
                settings.hwid_cookie && settings.send_hwid,
                settings.timeout_secs,
                resolver,
            )?;
            let (profiles, json) = feed::parse_with_format(&response.body, &id)?;
            settings.xray_json = json;
            let pool = OutboundPool::new(Arc::new(SystemDialer::bootstrapped(dns)));
            ensure!(
                profiles
                    .iter()
                    .all(|profile| pool.validate(profile).is_ok()),
                "сборка не поддерживает конфигурацию VLESS Reality"
            );
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            // Сторонние базы не получают временный маршрут к поставщику.
            if !recovery || !settings.use_routing {
                response.update_routing(&mut settings, now, rules_dns)?;
            }
            if settings.title.is_empty() {
                settings.title = response.title.unwrap_or_default();
            }
            if settings.provider_interval
                && let Some(hours) = response.interval_hours
            {
                settings.interval_hours = hours;
            }
            (profiles, false)
        }
    };
    settings.updated_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(settings.valid() && !profiles.is_empty(), "ошибка подписки");
    Ok(SubscriptionBatch {
        id,
        partial,
        profiles,
        settings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_amnezia_keys_require_the_vpn_prefix() {
        let raw = penguin_core::base64::encode_url(br#"{"api_config":{"service_protocol":"awg"}}"#);
        let stored = parse_key(&raw).expect("legacy key");
        let id = identify(&format!("vpn://{raw}")).expect("new key");
        assert_eq!(id, stored.id());
        assert!(identify(&raw).is_err());
    }
}
