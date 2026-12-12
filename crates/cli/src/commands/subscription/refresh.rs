//! Терминал. Ошибка одной подписки не препятствует обновлению остальных.

use std::path::Path;

use anyhow::{Context, Result, ensure};
use penguin_config::schema::SubscriptionBatch;
use penguin_config::{Paths, RootConfig};
use penguin_subscription::Options;

use super::{Entry, Format, Row, Settings, load_devices, lock_devices, render_rows, source};

pub(super) fn run(
    dir: Option<&Path>,
    key: Option<&str>,
    only: Option<&str>,
    options: &Options<'_>,
    format: Format,
) -> Result<()> {
    let paths = Paths::user_or_rooted(dir)?;
    let store = Settings::open(dir)?;
    let mut config = if format == Format::Json && only.is_some_and(|id| id.starts_with("amnezia-"))
    {
        RootConfig::default()
    } else {
        store.load()?
    };
    let (batches, failed) = if let Some(key) = key {
        let id = source::identify(key)?;
        let settings = config.subscriptions.remove(&id).unwrap_or_default();
        let batch = source::add(&paths, id, key, settings, options, &config.dns)?;
        (vec![batch], 0)
    } else {
        existing(&paths, &mut config, only, options)?
    };
    if format == Format::Json {
        ensure!(failed == 0, "не обновлено подписок: {failed}");
        let profiles: Vec<_> = batches.into_iter().flat_map(|b| b.profiles).collect();
        serde_json::to_writer(std::io::stdout().lock(), &profiles)?;
        return Ok(());
    }
    let table = render_rows(
        batches
            .iter()
            .flat_map(|b| b.profiles.iter())
            .map(Row::from),
        "Серверов не пришло.",
    );
    persist(&paths, store, batches, options.country.is_some())?;
    println!("{table}");
    ensure!(failed == 0, "не обновлено подписок: {failed}");
    Ok(())
}

fn existing(
    paths: &Paths,
    config: &mut RootConfig,
    only: Option<&str>,
    options: &Options<'_>,
) -> Result<(Vec<SubscriptionBatch>, usize)> {
    let mut batches = Vec::new();
    let mut last_error = None;
    let mut failed = 0;
    for (id, entry) in load_devices(paths)?.subscriptions {
        if only.is_some_and(|wanted| wanted != id) {
            continue;
        }
        // Ссылка без подтверждённых настроек могла остаться после сбоя удаления.
        // Никогда не отправляем HWID по такому адресу с параметрами по умолчанию.
        let settings = match config.subscriptions.remove(&id) {
            Some(settings) => settings,
            None if matches!(entry, Entry::Https { .. }) => continue,
            None => Default::default(),
        };
        match source::download(id, &entry, settings, options, &config.dns, false) {
            Ok(batch) => batches.push(batch),
            Err(error) => {
                failed += 1;
                last_error = Some(error);
            }
        }
    }
    if batches.is_empty() {
        return Err(last_error
            .unwrap_or_else(|| anyhow::anyhow!("нет подписок, передайте ключ через --key-stdin")));
    }
    Ok((batches, failed))
}

fn persist(
    paths: &Paths,
    store: Settings,
    batches: Vec<SubscriptionBatch>,
    country: bool,
) -> Result<()> {
    let _lock = lock_devices(paths)?;
    let sources = load_devices(paths)?;
    let mut config = store.load().context("чтение настроек")?;
    for batch in batches {
        ensure!(
            sources.subscriptions.contains_key(&batch.id),
            "подписка удалена"
        );
        if !country {
            config.refresh_subscription_settings(batch.id, batch.settings);
        }
        config.merge_subscription(batch.profiles, batch.partial);
    }
    store.save(config).context("запись настроек")
}
