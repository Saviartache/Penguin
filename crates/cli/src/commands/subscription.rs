//! Подписки Amnezia. Устройство сохраняется перед первым запросом к шлюзу.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use penguin_config::schema::profile::Profile;
use penguin_config::{Paths, RootConfig};
use penguin_subscription::{Device, Options, SubscriptionKey};
use serde::{Deserialize, Serialize};

use crate::args::SubscriptionCommand;
use crate::output::{Format, emit, ok, table};
use crate::settings::Settings;

/// Заведённая подписка: устройство и ключ, чтобы обновляться без повторной вставки.
#[derive(Serialize, Deserialize)]
struct Entry {
    device: Device,
    key: String,
}

/// Файл-спутник: подписки по идентификатору.
#[derive(Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    subscriptions: BTreeMap<String, Entry>,
}

/// Строка списка подписок/заведённых профилей.
#[derive(Clone, Copy, Serialize)]
struct Row<'a> {
    subscription: &'a str,
    profile: &'a str,
    name: &'a str,
}

impl<'a> From<&'a Profile> for Row<'a> {
    fn from(profile: &'a Profile) -> Self {
        Self {
            subscription: profile.subscription.as_deref().unwrap_or_default(),
            profile: profile.id.as_str(),
            name: &profile.name,
        }
    }
}

/// В режиме JSON окно само сохраняет полученные профили через IPC.
pub fn run(command: &SubscriptionCommand, config_dir: Option<&Path>, format: Format) -> Result<()> {
    match command {
        SubscriptionCommand::Refresh {
            key_stdin,
            id,
            connect_event,
            dev,
            endpoint,
            country,
        } => {
            let options = Options {
                connect_event: *connect_event,
                gateway_public_key: if *dev {
                    penguin_subscription::GATEWAY_PUBLIC_KEY_DEV
                } else {
                    penguin_subscription::GATEWAY_PUBLIC_KEY_PROD
                },
                endpoint: endpoint
                    .as_deref()
                    .unwrap_or(penguin_subscription::GATEWAY_ENDPOINT),
                country: country.as_deref(),
            };
            let key = key_stdin
                .then(|| read_key(std::io::stdin().lock()))
                .transpose()?;
            refresh(config_dir, key.as_deref(), id.as_deref(), &options, format)
        }
        SubscriptionCommand::List => list(config_dir, format),
        SubscriptionCommand::Remove { id } => remove(config_dir, id, format),
    }
}

fn read_key(input: impl Read) -> Result<String> {
    let mut raw = String::new();
    input
        .take(penguin_subscription::key::MAX_KEY_BYTES as u64 + 3)
        .read_to_string(&mut raw)
        .context("чтение ключа подписки")?;
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    }
    if raw.is_empty()
        || raw.len() > penguin_subscription::key::MAX_KEY_BYTES
        || raw.contains(['\n', '\r'])
    {
        bail!("ожидается одна строка с ключом подписки");
    }
    Ok(raw)
}

fn lock_devices(paths: &Paths) -> Result<std::fs::File> {
    paths.ensure_dirs()?;
    penguin_config::lock_private(&paths.subscriptions_file().with_extension("lock"))
        .context("файл подписок занят или недоступен")
}

/// Читает файл-спутник; нет файла — пустой набор.
fn load_devices(paths: &Paths) -> Result<Store> {
    let path = paths.subscriptions_file();
    match penguin_config::open_regular(&path) {
        Ok(file) => serde_json::from_reader(std::io::BufReader::new(file))
            .map_err(|_| anyhow::anyhow!("не удалось прочитать список подписок")),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Store::default()),
        Err(err) => Err(err).with_context(|| format!("не прочитать {}", path.display())),
    }
}

/// Пишет файл-спутник (создаёт каталог при нужде).
fn save_devices(paths: &Paths, devices: &Store) -> Result<()> {
    let path = paths.subscriptions_file();
    let json = serde_json::to_vec(devices).context("сборка JSON подписок")?;
    penguin_config::write_private(&path, &json).context("не удалось сохранить подписки")
}

fn refresh(
    config_dir: Option<&Path>,
    key: Option<&str>,
    only: Option<&str>,
    options: &Options<'_>,
    format: Format,
) -> Result<()> {
    let paths = Paths::user_or_rooted(config_dir)?;
    let lock = key.map(|_| lock_devices(&paths)).transpose()?;
    let mut devices = load_devices(&paths)?;

    // Что обновлять: новый ключ, одна заведённая по `--id`, либо все заведённые.
    let targets = match key {
        Some(raw) => {
            let parsed = SubscriptionKey::parse(raw).context("ключ подписки")?;
            let id = parsed.id().to_owned();
            match devices.subscriptions.get_mut(&id) {
                Some(entry) => entry.key = raw.to_owned(),
                None => {
                    let device = Device::generate().context("генерация устройства")?;
                    devices.subscriptions.insert(
                        id.clone(),
                        Entry {
                            device,
                            key: raw.to_owned(),
                        },
                    );
                }
            }
            // Сохраняем устройство до сети, чтобы повтор не занял ещё один слот.
            save_devices(&paths, &devices)?;
            vec![id]
        }
        None => {
            let wanted: Vec<_> = devices
                .subscriptions
                .keys()
                .filter(|id| only.is_none_or(|want| want == id.as_str()))
                .cloned()
                .collect();
            if wanted.is_empty() {
                match only {
                    Some(id) => bail!("подписки `{id}` нет"),
                    None => bail!("нет подписок, передайте ключ через --key-stdin"),
                }
            }
            wanted
        }
    };

    drop(lock);
    let mut added = Vec::new();
    tracing::info!(count = targets.len(), "обновление подписок");

    for id in targets {
        let entry = devices
            .subscriptions
            .get(&id)
            .context("нет устройства подписки")?;
        let parsed = SubscriptionKey::parse(&entry.key).context("ключ подписки")?;
        let profiles = penguin_subscription::refresh(&parsed, &entry.device, options)
            .with_context(|| format!("обновление подписки {id}"))?;
        added.extend(profiles);
    }

    // В режиме JSON окно сохраняет профили через IPC.
    if format == Format::Text {
        let store = Settings::open(config_dir)?;
        let mut config = store.load().context("чтение настроек")?;
        let table = render_added(&added);
        config.merge_subscription(added, options.country.is_some());
        store.save(config).context("запись настроек")?;
        println!("{table}");
    } else {
        emit(format, &added, |profiles| render_added(profiles));
    }
    Ok(())
}

/// Таблица заведённых профилей либо строка «пусто».
fn render_added(profiles: &[Profile]) -> String {
    render_rows(profiles.iter().map(Row::from), "Серверов не пришло.")
}

fn list(config_dir: Option<&Path>, format: Format) -> Result<()> {
    let devices = load_devices(&Paths::user_or_rooted(config_dir)?)?;
    let config = Settings::open(config_dir)?
        .load()
        .context("чтение настроек")?;

    let rows = listed_profiles(&config, &devices);
    emit(format, &rows, |rows| {
        render_rows(rows.iter().copied(), "Подписок нет")
    });
    Ok(())
}

fn listed_profiles<'a>(config: &'a RootConfig, devices: &Store) -> Vec<Row<'a>> {
    let mut rows: Vec<_> = config
        .profiles
        .iter()
        .filter(|profile| {
            profile
                .subscription
                .as_ref()
                .is_some_and(|id| devices.subscriptions.contains_key(id))
        })
        .map(Row::from)
        .collect();
    rows.sort_by_key(|row| row.subscription);
    rows
}

fn remove(config_dir: Option<&Path>, id: &str, format: Format) -> Result<()> {
    let paths = Paths::user_or_rooted(config_dir)?;
    let _lock = lock_devices(&paths)?;
    let mut devices = load_devices(&paths)?;
    let had_device = devices.subscriptions.remove(id).is_some();

    let store = Settings::open(config_dir)?;
    let mut config = store.load().context("чтение настроек")?;
    let before = config.profiles.len();
    drop_managed(&mut config, id);
    let removed = before - config.profiles.len();

    if !had_device && removed == 0 {
        bail!("подписки `{id}` нет");
    }

    store.save(config).context("запись настроек")?;
    save_devices(&paths, &devices)?;
    tracing::info!(profiles = removed, "подписка удалена");

    emit(format, &removed, |count| {
        ok(format!("Убрана подписка {id}: профилей удалено {count}"))
    });
    Ok(())
}

/// Убирает профили подписки; активный на удалённом — снимается.
fn drop_managed(config: &mut RootConfig, id: &str) {
    config
        .profiles
        .retain(|profile| profile.subscription.as_deref() != Some(id));
    config.clear_missing_selection();
}

fn render_rows<'a>(rows: impl Iterator<Item = Row<'a>>, empty: &str) -> String {
    let table_rows: Vec<_> = rows
        .map(|row| vec![row.subscription.into(), row.profile.into(), row.name.into()])
        .collect();
    if table_rows.is_empty() {
        return empty.to_owned();
    }
    table(&["подписка", "профиль", "имя"], &table_rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use penguin_config::schema::outbound::RawOutbound;
    use serde_json::json;

    fn managed(id: &str, sub: &str) -> Profile {
        let mut profile = Profile::new(id, id, RawOutbound::new("wireguard", json!({})));
        profile.subscription = Some(sub.to_owned());
        profile
    }

    #[test]
    fn listing_keeps_device_order_and_omits_secrets_and_unknown_devices() {
        let mut devices = Store::default();
        for id in ["b", "a"] {
            devices.subscriptions.insert(
                id.into(),
                Entry {
                    device: Device::generate().expect("устройство"),
                    key: "vpn://secret".into(),
                },
            );
        }
        let mut config = RootConfig::default();
        config.profiles.extend([
            managed("b-nl", "b"),
            managed("x-de", "unknown"),
            managed("a-us", "a"),
            managed("a-fr", "a"),
        ]);
        let rows = listed_profiles(&config, &devices);
        assert_eq!(
            rows.iter().map(|row| row.profile).collect::<Vec<_>>(),
            ["a-us", "a-fr", "b-nl"]
        );
        let output = serde_json::to_string(&rows).expect("json");
        assert!(!output.contains("secret"));
        assert!(!output.contains("outbound"));
    }

    #[test]
    fn refresh_replaces_only_its_own_profiles() {
        let mut config = RootConfig::default();
        config.profiles.push(managed("a-nl", "amnezia-1"));
        config.profiles.push(managed("a-de", "amnezia-1"));
        config.profiles.push(managed("b-nl", "amnezia-2"));
        config.profiles.push(Profile::new(
            "home",
            "home",
            RawOutbound::new("hysteria2", json!({})),
        ));

        config.merge_subscription(vec![managed("a-us", "amnezia-1")], false);

        let ids: Vec<&str> = config.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["b-nl", "home", "a-us"]);
    }

    #[test]
    fn stdin_key_is_one_bounded_line() {
        assert_eq!(read_key(&b"vpn://a\r\n"[..]).expect("key"), "vpn://a");
        assert!(read_key(&b"\n"[..]).is_err());
        assert!(read_key(&b"first\nsecond"[..]).is_err());
        assert!(read_key(&vec![b'a'; penguin_subscription::key::MAX_KEY_BYTES + 1][..]).is_err());
    }

    #[test]
    fn removing_a_subscription_clears_a_dangling_active_choice() {
        let mut config = RootConfig::default();
        config.profiles.push(managed("a-nl", "amnezia-1"));
        config.active_profile = Some(penguin_core::id::ProfileId::new("a-nl"));

        drop_managed(&mut config, "amnezia-1");

        assert!(config.profiles.is_empty());
        assert!(config.active_profile.is_none());
    }

    #[test]
    fn removing_a_subscription_keeps_an_unrelated_active_choice() {
        let mut config = RootConfig::default();
        config.profiles.push(managed("a-nl", "amnezia-1"));
        config.profiles.push(Profile::new(
            "home",
            "home",
            RawOutbound::new("hysteria2", json!({})),
        ));
        config.active_profile = Some(penguin_core::id::ProfileId::new("home"));

        drop_managed(&mut config, "amnezia-1");

        assert_eq!(
            config.active_profile.as_ref().map(|p| p.as_str()),
            Some("home")
        );
    }

    #[test]
    fn a_store_round_trips_through_json() {
        let mut store = Store::default();
        store.subscriptions.insert(
            "amnezia-1".to_owned(),
            Entry {
                device: Device::generate().expect("устройство"),
                key: "vpn://x".to_owned(),
            },
        );
        let json = serde_json::to_vec(&store).expect("json");
        let back: Store = serde_json::from_slice(&json).expect("разбор");
        assert!(back.subscriptions.contains_key("amnezia-1"));
    }
}
