//! Обмен с GUI. Ключ приходит только через закрытый stdin.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use penguin_config::Paths;
use penguin_config::schema::SubscriptionSettings;
use penguin_dns::DnsConfig;
use penguin_subscription::Options;
use serde::Deserialize;

use super::{Format, Settings, load_devices, lock_devices, save_devices, source};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum Request {
    Add {
        key: String,
        settings: SubscriptionSettings,
        #[serde(default)]
        dns: DnsConfig,
    },
    Update {
        id: String,
        settings: SubscriptionSettings,
        #[serde(default)]
        dns: DnsConfig,
        #[serde(default)]
        recovery: bool,
    },
    Forget {
        id: String,
    },
}

fn read(input: impl Read) -> Result<Request> {
    let limit = penguin_subscription::key::MAX_KEY_BYTES + 4096;
    let mut buf = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "слишком большой запрос");
    serde_json::from_slice(&buf).map_err(|_| anyhow::anyhow!("неверный запрос подписки"))
}

pub(super) fn run(dir: Option<&Path>, format: Format) -> Result<()> {
    ensure!(format == Format::Json, "ожидается --json");
    let paths = Paths::user_or_rooted(dir)?;
    let options = Options::default();
    let batch = match read(std::io::stdin().lock())? {
        Request::Add { key, settings, dns } => source::add(
            &paths,
            source::identify(&key)?,
            &key,
            settings,
            &options,
            &dns,
        )?,
        Request::Update {
            id,
            settings,
            dns,
            recovery,
        } => {
            let devices = load_devices(&paths)?;
            let entry = devices
                .subscriptions
                .get(&id)
                .context("нет ключа подписки")?;
            let recovery = recovery && dir.is_none() && settings.auto_update;
            source::download(id, entry, settings, &options, &dns, recovery)?
        }
        Request::Forget { id } => return forget(&paths, dir, &id),
    };
    serde_json::to_writer(std::io::stdout().lock(), &batch)?;
    Ok(())
}

fn forget(paths: &Paths, dir: Option<&Path>, id: &str) -> Result<()> {
    let _lock = lock_devices(paths)?;
    let config = Settings::open(dir)?.load()?;
    if config.subscriptions.contains_key(id)
        || config
            .profiles
            .iter()
            .any(|p| p.subscription.as_deref() == Some(id))
    {
        bail!("подписка ещё используется");
    }
    let mut store = load_devices(paths)?;
    if store.subscriptions.remove(id).is_some() {
        save_devices(paths, &store)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_https_operations_accept_dns_overrides() {
        for operation in ["add", "update"] {
            let identity = if operation == "add" { "key" } else { "id" };
            let input = serde_json::json!({operation: {
                identity: "example",
                "settings": {},
                "dns": {"fake_ip_range": "198.19.0.0/16", "upstreams": []}
            }});
            let dns = match read(input.to_string().as_bytes()).unwrap() {
                Request::Add { dns, .. } | Request::Update { dns, .. } => dns,
                Request::Forget { .. } => panic!("expected sync"),
            };
            assert_eq!(dns.fake_ip_range, "198.19.0.0/16");
            assert!(dns.upstreams.is_empty());
        }
    }

    #[test]
    fn older_requests_use_default_dns() {
        let input = br#"{"update":{"id":"https-test","settings":{}}}"#;
        let Request::Update { dns, recovery, .. } = read(&input[..]).unwrap() else {
            panic!("expected update");
        };
        assert_eq!(dns, DnsConfig::default());
        assert!(!recovery);
    }

    #[test]
    fn only_a_refresh_can_request_recovery() {
        let update = br#"{"update":{"id":"https-test","settings":{},"recovery":true}}"#;
        assert!(matches!(
            read(&update[..]),
            Ok(Request::Update { recovery: true, .. })
        ));
        let add = br#"{"add":{"key":"https-test","settings":{},"recovery":true}}"#;
        assert!(read(&add[..]).is_err());
    }

    #[test]
    fn malformed_requests_do_not_echo_the_key() {
        let err = read(&br#"{"add":{"key":"private","settings":{"private":0}}}"#[..])
            .err()
            .expect("rejected");
        assert!(!err.to_string().contains("private"));
    }
}
