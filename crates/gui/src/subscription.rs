//! Сеть и хранилище ключей принадлежат CLI. Секреты передаются через stdin.

use std::time::Duration;

use penguin_config::schema::dns::DnsConfig;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::{SubscriptionBatch, SubscriptionSettings};
use serde_json::json;

use crate::forms::subscription::Source;

pub(crate) fn refresh(
    id: Option<String>,
    key: String,
    settings: SubscriptionSettings,
    dns: &DnsConfig,
    recovery: bool,
) -> impl Future<Output = Result<Box<SubscriptionBatch>, String>> + use<> {
    let request = sync_request(id, key, settings, dns, recovery);
    async move {
        let (request, deadline) = request?;
        let output = exchange(request, deadline).await?;
        serde_json::from_slice(&output).map_err(|_| crate::i18n::s().subscription_failed.into())
    }
}

fn sync_request(
    id: Option<String>,
    key: String,
    settings: SubscriptionSettings,
    dns: &DnsConfig,
    recovery: bool,
) -> Result<(serde_json::Value, u64), String> {
    let source = Source::detect(id.as_deref(), &key);
    let (operation, mut body) = match id {
        Some(id) => ("update", json!({"id": id, "settings": settings})),
        None if key.is_empty() || key.contains(['\n', '\r']) || key.len() > 1024 * 1024 => {
            return Err(crate::i18n::s().subscription_invalid.into());
        }
        None => ("add", json!({"key": key, "settings": settings})),
    };
    let deadline = match source {
        Source::Https => {
            body["dns"] = json!({"fake_ip_range": dns.fake_ip_range, "upstreams": dns.upstreams});
            if recovery && operation == "update" {
                body["recovery"] = json!(true);
            }
            // Две базы по 30 секунд и запас на запуск процесса и сборку условий.
            u64::from(settings.timeout_secs) + if settings.use_routing { 70 } else { 10 }
        }
        Source::Amnezia => 300,
    };
    let mut request = json!({});
    request[operation] = body;
    Ok((request, deadline))
}

pub(crate) async fn forget(id: String) -> Result<(), String> {
    exchange(json!({"forget": {"id": id}}), 20)
        .await
        .map(|_| ())
}

async fn exchange(request: serde_json::Value, seconds: u64) -> Result<Vec<u8>, String> {
    let exe = std::env::current_exe().map_err(|_| crate::i18n::s().subscription_failed)?;
    let input = serde_json::to_vec(&request).map_err(|_| crate::i18n::s().subscription_invalid)?;
    let args = ["subscription", "sync", "--json"];
    let child = crate::self_exec::with_input(&exe, &args, &input);
    tokio::time::timeout(Duration::from_secs(seconds), child)
        .await
        .map_err(|_| crate::i18n::s().subscription_timeout.to_owned())?
}

/// Обновляет локацию активного профиля перед подключением (событие подключения).
///
/// `country` — страна активного сервера: обновляется только она, а не все 50+
/// локаций подписки.
pub(crate) async fn refresh_subscription(
    id: String,
    country: Option<String>,
) -> Result<Vec<Profile>, String> {
    let mut args = vec![
        "subscription".to_owned(),
        "refresh".to_owned(),
        "--id".to_owned(),
        id,
        "--connect-event".to_owned(),
        "--json".to_owned(),
    ];
    if let Some(country) = country.filter(|code| !code.is_empty()) {
        args.push("--country".to_owned());
        args.push(country);
    }
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = crate::self_exec::child(&exe, &borrowed)
        .output()
        .await
        .map_err(|err| err.to_string())?;
    parse(&crate::self_exec::stdout(output)?)
}

fn parse(output: &[u8]) -> Result<Vec<Profile>, String> {
    serde_json::from_slice(output).map_err(|_| crate::i18n::s().subscription_failed.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_enabled_https_routing_extends_the_deadline() {
        for (id, routing, deadline) in [
            ("https-test", false, 30),
            ("https-test", true, 90),
            ("amnezia-test", false, 300),
        ] {
            let settings = SubscriptionSettings {
                use_routing: routing,
                timeout_secs: 20,
                ..Default::default()
            };
            let (request, seconds) = sync_request(
                Some(id.into()),
                String::new(),
                settings,
                &DnsConfig::default(),
                false,
            )
            .unwrap();
            assert_eq!(seconds, deadline);
            assert_eq!(request["update"]["settings"]["use_routing"], routing);
        }
    }

    #[tokio::test]
    async fn multiline_key_is_rejected_before_launch() {
        let result = refresh(
            None,
            "first\nsecond".to_owned(),
            Default::default(),
            &DnsConfig::default(),
            false,
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn only_https_forwards_the_fake_ip_range_and_upstreams() {
        let dns = DnsConfig {
            fake_ip_range: "198.19.0.0/16".into(),
            ..Default::default()
        };
        for (operation, id, key, https) in [
            ("add", None, "https://sub.example/key", true),
            ("update", Some("https-test"), "", true),
            ("add", None, "vpn://key", false),
            ("update", Some("amnezia-test"), "", false),
        ] {
            let (request, _) = sync_request(
                id.map(str::to_owned),
                key.into(),
                Default::default(),
                &dns,
                true,
            )
            .unwrap();
            assert_eq!(
                request[operation].get("recovery").is_some(),
                https && operation == "update"
            );
            let sent = request[operation].get("dns");
            if https {
                let expected =
                    json!({"fake_ip_range": dns.fake_ip_range, "upstreams": dns.upstreams});
                assert_eq!(sent, Some(&expected));
            } else {
                assert!(sent.is_none());
            }
        }
    }
}
