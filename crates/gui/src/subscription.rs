//! Сеть и хранилище ключей принадлежат CLI. Секреты передаются через stdin.

use std::time::Duration;

use penguin_config::schema::profile::Profile;
use penguin_config::schema::{SubscriptionBatch, SubscriptionSettings};
use serde_json::json;

use crate::forms::subscription::Source;

pub(crate) async fn refresh(
    id: Option<String>,
    key: String,
    settings: SubscriptionSettings,
) -> Result<Box<SubscriptionBatch>, String> {
    let deadline = match Source::detect(id.as_deref(), &key) {
        Source::Https => u64::from(settings.timeout_secs) + 10,
        Source::Amnezia => 300,
    };
    let request = match id {
        Some(id) => json!({"update": {"id": id, "settings": settings}}),
        None if key.is_empty() || key.contains(['\n', '\r']) || key.len() > 1024 * 1024 => {
            return Err(crate::i18n::s().subscription_invalid.into());
        }
        None => json!({"add": {"key": key, "settings": settings}}),
    };
    let output = exchange(request, deadline).await?;
    serde_json::from_slice(&output).map_err(|_| crate::i18n::s().subscription_failed.into())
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

    #[tokio::test]
    async fn multiline_key_is_rejected_before_launch() {
        let result = refresh(None, "first\nsecond".to_owned(), Default::default()).await;
        assert!(result.is_err());
    }
}
