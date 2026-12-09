//! Обновление подписки Amnezia: окно просит об этом себя-как-CLI.
//!
//! Сеть к шлюзу идёт мимо окна (`AGENTS.md` §1.7): `penguin subscription
//! refresh --key-stdin --json` делает запрос и печатает профили, а окно их
//! вливает в настройки через демона.

use penguin_config::schema::profile::Profile;

/// Обновляет подписку по ключу `vpn://…` (окно выбора серверов).
pub(crate) async fn refresh(mut key: String) -> Result<Vec<Profile>, String> {
    if key.contains(['\n', '\r']) {
        return Err("ключ подписки должен занимать одну строку".to_owned());
    }
    key.push('\n');
    let args = ["subscription", "refresh", "--key-stdin", "--json"];
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let output = crate::self_exec::with_input(&exe, &args, key.as_bytes()).await?;
    parse(&output)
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
    serde_json::from_slice(output).map_err(|err| format!("ответ подписки не разобран: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn multiline_key_is_rejected_before_launch() {
        assert!(refresh("first\nsecond".to_owned()).await.is_err());
    }
}
