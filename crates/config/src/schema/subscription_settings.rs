//! Настройки и результат синхронизации одной группы.

use serde::{Deserialize, Serialize};

use super::profile::Profile;
use super::routing::TunnelMode;

/// Профиль заголовка User-Agent при запросе HTTPS-подписки.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubscriptionUserAgent {
    /// Safari на iPhone.
    SafariIos,
    /// Safari на macOS.
    SafariMacos,
    /// Firefox на Windows.
    FirefoxWin,
    /// Firefox на Linux.
    FirefoxLinux,
    /// Chrome на Windows.
    ChromeWin,
    /// Chrome на Android.
    ChromeAndroid,
    /// Прежний запрос Xray для записей без поля `client` в хранилище ключей.
    #[default]
    Happ,
    /// Запрос в формате Koala Clash.
    KoalaClash,
    /// Собственное имя и версия Penguin.
    Penguin,
}

impl SubscriptionUserAgent {
    /// Клиент новой HTTPS-группы при отсутствии явного выбора.
    pub const FOR_NEW: Self = Self::KoalaClash;
}

/// Порядок показа внутри одной подписки.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionSort {
    /// Как у поставщика.
    #[default]
    Original,
    /// По возрастанию измеренной задержки.
    Ping,
    /// По имени сервера.
    Name,
}

/// Пользовательская политика одной подписки. Секреты остаются у CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubscriptionSettings {
    /// Отображаемое название группы.
    pub title: String,
    /// Последний полученный список был конфигурацией Xray JSON.
    pub xray_json: bool,
    /// Обновлять в работающем приложении.
    pub auto_update: bool,
    /// Интервал в часах.
    pub interval_hours: u16,
    /// Принимать интервал из заголовка HTTPS-подписки.
    pub provider_interval: bool,
    /// Показать уведомление об обновлении.
    pub notify: bool,
    /// Обновить при запуске независимо от интервала.
    pub update_on_open: bool,
    /// Измерить задержки при запуске.
    pub ping_on_open: bool,
    /// Подключиться к этой группе при запуске.
    pub connect_on_open: bool,
    /// Разрешить сворачивать список.
    pub allow_collapse: bool,
    /// Скрыть адреса и редактирование серверов.
    pub hide_servers: bool,
    /// Порядок серверов.
    pub sort: SubscriptionSort,
    /// Без явного выбора CLI сохраняет прежний User-Agent группы.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<SubscriptionUserAgent>,
    /// Отправлять HWID поставщику HTTPS.
    pub send_hwid: bool,
    /// Использовать Cookie для HWID.
    pub hwid_cookie: bool,
    /// Применять правила поставщика только при выборе сервера этой группы.
    pub use_routing: bool,
    /// Проверять категории подписки до незакреплённых личных правил.
    pub rules_before_manual: bool,
    /// Совместимость с 1.1.18 при строгом разборе настроек. Значение не хранится.
    #[doc(hidden)]
    #[serde(
        rename = "fallback_override",
        skip_serializing,
        deserialize_with = "discard_mode"
    )]
    pub legacy_mode: (),
    /// Последний полностью проверенный набор маршрутов без ссылок на базы.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing: Option<super::SubscriptionRouting>,
    /// Срок запроса HTTPS в секундах.
    pub timeout_secs: u16,
    /// Unix-время последней полной синхронизации.
    pub updated_at: u64,
}

impl Default for SubscriptionSettings {
    fn default() -> Self {
        Self {
            title: String::new(),
            xray_json: false,
            auto_update: true,
            interval_hours: 1,
            provider_interval: true,
            notify: false,
            update_on_open: false,
            ping_on_open: false,
            connect_on_open: false,
            allow_collapse: true,
            hide_servers: false,
            sort: SubscriptionSort::Original,
            user_agent: None,
            send_hwid: true,
            hwid_cookie: false,
            use_routing: false,
            rules_before_manual: false,
            legacy_mode: (),
            routing: None,
            timeout_secs: 20,
            updated_at: 0,
        }
    }
}

fn discard_mode<'de, D: serde::Deserializer<'de>>(input: D) -> Result<(), D::Error> {
    Option::<TunnelMode>::deserialize(input).map(drop)
}

impl SubscriptionSettings {
    /// Проверка перед записью и отправкой сетевого запроса.
    pub fn valid(&self) -> bool {
        (1..=168).contains(&self.interval_hours)
            && (1..=60).contains(&self.timeout_secs)
            && self.title.chars().count() <= 128
            && !self.title.contains(char::is_control)
            && self.updated_at <= i64::MAX as u64
            && self.routing.as_ref().is_none_or(|routing| routing.valid())
    }

    /// Срок наступил. Перевод часов назад не откладывает обновление навсегда.
    pub fn due(&self, now: u64) -> bool {
        self.auto_update
            && (self.updated_at == 0
                || now < self.updated_at
                || now - self.updated_at >= u64::from(self.interval_hours) * 3600)
    }
}

/// Ответ CLI окну без URL подписки и данных устройства.
#[derive(Clone, Serialize, Deserialize)]
pub struct SubscriptionBatch {
    /// Метка источника.
    pub id: String,
    /// Обновлены отдельные локации. Прежние профили остальных нужно сохранить.
    pub partial: bool,
    /// Профили одного источника.
    pub profiles: Vec<Profile>,
    /// Настройки с учётом метаданных поставщика.
    pub settings: SubscriptionSettings,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_subscription_defaults_are_accepted_but_not_kept_or_forwarded() {
        let expected: SubscriptionSettings = toml::from_str("use_routing = true").unwrap();
        for mode in ["tunnel", "direct", "block"] {
            let input = format!("use_routing = true\nfallback_override = '{mode}'");
            let settings: SubscriptionSettings = toml::from_str(&input).unwrap();
            assert_eq!(settings, expected);
            let wire = serde_json::to_value(&settings).unwrap();
            assert!(wire.get("fallback_override").is_none());
            let stored = toml::to_string(&settings).unwrap();
            assert!(!stored.contains("fallback_override"));
            let old = serde_json::json!({"use_routing": true, "fallback_override": mode});
            assert_eq!(
                serde_json::from_value::<SubscriptionSettings>(old).unwrap(),
                expected
            );
        }
        assert!(toml::from_str::<SubscriptionSettings>("fallback_override = 'unknown'").is_err());
        assert!(toml::from_str::<SubscriptionSettings>("fallback_typo = 'direct'").is_err());
    }

    #[test]
    fn provider_priority_is_opt_in_and_survives_storage_and_ipc() {
        let legacy: SubscriptionSettings = toml::from_str("use_routing = true").unwrap();
        let first: SubscriptionSettings =
            toml::from_str("use_routing = true\nrules_before_manual = true").unwrap();
        assert!(!legacy.rules_before_manual);
        assert!(first.rules_before_manual);
        let stored = toml::to_string(&first).unwrap();
        assert_eq!(
            toml::from_str::<SubscriptionSettings>(&stored).unwrap(),
            first
        );
        let ipc = serde_json::to_value(&first).unwrap();
        assert_eq!(ipc["rules_before_manual"], true);
        assert_eq!(
            serde_json::from_value::<SubscriptionSettings>(ipc).unwrap(),
            first
        );
    }

    #[test]
    fn user_agent_is_optional_and_limited_to_known_clients() {
        let legacy: SubscriptionSettings = toml::from_str("").unwrap();
        assert_eq!(legacy.user_agent, None);
        assert!(!toml::to_string(&legacy).unwrap().contains("user_agent"));
        for value in [
            "koala-clash",
            "happ",
            "penguin",
            "safari-ios",
            "safari-macos",
            "firefox-win",
            "firefox-linux",
            "chrome-win",
            "chrome-android",
        ] {
            let input = format!("user_agent = '{value}'");
            let settings: SubscriptionSettings = toml::from_str(&input).unwrap();
            let json = serde_json::to_value(&settings).unwrap();
            assert_eq!(json["user_agent"], value);
            assert_eq!(
                serde_json::from_value::<SubscriptionSettings>(json).unwrap(),
                settings
            );
        }
        assert!(toml::from_str::<SubscriptionSettings>("user_agent = 'unknown'").is_err());
    }

    #[test]
    fn schedule_is_bounded_and_can_be_disabled() {
        let mut policy = SubscriptionSettings {
            updated_at: 100,
            ..Default::default()
        };
        assert!(!policy.due(3699));
        assert!(policy.due(3700));
        assert!(policy.due(90));
        policy.auto_update = false;
        assert!(!policy.due(u64::MAX));
        policy.timeout_secs = 0;
        assert!(!policy.valid());
    }
}
