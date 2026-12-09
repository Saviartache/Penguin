//! Настройки и результат синхронизации одной группы.

use serde::{Deserialize, Serialize};

use super::profile::Profile;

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
    /// Отправлять HWID поставщику HTTPS.
    pub send_hwid: bool,
    /// Использовать Cookie для HWID.
    pub hwid_cookie: bool,
    /// Применять правила поставщика только при выборе сервера этой группы.
    pub use_routing: bool,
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
            send_hwid: true,
            hwid_cookie: false,
            use_routing: false,
            routing: None,
            timeout_secs: 20,
            updated_at: 0,
        }
    }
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
