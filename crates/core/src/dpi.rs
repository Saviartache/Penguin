//! Общие настройки обработки первого сообщения TCP.

use serde::{Deserialize, Serialize};

mod position;
pub use position::{Marker, Position};

/// Ограничивает число записей и суммарную задержку одного рукопожатия.
pub const MAX_SPLITS: usize = 8;

/// Стратегии, сохраняющие содержимое прикладного потока.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiStrategy {
    /// Отдельные записи TCP.
    #[default]
    Multisplit,
    /// Первый фрагмент с коротким TTL.
    Disorder,
    /// Несколько записей TLS для одного ClientHello.
    TlsRecord,
}

/// Дополнительная обработка первого незашифрованного запроса HTTP в Direct.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpCase {
    /// Сохранить исходное написание.
    #[default]
    Preserve,
    /// Написать название заголовка строчными буквами.
    Header,
    /// Чередовать регистр букв доменного имени.
    Domain,
    /// Изменить и название поля, и домен.
    Both,
}

/// Предпочтения пользователя. Доступность проверяется для каждого подключения.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DpiSettings {
    /// Применять к совместимым соединениям.
    pub enabled: bool,
    /// Ограничить обработку профилем прямого подключения.
    pub direct_only: bool,
    /// Способ разделения первой посылки.
    pub strategy: DpiStrategy,
    /// Регистр поля Host и имени в нём. Не применяется к TLS.
    pub http_case: HttpCase,
    /// Пустой список означает разрез по середине домена второго уровня.
    pub split_pos: Vec<String>,
    /// Пауза между частями, в миллисекундах.
    pub delay_ms: u16,
    /// TTL первого сегмента для Disorder.
    pub ttl: u8,
}

impl Default for DpiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            direct_only: false,
            strategy: DpiStrategy::Multisplit,
            http_case: HttpCase::Preserve,
            split_pos: Vec::new(),
            delay_ms: 0,
            ttl: 3,
        }
    }
}

impl DpiSettings {
    /// Проверяет пределы до публикации настроек, в том числе для отключённого режима.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.ttl == 0 || self.delay_ms > 100 {
            return Err("допустимы TTL 1–255 и задержка 0–100 мс");
        }
        if self.split_pos.len() > MAX_SPLITS {
            return Err("допустимо до восьми точек разреза");
        }
        for raw in &self.split_pos {
            Position::parse(raw)?;
        }
        Ok(())
    }
}
