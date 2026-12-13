//! В настройках остаются только выбранные категории, сжатые для передачи по IPC.

use std::io::{Read, Write};
use std::sync::Arc;

use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use penguin_core::base64;
use serde::{Deserialize, Serialize};

use super::routing::TunnelMode;
use super::rule::{Condition, Leaf, RuleAction};
use crate::error::{ConfigError, ConfigResult};

const MAX_PACKED: usize = 512 * 1024;
const MAX_PLAIN: usize = 3 * 1024 * 1024;

/// Когда для сопоставления по сети нужен настоящий адрес домена.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainStrategy {
    /// Сопоставлять только уже известные данные.
    AsIs,
    /// Запросить адрес после неудачной проверки домена.
    #[default]
    #[serde(rename = "IPIfNonMatch")]
    IpIfNonMatch,
    /// Запросить адрес при первом правиле по IP.
    #[serde(rename = "IPOnDemand")]
    IpOnDemand,
}

/// Снимок маршрутов одного источника.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionRouting {
    /// Отправлять оставшийся трафик через текущий тоннель.
    pub global_proxy: bool,
    /// Стратегия разрешения доменов.
    pub strategy: DomainStrategy,
    /// Отпечаток инструкции поставщика для обновления геоданных.
    pub fingerprint: String,
    /// Время успешного обновления баз.
    pub updated_at: u64,
    /// Условия в порядке проверки.
    pub rules: Vec<SubscriptionRule>,
}

impl Default for SubscriptionRouting {
    fn default() -> Self {
        Self {
            global_proxy: true,
            strategy: DomainStrategy::default(),
            fingerprint: String::new(),
            updated_at: 0,
            rules: Vec::new(),
        }
    }
}

impl SubscriptionRouting {
    /// Маршрут для трафика без совпадений, предложенный поставщиком.
    pub fn fallback_mode(&self) -> TunnelMode {
        if self.global_proxy {
            TunnelMode::Tunnel
        } else {
            TunnelMode::Direct
        }
    }

    /// Быстрая проверка перед сохранением. Условия разбираются при компиляции.
    pub fn valid(&self) -> bool {
        self.fingerprint.len() <= 64
            && self.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            && self.updated_at <= i64::MAX as u64
            && self.rules.len() <= 128
            && self.rules.iter().all(SubscriptionRule::valid)
            && self.rules.iter().map(|r| r.data.len()).sum::<usize>() <= MAX_PACKED
    }
}

/// Управляемое подпиской правило. Поставщик не выбирает произвольный профиль.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionRule {
    /// Краткое имя категории.
    pub name: String,
    /// Локальное решение пользователя.
    pub enabled: bool,
    /// Маршрут для этой категории.
    pub action: RuleAction,
    /// Сжатое условие без адресов источника. Клоны окна разделяют буфер.
    pub data: Arc<str>,
}

impl std::fmt::Debug for SubscriptionRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionRule")
            .field("enabled", &self.enabled)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

impl SubscriptionRule {
    /// Собирает ограниченное условие из выбранной категории.
    pub fn new(name: String, action: RuleAction, condition: &Condition) -> ConfigResult<Self> {
        if !allowed(condition) {
            return Err(invalid());
        }
        let json = serde_json::to_vec(condition).map_err(|_| invalid())?;
        if json.len() > MAX_PLAIN {
            return Err(invalid());
        }
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&json).map_err(|_| invalid())?;
        let data = encoder.finish().map_err(|_| invalid())?;
        if json.len() > plain_limit(data.len()) {
            return Err(invalid());
        }
        let rule = Self {
            name,
            enabled: true,
            action,
            data: base64::encode(&data).into(),
        };
        rule.valid().then_some(rule).ok_or_else(invalid)
    }

    fn valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= 256
            && !self.name.contains(char::is_control)
            && !matches!(self.action, RuleAction::Tunnel { profile: Some(_) })
            && !self.data.is_empty()
            && self.data.len() <= MAX_PACKED
    }

    /// Восстанавливает условие с пределом на результат распаковки.
    pub fn condition(&self) -> ConfigResult<Condition> {
        if !self.valid() {
            return Err(invalid());
        }
        let bytes = base64::decode(&self.data).map_err(|_| invalid())?;
        let mut json = Vec::new();
        let limit = plain_limit(bytes.len());
        ZlibDecoder::new(bytes.as_slice())
            .take(limit as u64 + 1)
            .read_to_end(&mut json)
            .map_err(|_| invalid())?;
        if json.len() > limit {
            return Err(invalid());
        }
        let condition = serde_json::from_slice(&json).map_err(|_| invalid())?;
        allowed(&condition).then_some(condition).ok_or_else(invalid)
    }
}

fn plain_limit(packed: usize) -> usize {
    (packed * 16 + 32 * 1024).min(MAX_PLAIN)
}

fn allowed(condition: &Condition) -> bool {
    match condition {
        Condition::Any { any } => {
            !any.is_empty()
                && any.len() <= 8
                && any
                    .iter()
                    .all(|c| matches!(c, Condition::Leaf(_)) && allowed(c))
        }
        Condition::Leaf(
            Leaf::Domain(v)
            | Leaf::DomainSuffix(v)
            | Leaf::DomainKeyword(v)
            | Leaf::DomainRegex(v)
            | Leaf::DestIp(v),
        ) => {
            !v.is_empty()
                && v.len() <= 100_000
                && v.iter()
                    .all(|s| !s.is_empty() && s.len() <= 1024 && !s.contains(char::is_control))
        }
        _ => false,
    }
}

fn invalid() -> ConfigError {
    ConfigError::invalid("subscriptions.routing", "некорректное правило подписки")
}

#[cfg(test)]
mod tests;
