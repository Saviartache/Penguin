//! `RootConfig` — корень файла настроек.

use std::collections::BTreeMap;

use penguin_core::id::ProfileId;
use serde::{Deserialize, Serialize};

use super::app::AppConfig;
use super::dns::DnsConfig;
use super::network::NetworkConfig;
use super::profile::Profile;
use super::routing::RoutingConfig;

/// Версия схемы, которую понимает эта сборка.
///
/// Растёт только при несовместимом изменении; новое поле с умолчанием не считается.
pub const SCHEMA_VERSION: u32 = 3;

/// Всё содержимое файла настроек.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootConfig {
    /// Версия схемы.
    pub version: u32,
    /// Настройки приложения.
    #[serde(default)]
    pub app: AppConfig,
    /// Сеть: TUN, локальные прокси, защита от утечек.
    #[serde(default)]
    pub network: NetworkConfig,
    /// Разрешение имён.
    #[serde(default)]
    pub dns: DnsConfig,
    /// Режим и правила маршрутизации.
    #[serde(default)]
    pub routing: RoutingConfig,
    /// Профили подключения.
    #[serde(default)]
    pub profiles: Vec<Profile>,
    /// Параметры групп без ссылок, ключей и идентификатора машины.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub subscriptions: BTreeMap<String, super::SubscriptionSettings>,
    /// Какой профиль поднимать.
    pub active_profile: Option<ProfileId>,
}

impl Default for RootConfig {
    fn default() -> Self {
        Self {
            version: SCHEMA_VERSION,
            app: AppConfig::default(),
            network: NetworkConfig::default(),
            dns: DnsConfig::default(),
            routing: RoutingConfig::default(),
            profiles: Vec::new(),
            subscriptions: BTreeMap::new(),
            active_profile: None,
        }
    }
}

impl RootConfig {
    /// Профиль по идентификатору.
    pub fn profile(&self, id: &ProfileId) -> Option<&Profile> {
        self.profiles.iter().find(|p| &p.id == id)
    }

    /// Выбранный профиль, иначе первый в списке.
    pub fn active(&self) -> Option<&Profile> {
        match &self.active_profile {
            Some(id) => self.profile(id),
            None => self.profiles.first(),
        }
    }
}
