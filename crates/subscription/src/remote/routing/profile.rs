//! Поля маршрутизации Happ. Профиль не меняет системный DNS и настройки тоннеля.

use penguin_config::schema::DomainStrategy;
use penguin_config::schema::rule::RuleAction;
use serde::Deserialize;

use super::RoutingError;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Profile {
    #[serde(default)]
    pub geositeurl: String,
    #[serde(default)]
    pub geoipurl: String,
    #[serde(default)]
    pub domain_strategy: DomainStrategy,
    #[serde(default = "proxy", deserialize_with = "boolean")]
    pub global_proxy: bool,
    #[serde(default = "order")]
    route_order: String,
    #[serde(default)]
    direct_sites: Vec<String>,
    #[serde(default)]
    direct_ip: Vec<String>,
    #[serde(default)]
    proxy_sites: Vec<String>,
    #[serde(default)]
    proxy_ip: Vec<String>,
    #[serde(default)]
    block_sites: Vec<String>,
    #[serde(default)]
    block_ip: Vec<String>,
}

fn proxy() -> bool {
    true
}

fn order() -> String {
    "block-proxy-direct".into()
}

fn boolean<'de, D: serde::Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    match serde_json::Value::deserialize(input)? {
        serde_json::Value::Bool(value) => Ok(value),
        serde_json::Value::String(value) => value.parse().map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("GlobalProxy")),
    }
}

pub(super) struct Group<'a> {
    pub action: RuleAction,
    pub sites: &'a [String],
    pub ips: &'a [String],
}

impl Profile {
    pub(super) fn parse(json: &[u8]) -> Result<Self, RoutingError> {
        let profile: Self = serde_json::from_slice(json).map_err(|_| RoutingError::Invalid)?;
        let order: Vec<_> = profile.route_order.split('-').collect();
        if order.len() != 3
            || !["block", "proxy", "direct"]
                .iter()
                .all(|key| order.contains(key))
        {
            return Err(RoutingError::Invalid);
        }
        Ok(profile)
    }

    pub(super) fn groups(&self) -> impl Iterator<Item = Group<'_>> {
        self.route_order.split('-').map(|key| match key {
            "block" => Group {
                action: RuleAction::Block,
                sites: &self.block_sites,
                ips: &self.block_ip,
            },
            "proxy" => Group {
                action: RuleAction::Tunnel { profile: None },
                sites: &self.proxy_sites,
                ips: &self.proxy_ip,
            },
            _ => Group {
                action: RuleAction::Direct,
                sites: &self.direct_sites,
                ips: &self.direct_ip,
            },
        })
    }
}
