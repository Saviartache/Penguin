//! Разворачиваем только упомянутые теги и сохраняем порядок действий поставщика.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use penguin_config::schema::SubscriptionRule;
use penguin_config::schema::rule::{Condition, Leaf};

use super::{RemoteError, RoutingError, profile::Profile};
use crate::geodata;

type Sets = BTreeMap<String, Condition>;

pub(super) fn build(
    profile: &Profile,
    mut load: impl FnMut(&str) -> Result<Vec<u8>, RemoteError>,
) -> Result<Vec<SubscriptionRule>, RoutingError> {
    let mut sites = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut count = 0;
    for group in profile.groups() {
        count += group.sites.len() + group.ips.len();
        if count > 128 {
            return Err(RoutingError::Limit);
        }
        for value in group.sites {
            if let Some(tag) = value.strip_prefix("geosite:") {
                sites.insert(tag);
            }
        }
        for value in group.ips {
            if let Some(tag) = value.strip_prefix("geoip:") {
                ips.insert(tag);
            }
        }
    }
    if count == 0 {
        return Err(RoutingError::Invalid);
    }
    let sites = if sites.is_empty() {
        Sets::new()
    } else {
        let bytes = load(&profile.geositeurl).map_err(|e| RoutingError::Download("GeoSite", e))?;
        geodata::site_sets(&bytes, &sites.into_iter().collect::<Vec<_>>())?
    };
    let ips = if ips.is_empty() {
        Sets::new()
    } else {
        let bytes = load(&profile.geoipurl).map_err(|e| RoutingError::Download("GeoIP", e))?;
        geodata::ip_sets(&bytes, &ips.into_iter().collect::<Vec<_>>())?
    };
    let mut rules = Vec::with_capacity(count);
    for group in profile.groups() {
        for (values, prefix, sets) in [
            (group.sites, "geosite:", &sites),
            (group.ips, "geoip:", &ips),
        ] {
            let mut seen = BTreeSet::new();
            for value in values {
                if !seen.insert(value) {
                    continue;
                }
                if value.is_empty() || value.len() > 256 || value.contains(char::is_control) {
                    return Err(RoutingError::Invalid);
                }
                let literal;
                let when = if let Some(tag) = value.strip_prefix(prefix) {
                    sets.get(tag).ok_or(RoutingError::Invalid)?
                } else {
                    literal = inline(value, prefix == "geoip:")?;
                    &literal
                };
                let rule = SubscriptionRule::new(value.clone(), group.action.clone(), when)
                    .map_err(|_| RoutingError::Invalid)?;
                rules.push(rule);
            }
        }
    }
    Ok(rules)
}

fn inline(value: &str, ip: bool) -> Result<Condition, RoutingError> {
    if ip {
        let (address, prefix) = value
            .split_once('/')
            .map_or((value, None), |(a, p)| (a, Some(p)));
        let address = address
            .parse::<IpAddr>()
            .map_err(|_| RoutingError::Invalid)?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix.is_some_and(|p| !p.parse::<u8>().is_ok_and(|bits| bits <= max)) {
            return Err(RoutingError::Invalid);
        }
        return Ok(Condition::Leaf(Leaf::DestIp(vec![value.into()])));
    }
    let (kind, item) = value.split_once(':').unwrap_or(("keyword", value));
    if item.trim_matches('.').trim().is_empty() {
        return Err(RoutingError::Invalid);
    }
    let list = vec![item.to_owned()];
    Ok(Condition::Leaf(match kind {
        "domain" => Leaf::DomainSuffix(list),
        "full" => Leaf::Domain(list),
        "keyword" => Leaf::DomainKeyword(list),
        "regexp" => Leaf::DomainRegex(list),
        _ => return Err(RoutingError::Invalid),
    }))
}
