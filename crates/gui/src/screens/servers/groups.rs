//! Группировка по источнику. Сортировка и поиск не меняют порядок профилей в настройках.

use std::collections::{BTreeMap, HashMap};

use penguin_config::schema::SubscriptionSort;
use penguin_config::schema::profile::Profile;

use crate::app::state::State;
use crate::screens::table;

pub(super) type Pings<'a> = HashMap<&'a str, Option<u32>>;

/// Номер из названия локации остаётся в исходном имени для привязки при обновлении.
pub(crate) fn display_name(profile: &Profile) -> &str {
    let name = profile.name.as_str();
    let source = profile.subscription.as_deref().unwrap_or_default();
    if !source.starts_with("https-") {
        return name;
    }
    let Some((label, number)) = name.rsplit_once(char::is_whitespace) else {
        return name;
    };
    let label = label.trim_end();
    if !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && label != "VLESS"
        && label.chars().any(char::is_alphabetic)
    {
        return label;
    }
    name
}

pub(super) fn pings(state: &State) -> Pings<'_> {
    state
        .servers
        .latencies
        .iter()
        .map(|(id, rtt)| (id.as_str(), *rtt))
        .collect()
}

pub(super) fn title<'a>(state: &'a State, id: &'a str) -> &'a str {
    state
        .config
        .subscriptions
        .get(id)
        .map(|s| s.title.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(id)
}

pub(super) fn can_collapse(state: &State, id: &str) -> bool {
    state.servers.search.trim().is_empty()
        && state
            .config
            .subscriptions
            .get(id)
            .is_none_or(|s| s.allow_collapse)
}

pub(super) fn collapsed(state: &State, id: &str) -> bool {
    can_collapse(state, id) && state.servers.collapsed.contains(id)
}

pub(super) fn visible<'a>(
    state: &'a State,
    pings: &Pings<'_>,
) -> BTreeMap<Option<&'a str>, Vec<&'a Profile>> {
    let query = state.servers.search.trim();
    let mut groups = BTreeMap::new();
    for id in state.config.subscriptions.keys() {
        groups.insert(Some(id.as_str()), Vec::new());
    }
    for profile in &state.config.profiles {
        groups
            .entry(profile.subscription.as_deref())
            .or_default()
            .push(profile);
    }

    groups.retain(|&id, profiles| {
        let settings = id.and_then(|id| state.config.subscriptions.get(id));
        if !query.is_empty() && !id.is_some_and(|id| table::matches(query, &[title(state, id)])) {
            let hidden = settings.is_some_and(|s| s.hide_servers);
            profiles.retain(|p| found(p, query, hidden));
            if profiles.is_empty() {
                return false;
            }
        }
        if let Some(s) = settings
            && !id.is_some_and(|id| collapsed(state, id))
        {
            sort(profiles, s.sort, pings);
        }
        true
    });
    groups
}

fn sort(profiles: &mut [&Profile], order: SubscriptionSort, pings: &Pings<'_>) {
    match order {
        SubscriptionSort::Original => {}
        SubscriptionSort::Ping => profiles.sort_by_cached_key(|p| {
            pings
                .get(p.id.as_str())
                .copied()
                .flatten()
                .unwrap_or(u32::MAX)
        }),
        SubscriptionSort::Name => profiles.sort_by_cached_key(|p| display_name(p).to_lowercase()),
    }
}

fn found(profile: &Profile, query: &str, hidden: bool) -> bool {
    if hidden {
        return table::matches(query, &[display_name(profile), &profile.outbound.protocol]);
    }
    table::matches(
        query,
        &[
            display_name(profile),
            profile.id.as_str(),
            super::server_of(profile).unwrap_or_default(),
            &profile.outbound.protocol,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use penguin_config::schema::outbound::RawOutbound;
    use serde_json::json;

    fn profile(name: &str, id: Option<&str>) -> Profile {
        let mut p = Profile::new(
            name,
            name,
            RawOutbound::new("vless", json!({"server": "hidden.example:443"})),
        );
        p.subscription = id.map(str::to_owned);
        p
    }

    #[test]
    fn only_a_separate_subscription_number_is_hidden() {
        for (name, expected) in [
            ("Австрия 1", "Австрия"),
            ("Южная Корея  12", "Южная Корея"),
            ("Россия", "Россия"),
            ("PL2", "PL2"),
            ("Франция 1 VIP", "Франция 1 VIP"),
            ("VLESS 1", "VLESS 1"),
            ("1", "1"),
        ] {
            let server = profile(name, Some("https-test"));
            assert_eq!(display_name(&server), expected);
        }
        for source in [None, Some("amnezia-test")] {
            assert_eq!(display_name(&profile("Дом 2", source)), "Дом 2");
        }
    }

    #[test]
    fn search_finds_a_profile_by_any_of_its_columns() {
        let profile = profile("home", None);
        assert!(found(&profile, "", false));
        assert!(found(&profile, "HOME", false));
        assert!(found(&profile, "hidden.example", false));
        assert!(found(&profile, "vless", false));
        assert!(!found(&profile, "нет такого", false));
    }

    #[test]
    fn mixed_sources_stay_separate_and_keep_their_order() {
        let mut state = State::default();
        state.config.profiles = vec![
            profile("Z", Some("a")),
            profile("home", None),
            profile("X", Some("b")),
            profile("a", Some("a")),
        ];
        let rows = visible(&state, &Pings::new());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[&None][0].name, "home");
        assert_eq!(rows[&Some("a")][1].name, "a");
        assert_eq!(rows[&Some("b")][0].name, "X");
    }

    #[test]
    fn a_search_finds_group_names_but_does_not_expose_a_hidden_address() {
        let mut state = State::default();
        state.config.profiles.push(profile("DE", Some("a")));
        let group = state.config.subscriptions.entry("a".into()).or_default();
        group.hide_servers = true;
        group.title = "My group".into();
        state.servers.collapsed.insert("a".into());
        assert!(collapsed(&state, "a"));
        state.servers.search = "my GROUP".into();
        assert!(!collapsed(&state, "a"));
        assert_eq!(visible(&state, &Pings::new())[&Some("a")].len(), 1);
        state.servers.search = "hidden.example".into();
        assert!(visible(&state, &Pings::new()).is_empty());
    }

    #[test]
    fn an_empty_subscription_can_be_refreshed_or_removed() {
        let mut state = State::default();
        state.config.subscriptions.entry("a".into()).or_default();
        assert!(visible(&state, &Pings::new())[&Some("a")].is_empty());
    }

    #[test]
    fn stable_sorting_keeps_unanswered_and_unknown_servers_at_the_end() {
        let mut state = State::default();
        for name in ["Z", "C", "b", "a"] {
            state.config.profiles.push(profile(name, Some("a")));
        }
        let pings = Pings::from([("C", Some(5)), ("a", Some(5)), ("Z", None)]);
        let names = |state: &State| {
            visible(state, &pings)[&Some("a")]
                .iter()
                .map(|p| p.name.clone())
                .collect::<Vec<_>>()
        };
        let group = state.config.subscriptions.entry("a".into()).or_default();
        group.sort = SubscriptionSort::Ping;
        assert_eq!(names(&state), ["C", "a", "Z", "b"]);
        state
            .config
            .subscriptions
            .entry("a".into())
            .or_default()
            .sort = SubscriptionSort::Name;
        assert_eq!(names(&state), ["a", "b", "C", "Z"]);
        assert_eq!(state.config.profiles[0].name, "Z");
    }
}
