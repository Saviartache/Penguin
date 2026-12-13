use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
use penguin_config::schema::{SubscriptionRouting, SubscriptionSettings};
use penguin_core::state::TunnelState;

use super::super::fallback;
use super::*;

fn rows(state: &State) -> Vec<Element<'_, Message>> {
    let mut rows = Vec::new();
    append(state, true, &mut rows);
    append(state, false, &mut rows);
    fallback::append(state, &mut rows);
    rows
}

fn add_profile(state: &mut State, id: &str) {
    let mut profile = Profile::new(id, id, RawOutbound::new("vless", serde_json::json!({})));
    profile.subscription = Some(format!("https-{id}"));
    state.config.profiles.push(profile);
}

fn with_provider() -> State {
    let mut state = State::default();
    state.connection.online = true;
    let rule = SubscriptionRule::new(
        "geosite:category-ru".into(),
        RuleAction::Direct,
        &Condition::Leaf(Leaf::DomainSuffix(vec!["private.example".into()])),
    )
    .unwrap();
    let settings = SubscriptionSettings {
        title: "Test VPN".into(),
        use_routing: true,
        routing: Some(SubscriptionRouting {
            rules: vec![rule],
            ..Default::default()
        }),
        ..Default::default()
    };
    state.config.set_subscription("https-a".into(), settings);
    add_profile(&mut state, "a");
    state
}

#[test]
fn one_shared_fallback_stays_visible_when_providers_are_collapsed() {
    let mut state = with_provider();
    let mut second = state.config.subscriptions["https-a"].clone();
    second.title = "Other".into();
    state.config.set_subscription("https-b".into(), second);
    state.servers.collapsed.insert("https-b".into());
    state.split_tunnel.collapsed.insert("https-a".into());
    assert_eq!(rows(&state).len(), 4);
    state.split_tunnel.search = "test vpn".into();
    assert_eq!(rows(&state).len(), 3);
    state.split_tunnel.search = "category-ru".into();
    assert_eq!(rows(&state).len(), 4);
    state.split_tunnel.search.clear();
    assert_eq!(rows(&state).len(), 4);
    state
        .config
        .subscriptions
        .get_mut("https-a")
        .unwrap()
        .allow_collapse = false;
    assert_eq!(rows(&state).len(), 5);
    state.split_tunnel.search = crate::i18n::s().rest.into();
    assert_eq!(rows(&state).len(), 1);
    state.split_tunnel.search = "other".into();
    assert_eq!(rows(&state).len(), 2);
}

#[test]
fn provider_rows_are_searchable_without_manual_rules_or_expanding_data() {
    let mut state = with_provider();
    assert_eq!(rows(&state).len(), 3);
    for (query, count) in [
        ("test vpn", 3),
        ("CATEGORY-RU", 2),
        ("private.example", 0),
        ("unrelated", 0),
    ] {
        state.split_tunnel.search = query.into();
        assert_eq!(rows(&state).len(), count);
    }
    state.split_tunnel.search.clear();
    let settings = state.config.subscriptions.get_mut("https-a").unwrap();
    settings.use_routing = false;
    assert!(rows(&state).is_empty());
}

#[test]
fn fallback_search_follows_override_and_source_availability() {
    let mut state = with_provider();
    let t = crate::i18n::s();
    state.split_tunnel.search = t.provider_default.into();
    assert_eq!(rows(&state).len(), 1);
    let settings = state.config.subscriptions.get_mut("https-a").unwrap();
    settings.fallback_override = Some(TunnelMode::Block);
    assert!(rows(&state).is_empty());
    state.split_tunnel.search = t.action_block.into();
    assert_eq!(rows(&state).len(), 1);
    state.servers.subscription_busy = true;
    assert_eq!(rows(&state).len(), 1);
    let settings = state.config.subscriptions.get_mut("https-a").unwrap();
    settings.routing = None;
    assert!(state.active_rule_provider().is_none());
    assert_eq!(state.effective_mode(), TunnelMode::Tunnel);
    state.split_tunnel.search = t.global_mode.into();
    assert_eq!(rows(&state).len(), 1);
}

#[test]
fn current_tunnel_takes_precedence_over_the_selection() {
    let mut state = with_provider();
    let mut second = state.config.subscriptions["https-a"].clone();
    second.fallback_override = Some(TunnelMode::Direct);
    state.config.set_subscription("https-b".into(), second);
    add_profile(&mut state, "b");
    assert_eq!(state.active_rule_provider().unwrap().0, "https-a");
    assert_eq!(state.effective_mode(), TunnelMode::Tunnel);
    state.connection.set_tunnel(TunnelState::Connected {
        profile: "b".into(),
        uptime_secs: 1,
    });
    assert_eq!(state.active_rule_provider().unwrap().0, "https-b");
    assert_eq!(state.effective_mode(), TunnelMode::Direct);
}

#[test]
fn global_block_overrides_both_provider_defaults() {
    let mut state = with_provider();
    for (global_proxy, expected) in [(true, TunnelMode::Tunnel), (false, TunnelMode::Direct)] {
        let settings = state.config.subscriptions.get_mut("https-a").unwrap();
        settings.routing.as_mut().unwrap().global_proxy = global_proxy;
        state.config.routing.mode = TunnelMode::Tunnel;
        assert_eq!(state.effective_mode(), expected);
        state.config.routing.mode = TunnelMode::Block;
        assert_eq!(state.effective_mode(), TunnelMode::Block);
        assert!(state.active_rule_provider().is_none());
    }
}

#[test]
fn global_fallback_is_searchable_with_only_personal_rules() {
    let mut state = State::default();
    assert!(rows(&state).is_empty());
    state.config.routing.rules = serde_json::from_value(serde_json::json!([{
        "id":"a", "when":{"dest_port":[80]}, "action":"block"
    }]))
    .unwrap();
    state.config.routing.mode = TunnelMode::Direct;
    state.split_tunnel.manual_collapsed = true;
    assert_eq!(rows(&state).len(), 1);
    let t = crate::i18n::s();
    for query in [t.global_mode, t.rest, t.after_all_rules, t.action_direct] {
        state.split_tunnel.search = query.into();
        assert_eq!(rows(&state).len(), 1);
    }
    state.split_tunnel.search = t.provider_default.into();
    assert!(rows(&state).is_empty());
}
