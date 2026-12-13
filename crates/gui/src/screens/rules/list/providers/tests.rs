use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
use penguin_config::schema::{SubscriptionRouting, SubscriptionSettings};
use penguin_core::state::TunnelState;

use super::super::visible_rows as rows;
use super::*;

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
fn collapsing_providers_leaves_only_the_headers_and_expanded_categories() {
    let mut state = with_provider();
    let mut second = state.config.subscriptions["https-a"].clone();
    second.title = "Other".into();
    state.config.set_subscription("https-b".into(), second);
    state.servers.collapsed.insert("https-b".into());
    state.split_tunnel.collapsed.insert("https-a".into());
    assert_eq!(rows(&state).len(), 3);
    state.split_tunnel.search = "test vpn".into();
    assert_eq!(rows(&state).len(), 2);
    state.split_tunnel.search = "category-ru".into();
    assert_eq!(rows(&state).len(), 4);
    state.split_tunnel.search.clear();
    assert_eq!(rows(&state).len(), 3);
    state
        .config
        .subscriptions
        .get_mut("https-a")
        .unwrap()
        .allow_collapse = false;
    assert_eq!(rows(&state).len(), 4);
    state.split_tunnel.search = crate::i18n::s().global_mode.into();
    assert!(rows(&state).is_empty());
    state.split_tunnel.search = "other".into();
    assert_eq!(rows(&state).len(), 2);
}

#[test]
fn provider_rows_are_searchable_without_manual_rules_or_expanding_data() {
    let mut state = with_provider();
    assert_eq!(rows(&state).len(), 2);
    for (query, count) in [
        ("test vpn", 2),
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
fn a_provider_without_categories_has_no_default_route_row() {
    let mut state = with_provider();
    let t = crate::i18n::s();
    let settings = state.config.subscriptions.get_mut("https-a").unwrap();
    settings.routing.as_mut().unwrap().rules.clear();
    assert_eq!(rows(&state).len(), 1);
    state.servers.subscription_busy = true;
    assert_eq!(rows(&state).len(), 1);
    let settings = state.config.subscriptions.get_mut("https-a").unwrap();
    settings.routing = None;
    assert!(state.active_rule_provider().is_none());
    state.split_tunnel.search = t.provider_empty.into();
    assert_eq!(rows(&state).len(), 1);
    state.split_tunnel.search = t.global_mode.into();
    assert!(rows(&state).is_empty());
}

#[test]
fn current_tunnel_takes_precedence_over_the_selection() {
    let mut state = with_provider();
    let second = state.config.subscriptions["https-a"].clone();
    state.config.set_subscription("https-b".into(), second);
    add_profile(&mut state, "b");
    assert_eq!(state.active_rule_provider(), Some("https-a"));
    state.connection.set_tunnel(TunnelState::Connected {
        profile: "b".into(),
        uptime_secs: 1,
    });
    assert_eq!(state.active_rule_provider(), Some("https-b"));
}

#[test]
fn only_global_block_disables_the_active_provider() {
    let mut state = with_provider();
    for mode in [TunnelMode::Tunnel, TunnelMode::Direct] {
        state.config.routing.mode = mode;
        assert_eq!(state.active_rule_provider(), Some("https-a"));
        state.config.routing.mode = TunnelMode::Block;
        assert!(state.active_rule_provider().is_none());
    }
}

#[test]
fn the_global_mode_does_not_add_a_row_to_personal_rules() {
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
    for query in [t.global_mode, t.action_direct] {
        state.split_tunnel.search = query.into();
        assert!(rows(&state).is_empty());
    }
    state.split_tunnel.search = t.action_block.into();
    assert_eq!(rows(&state).len(), 2);
}
