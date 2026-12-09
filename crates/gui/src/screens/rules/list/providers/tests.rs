use penguin_config::schema::SubscriptionSettings;
use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
use penguin_core::state::TunnelState;

use super::*;

#[test]
fn provider_rows_are_searchable_without_manual_rules_or_expanding_data() {
    let mut state = State::default();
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
fn current_tunnel_takes_precedence_over_the_selection() {
    let mut state = State::default();
    for id in ["one", "two"] {
        let mut p = Profile::new(id, id, RawOutbound::new("vless", serde_json::json!({})));
        p.subscription = Some(format!("https-{id}"));
        state.config.profiles.push(p);
    }
    assert_eq!(active_group(&state), Some("https-one"));
    state.connection.set_tunnel(TunnelState::Connected {
        profile: "two".into(),
        uptime_secs: 1,
    });
    assert_eq!(active_group(&state), Some("https-two"));
}

#[test]
fn global_block_overrides_both_provider_defaults() {
    let t = crate::i18n::s();
    let mut routes = SubscriptionRouting::default();
    assert_eq!(fallback_label(&routes, false), t.action_tunnel);
    assert_eq!(fallback_label(&routes, true), t.action_block);
    routes.global_proxy = false;
    assert_eq!(fallback_label(&routes, false), t.action_direct);
    assert_eq!(fallback_label(&routes, true), t.action_block);
}
