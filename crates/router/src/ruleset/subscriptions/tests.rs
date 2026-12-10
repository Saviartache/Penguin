use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::rule::RuleAction;
use penguin_config::schema::{SubscriptionRule, SubscriptionSettings};
use penguin_core::network::Network;
use serde_json::json;

use super::*;
use crate::{FlowContext, ResolvedDecision, Router, explain};

fn config(strategy: DomainStrategy) -> RootConfig {
    let mut config = RootConfig::default();
    let mut profile = Profile::new("one", "one", RawOutbound::new("vless", json!({})));
    profile.subscription = Some("https-test".into());
    config.profiles.push(profile);
    let ip = SubscriptionRule::new(
        "geoip:ru".into(),
        RuleAction::Direct,
        &Condition::Leaf(Leaf::DestIp(vec!["192.0.2.0/24".into()])),
    )
    .unwrap();
    let site = SubscriptionRule::new(
        "geosite:test".into(),
        RuleAction::Block,
        &Condition::Leaf(Leaf::DomainSuffix(vec!["example.org".into()])),
    )
    .unwrap();
    config.set_subscription(
        "https-test".into(),
        SubscriptionSettings {
            use_routing: true,
            routing: Some(SubscriptionRouting {
                strategy,
                rules: vec![ip, site],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    config
}

fn router(config: &RootConfig) -> Router {
    Router::from_config(config, "one".into(), &CompileContext::default()).unwrap()
}

fn flow(target: &str) -> FlowContext {
    FlowContext::to_target(
        Network::Tcp,
        "127.0.0.1:0".parse().unwrap(),
        target.parse().unwrap(),
    )
}

#[test]
fn profile_switch_drops_cached_routes_and_explanations_are_compact() {
    let router = router(&config(DomainStrategy::AsIs));
    let ip = flow("192.0.2.1:443");
    assert_eq!(router.resolve(&ip).decision, ResolvedDecision::Direct);
    let trace = explain(&router, &ip);
    assert!(trace.rules[0].decisive);
    assert_eq!(trace.rules[0].condition, "geoip:ru");
    router.set_active("other".into());
    assert_eq!(router.rule_count(), 0);
    assert_eq!(
        router.resolve(&ip).decision,
        ResolvedDecision::Tunnel("other".into())
    );
    assert!(explain(&router, &ip).rules.is_empty());
}

#[test]
fn manual_exceptions_win_and_block_mode_never_uses_provider_routes() {
    let mut config = config(DomainStrategy::IpOnDemand);
    config.routing.rules = serde_json::from_value(json!([{
        "id":"manual", "priority":2147483647, "action":"block", "when":{"dest_port":[443]}
    }]))
    .unwrap();
    let r = router(&config);
    assert_eq!(
        r.resolve(&flow("192.0.2.1:443")).decision,
        ResolvedDecision::Block
    );
    assert!(!r.needs_ip(&flow("test.example:443")));
    config.routing.mode = TunnelMode::Block;
    assert_eq!(
        router(&config).resolve(&flow("192.0.2.1:80")).decision,
        ResolvedDecision::Block
    );
}

fn provider_first(strategy: DomainStrategy) -> RootConfig {
    let mut config = config(strategy);
    config.routing.rules = serde_json::from_value(json!([{
        "id":"manual", "priority":-2147483648, "action":"block", "when":{"dest_port":[443]}
    }]))
    .unwrap();
    let settings = config.subscriptions.get_mut("https-test").unwrap();
    settings.rules_before_manual = true;
    settings.routing.as_mut().unwrap().global_proxy = false;
    config
}

#[test]
fn provider_categories_can_precede_manual_rules_but_the_fallback_cannot() {
    let mut config = provider_first(DomainStrategy::AsIs);
    let mut other = config.subscriptions["https-test"].clone();
    other.rules_before_manual = false;
    config.set_subscription("https-other".into(), other);
    let mut profile = Profile::new("two", "two", RawOutbound::new("vless", json!({})));
    profile.subscription = Some("https-other".into());
    config.profiles.push(profile);

    let r = router(&config);
    let ip = flow("192.0.2.1:443");
    assert_eq!(r.resolve(&ip).decision, ResolvedDecision::Direct);
    let trace = explain(&r, &flow("203.0.113.1:443"));
    assert_eq!(trace.decision, "block");
    assert_eq!(trace.rules[0].condition, "geoip:ru");
    assert_eq!(trace.rules[1].condition, "geosite:test");
    assert_eq!(trace.rules[2].id, "manual");
    assert!(trace.rules[2].decisive);
    assert_eq!(trace.rules[3].id, "subscription/https-test/default");
    assert_eq!(
        r.resolve(&flow("203.0.113.1:80")).decision,
        ResolvedDecision::Direct
    );

    r.set_active("two".into());
    assert_eq!(r.resolve(&ip).decision, ResolvedDecision::Block);
    assert_eq!(explain(&r, &ip).rules[0].id, "manual");
    config.routing.mode = TunnelMode::Block;
    assert_eq!(
        router(&config).resolve(&ip).decision,
        ResolvedDecision::Block
    );
}

#[test]
fn a_later_manual_match_does_not_skip_provider_dns() {
    let addresses = ["203.0.113.1".parse().unwrap(), "192.0.2.3".parse().unwrap()];
    for strategy in [DomainStrategy::IpOnDemand, DomainStrategy::IpIfNonMatch] {
        let r = router(&provider_first(strategy));
        let mut domain = flow("elsewhere.test:443");
        assert!(r.needs_ip(&domain));
        domain.resolved_ip = r.choose_ip(&domain, &addresses);
        assert_eq!(domain.resolved_ip, Some(addresses[1]));
        assert_eq!(r.resolve(&domain).decision, ResolvedDecision::Direct);
        assert_eq!(
            r.needs_ip(&flow("www.example.org:443")),
            strategy == DomainStrategy::IpOnDemand
        );
    }
}

#[test]
fn dns_answer_order_cannot_override_the_first_matching_rule() {
    let r = router(&config(DomainStrategy::IpOnDemand));
    let mut domain = flow("www.example.org:443");
    let addresses = ["203.0.113.1".parse().unwrap(), "192.0.2.3".parse().unwrap()];
    assert_eq!(r.resolve(&domain).decision, ResolvedDecision::Block);
    domain.resolved_ip = r.choose_ip(&domain, &addresses);
    assert_eq!(domain.resolved_ip, Some(addresses[1]));
    assert_eq!(r.resolve(&domain).decision, ResolvedDecision::Direct);
}

#[test]
fn dns_is_only_needed_when_we_reach_an_enabled_ip_rule() {
    let domain = flow("www.example.org:443");
    for (strategy, hit, miss) in [
        (DomainStrategy::AsIs, false, false),
        (DomainStrategy::IpIfNonMatch, false, true),
        (DomainStrategy::IpOnDemand, true, true),
    ] {
        let r = router(&config(strategy));
        assert_eq!(r.needs_ip(&domain), hit);
        assert_eq!(r.needs_ip(&flow("elsewhere.test:443")), miss);
        assert!(!r.needs_ip(&flow("192.0.2.1:443")));
    }
    let mut config = config(DomainStrategy::IpOnDemand);
    let group = config
        .subscriptions
        .get_mut("https-test")
        .unwrap()
        .routing
        .as_mut()
        .unwrap();
    group.rules.swap(0, 1);
    group.global_proxy = false;
    let r = router(&config);
    assert!(!r.needs_ip(&domain));
    assert_eq!(
        r.resolve(&flow("elsewhere.test:443")).decision,
        ResolvedDecision::Direct
    );
    config
        .subscriptions
        .get_mut("https-test")
        .unwrap()
        .use_routing = false;
    let r = router(&config);
    assert!(!r.needs_ip(&domain));
    assert_eq!(
        r.resolve(&domain).decision,
        ResolvedDecision::Tunnel("one".into())
    );
}
