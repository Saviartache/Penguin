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
