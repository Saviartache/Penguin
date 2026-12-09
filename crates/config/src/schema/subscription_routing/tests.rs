use super::*;
use crate::schema::{RootConfig, SubscriptionSettings};

#[test]
fn snapshot_survives_toml_and_is_removed_with_its_source() {
    let mut config = RootConfig::default();
    let site = Condition::Leaf(Leaf::DomainSuffix(vec!["example.org".into()]));
    let rule = SubscriptionRule::new("geosite:test".into(), RuleAction::Direct, &site).unwrap();
    let settings = SubscriptionSettings {
        use_routing: true,
        routing: Some(SubscriptionRouting {
            rules: vec![rule],
            ..Default::default()
        }),
        ..Default::default()
    };
    config.set_subscription("https-test".into(), settings);
    let text = toml::to_string(&config).unwrap();
    let mut restored: RootConfig = toml::from_str(&text).unwrap();
    let routes = restored.subscriptions["https-test"]
        .routing
        .as_ref()
        .unwrap();
    assert_eq!(routes.rules[0].condition().unwrap(), site);
    restored.remove_subscription("https-test");
    assert!(restored.subscriptions.is_empty());
}

#[test]
fn rejects_privileged_targets_corrupt_data_and_excessive_expansion() {
    let bad = Condition::Leaf(Leaf::ProcessName(vec!["browser".into()]));
    let ok = Condition::Leaf(Leaf::DestIp(vec!["10.0.0.0/8".into()]));
    let named = RuleAction::Tunnel {
        profile: Some("other".into()),
    };
    assert!(SubscriptionRule::new("a".into(), RuleAction::Direct, &bad).is_err());
    assert!(SubscriptionRule::new("b".into(), named, &ok).is_err());
    let mut rule = SubscriptionRule::new("test".into(), RuleAction::Block, &ok).unwrap();
    rule.data = "bad".into();
    assert!(rule.condition().is_err());
    let bomb = Condition::Leaf(Leaf::Domain(vec!["example.org".into(); 50_000]));
    assert!(SubscriptionRule::new("bomb".into(), RuleAction::Direct, &bomb).is_err());
}
