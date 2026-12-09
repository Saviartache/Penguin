use penguin_config::schema::DomainStrategy;
use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
use serde_json::json;

use super::*;
use crate::remote::request;

fn response(profile: serde_json::Value) -> Response {
    let data = base64::encode(profile.to_string().as_bytes());
    Response {
        routing: Some(format!("happ://routing/onadd/{data}")),
        body: Vec::new(),
        title: None,
        interval_hours: None,
    }
}

fn with_files() -> Response {
    response(json!({
        "Geoipurl": "https://geo.example/ip.dat",
        "Geositeurl": "https://geo.example/site.dat",
        "GlobalProxy": "true", "DomainStrategy": "IPOnDemand",
        "DirectIp": ["geoip:ru"], "ProxySites": ["geosite:0x0"],
        "BlockSites": ["domain:ads.example"]
    }))
}

fn load(url: &str) -> Result<Vec<u8>, RemoteError> {
    match url {
        "https://geo.example/site.dat" => {
            Ok(b"\x0a\x11\x0a\x030X0\x12\x0a\x08\x02\x12\x060x0.st".to_vec())
        }
        "https://geo.example/ip.dat" => {
            Ok(b"\x0a\x0e\x0a\x02RU\x12\x08\x0a\x04\x0a\x00\x00\x00\x10\x08".to_vec())
        }
        _ => Err(RemoteError::Url),
    }
}

#[test]
fn both_files_are_applied_in_order_and_cached_with_local_toggles() {
    let source = with_files();
    let mut routes = source.refresh(None, 15, load).unwrap().unwrap();
    assert_eq!(routes.strategy, DomainStrategy::IpOnDemand);
    assert!(routes.global_proxy);
    assert_eq!(routes.rules.len(), 3);
    assert_eq!(routes.rules[0].action, RuleAction::Block);
    assert_eq!(routes.rules[1].action, RuleAction::Tunnel { profile: None });
    assert_eq!(routes.rules[2].action, RuleAction::Direct);
    assert_eq!(
        routes.rules[2].condition().unwrap(),
        Condition::Leaf(Leaf::DestIp(vec!["10.0.0.0/8".into()]))
    );
    routes.rules[1].enabled = false;
    let cached = source
        .refresh(Some(&routes), 16, |_| panic!("cache"))
        .unwrap();
    assert_eq!(cached.as_ref(), Some(&routes));
    let fresh = source
        .refresh(Some(&routes), WEEK + 15, load)
        .unwrap()
        .unwrap();
    assert_eq!(fresh.updated_at, WEEK + 15);
    assert!(!fresh.rules[1].enabled);
    assert!(
        source
            .refresh(Some(&routes), WEEK + 15, |_| Err(RemoteError::Dns))
            .is_err()
    );
}

#[test]
fn changed_instruction_invalidates_cache_before_the_week_is_over() {
    let make = |revision| {
        response(json!({
            "LastUpdated": revision,
            "Geositeurl": "https://geo.example/site.dat",
            "ProxySites": ["geosite:0x0"]
        }))
    };
    let mut previous = make(1).refresh(None, 10, load).unwrap().unwrap();
    previous.rules[0].enabled = false;
    let changed = make(2);
    assert!(matches!(
        changed.refresh(Some(&previous), 11, |_| Err(RemoteError::Timeout)),
        Err(RoutingError::Download("GeoSite", RemoteError::Timeout))
    ));
    let next = changed.refresh(Some(&previous), 11, load).unwrap().unwrap();
    assert_ne!(next.fingerprint, previous.fingerprint);
    assert!(!next.rules[0].enabled);
}

#[test]
fn accepts_inline_routes_body_and_explicit_disable() {
    let mut source = response(json!({
        "RouteOrder": "direct-block-proxy", "GlobalProxy": false,
        "DirectSites": ["full:example.org"], "BlockIp": ["10.1.0.0/16"],
        "ProxySites": ["regexp:^example", "keyword:music"]
    }));
    let link = source.routing.take().unwrap().replace("/onadd/", "/add/");
    for data in [link.clone(), base64::encode(link.as_bytes())] {
        source.body = data.into_bytes();
        let routes = source
            .refresh(None, 10, |_| panic!("inline"))
            .unwrap()
            .unwrap();
        assert!(!routes.global_proxy);
        assert_eq!(routes.rules[0].action, RuleAction::Direct);
        assert_eq!(routes.rules[1].action, RuleAction::Block);
    }
    source.routing = Some("happ://routing/off".into());
    assert_eq!(source.refresh(None, 11, load).unwrap(), None);
}

#[test]
fn missing_geofile_does_not_blame_the_subscription_or_device() {
    let error = with_files()
        .refresh(None, 1, |_| Err(RemoteError::Status(404)))
        .unwrap_err()
        .to_string();
    assert!(error.contains("GeoSite") && error.contains("404"));
    assert!(!error.contains("HWID"));
}

#[test]
fn instructions_cannot_forward_credentials_or_apply_partial_rules() {
    let request = request::geofile("https://geo.example/site.dat").unwrap();
    assert!(
        request
            .headers()
            .keys()
            .all(|h| matches!(h.as_str(), "accept" | "accept-encoding"))
    );
    assert!(request::geofile("http://geo.example/geoip.dat").is_err());
    assert!(request::geofile("https://127.0.0.1/geoip.dat").is_err());
    let source = with_files();
    let mut settings = SubscriptionSettings::default();
    source.update_routing(&mut settings, 16, None).unwrap();
    assert!(settings.routing.is_none());
    assert!(
        source
            .refresh(None, 17, |url| {
                if url.ends_with("/ip.dat") {
                    Ok(vec![0])
                } else {
                    load(url)
                }
            })
            .is_err()
    );
    for bad in [
        json!({"DirectSites":["ext:other"]}),
        json!({"DirectIp":["127.0.0.1/33"]}),
        json!({"DirectIp":["10.0.0.1"],"RouteOrder":"block-proxy-proxy"}),
        json!({"DirectIp":["10.0.0.1"],"DomainStrategy":"other"}),
        json!({"DirectSites":["geosite:absent"],"Geositeurl":"https://geo.example/site.dat"}),
    ] {
        assert!(response(bad).refresh(None, 0, load).is_err());
    }
}
