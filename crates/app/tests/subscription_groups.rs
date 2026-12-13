//! Настоящий CLI с отдельным каталогом. Сеть и служба не нужны.

use std::io::Write;
use std::process::{Command, Stdio};

use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::routing::TunnelMode;
use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
use penguin_config::schema::{
    DomainStrategy, SubscriptionRouting, SubscriptionRule, SubscriptionSettings,
};
use penguin_config::{ConfigStore, Paths, RootConfig};
use serde_json::{Value, json};

fn client(store: &ConfigStore) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_penguin"));
    command
        .arg("--config-dir")
        .arg(store.paths().config_dir())
        .args(["subscription", "--json"]);
    command
}

fn forget(store: &ConfigStore) -> std::io::Result<bool> {
    let mut child = client(store)
        .arg("sync")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("stdin"))?
        .write_all(br#"{"forget":{"id":"https-a"}}"#)?;
    Ok(child.wait_with_output()?.status.success())
}

#[test]
fn deleting_one_group_preserves_legacy_devices() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::new(Paths::rooted(dir.path()));
    let mut config = RootConfig::default();
    for (id, group) in [("de", "https-a"), ("nl", "amnezia-b")] {
        let mut profile = Profile::new(id, id, RawOutbound::new("vless", json!({})));
        profile.subscription = Some(group.into());
        config.profiles.push(profile);
    }
    config.active_profile = Some("de".into());
    config
        .subscriptions
        .insert("https-a".into(), Default::default());
    store.save(&config)?;
    assert_eq!(store.load()?, config);
    let file = store.paths().subscriptions_file();
    let device = json!({
        "key": "vpn://secret",
        "device": {"installation_uuid":"same","private_key":"private","public_key":"public"}
    });
    let data = json!({"subscriptions": {
        "https-a": {"url":"https://provider.example/secret"},
        "amnezia-b": device
    }});
    penguin_config::write_private(&file, &serde_json::to_vec(&data)?)?;
    let listed = client(&store).arg("list").output()?;
    assert!(listed.status.success());
    let rows: Vec<Value> = serde_json::from_slice(&listed.stdout)?;
    assert_eq!(rows.len(), 2);
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("secret"));
    assert!(!forget(&store)?);
    config.remove_subscription("https-a");
    store.save(&config)?;
    let listed = client(&store).arg("list").output()?;
    let remaining: Vec<Value> = serde_json::from_slice(&listed.stdout)?;
    assert_eq!(remaining[1]["subscription"], "https-a");
    assert_eq!(remaining[1]["profile"], "");
    let refresh = client(&store)
        .args(["refresh", "--id", "https-a"])
        .output()?;
    assert!(!refresh.status.success());
    assert!(String::from_utf8_lossy(&refresh.stderr).contains("--key-stdin"));
    assert!(forget(&store)?);
    assert!(forget(&store)?);
    let data: Value = serde_json::from_slice(&std::fs::read(file)?)?;
    assert_eq!(data, json!({"subscriptions":{"amnezia-b":device}}));
    assert_eq!(store.load()?.active().expect("active").id.as_str(), "nl");
    Ok(())
}

fn routing_config() -> Result<RootConfig, Box<dyn std::error::Error>> {
    let mut config = RootConfig::default();
    for id in ["first", "second"] {
        let mut profile = Profile::new(id, id, RawOutbound::new("vless", json!({})));
        profile.subscription = Some(format!("https-{id}"));
        config.profiles.push(profile);
    }
    config
        .dns
        .hosts
        .insert("site.example".into(), "192.0.2.1".parse()?);
    let rule = SubscriptionRule::new(
        "geoip:test".into(),
        RuleAction::Direct,
        &Condition::Leaf(Leaf::DestIp(vec!["192.0.2.0/24".into()])),
    )?;
    config.set_subscription(
        "https-first".into(),
        SubscriptionSettings {
            use_routing: true,
            routing: Some(SubscriptionRouting {
                strategy: DomainStrategy::IpOnDemand,
                rules: vec![rule],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    Ok(config)
}

fn explain(store: &ConfigStore, target: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let result = Command::new(env!("CARGO_BIN_EXE_penguin"))
        .arg("--config-dir")
        .arg(store.paths().config_dir())
        .args(["rules", "explain", "--udp", target, "--json"])
        .output()?;
    assert!(result.status.success());
    Ok(serde_json::from_slice(&result.stdout)?)
}

#[test]
fn cli_explains_only_the_active_groups_routes() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::new(Paths::rooted(dir.path()));
    let mut config = routing_config()?;
    for (id, decision) in [("first", "direct"), ("second", "proxy[second]")] {
        config.active_profile = Some(id.into());
        store.save(&config)?;
        let trace = explain(&store, "site.example:443")?;
        assert_eq!(trace["decision"], decision);
        if id == "first" {
            assert_eq!(trace["rules"][0]["condition"], "geoip:test");
            assert_eq!(trace["rules"][0]["decisive"], true);
        } else {
            assert_eq!(trace["rules"], json!([]));
        }
    }
    Ok(())
}

#[test]
fn cli_respects_saved_group_order_before_fallback() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::new(Paths::rooted(dir.path()));
    let mut config = routing_config()?;
    config.active_profile = Some("first".into());
    config.routing.rules = serde_json::from_value(json!([{
        "id": "manual", "when": {"dest_port": [443]}, "action": "block"
    }]))?;
    for (provider_first, decision) in [(false, "block"), (true, "direct")] {
        let settings = config.subscriptions.get_mut("https-first").unwrap();
        settings.rules_before_manual = provider_first;
        store.save(&config)?;
        let trace = explain(&store, "site.example:443")?;
        assert_eq!(trace["decision"], decision);
        assert_eq!(trace["rules"][0]["decisive"], true);
        assert_eq!(trace["rules"][usize::from(provider_first)]["id"], "manual");
    }
    let trace = explain(&store, "198.51.100.1:443")?;
    assert_eq!(trace["decision"], "block");
    assert_eq!(trace["rules"][1]["id"], "manual");
    assert_eq!(trace["rules"][1]["decisive"], true);
    Ok(())
}

#[test]
fn cli_uses_saved_exceptions_and_only_the_global_mode() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let store = ConfigStore::new(Paths::rooted(dir.path()));
    let mut config = routing_config()?;
    config.active_profile = Some("first".into());
    let settings = config.subscriptions.get_mut("https-first").unwrap();
    settings.rules_before_manual = true;
    let routes = settings.routing.as_mut().unwrap();
    routes.global_proxy = false;
    routes.strategy = DomainStrategy::AsIs;
    routes.rules.push(SubscriptionRule::new(
        "geosite:test".into(),
        RuleAction::Direct,
        &Condition::Leaf(Leaf::DomainSuffix(vec!["site.example".into()])),
    )?);
    config.routing.rules = serde_json::from_value(json!([
        {"id":"regular", "priority":-20, "when":{"dest_port":[443]}, "action":"block"},
        {"id":"exception", "pinned":true, "priority":20, "action":"tunnel",
         "when":{"all":[{"dest_ip":["192.0.2.0/24"]}, {"dest_port":[443]}]}}
    ]))?;
    store.save(&config)?;
    let trace = explain(&store, "site.example:443")?;
    assert_eq!(trace["decision"], "proxy[first]");
    assert_eq!(trace["rules"][0]["id"], "exception");
    assert_eq!(trace["rules"][0]["decisive"], true);
    assert_eq!(trace["rules"][3]["id"], "regular");
    assert_eq!(explain(&store, "site.example:80")?["decision"], "direct");
    let unmatched = explain(&store, "198.51.100.1:80")?;
    assert_eq!(unmatched["decision"], "proxy[first]");
    let rules = unmatched["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    assert!(rules.iter().all(|rule| rule["matched"] == false));

    config.routing.rules[1].enabled = false;
    config.routing.mode = TunnelMode::Direct;
    store.save(&config)?;
    assert_eq!(explain(&store, "198.51.100.1:80")?["decision"], "direct");
    let trace = explain(&store, "site.example:443")?;
    assert_eq!(trace["decision"], "direct");
    assert_eq!(trace["rules"][1]["decisive"], true);
    Ok(())
}
