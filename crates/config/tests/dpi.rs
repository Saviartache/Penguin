//! Обход DPI в сетевых настройках и совместимость со старыми профилями.

use std::path::Path;

use penguin_config::ConfigStore;

#[test]
fn legacy_dpi_keeps_identity_and_does_not_change_vpn_connections() {
    let raw = r#"
        version = 3
        active_profile = "old"
        [[profiles]]
        id = "old"
        name = "Без сервера"
        [profiles.outbound]
        protocol = "dpi"
        [profiles.outbound.desync]
        strategy = "disorder"
        split_pos = ["1", "midsld"]
        delay_ms = 3
        ttl = 0
    "#;
    let config = ConfigStore::parse(raw, Path::new("config.toml")).expect("старый формат");
    let profile = config.active().expect("выбор сохранён");
    assert_eq!(profile.id.as_str(), "old");
    assert_eq!(profile.outbound.protocol, "direct");
    let value = serde_json::to_value(&config).expect("JSON");
    let dpi = &value["network"]["dpi"];
    assert_eq!(dpi["enabled"], true);
    assert_eq!(dpi["direct_only"], true);
    assert_eq!(dpi["strategy"], "disorder");
    assert_eq!(dpi["split_pos"], serde_json::json!(["1", "midsld"]));
    assert_eq!(dpi["ttl"], 3);
    assert_eq!(dpi["delay_ms"], 3);
    let saved = toml::to_string(&config).expect("TOML");
    assert_eq!(
        ConfigStore::parse(&saved, Path::new("config.toml")).ok(),
        Some(config)
    );
}

#[test]
fn migration_prefers_the_active_profile_and_respects_an_explicit_opt_out() {
    let raw = r#"
        version = 3
        active_profile = "second"
        [[profiles]]
        id = "first"
        name = "Первый"
        [profiles.outbound]
        protocol = "dpi"
        [[profiles]]
        id = "second"
        name = "Второй"
        [profiles.outbound]
        protocol = "dpi"
        [profiles.outbound.desync]
        split_pos = ["sld+2"]
    "#;
    let parse = |text| ConfigStore::parse(text, Path::new("config.toml")).expect("миграция");
    let migrated = parse(raw);
    assert_eq!(migrated.network.dpi.split_pos, ["sld+2"]);
    for profile in &migrated.profiles {
        assert_eq!(profile.outbound.protocol, "direct");
    }
    let disabled = parse(&format!("{raw}\n[network.dpi]\nenabled = false"));
    assert!(!disabled.network.dpi.enabled);
    assert_eq!(disabled.network.dpi, Default::default());
}

#[test]
fn network_dpi_is_optional_and_validated_before_save() {
    let parse = |fields: &str| {
        ConfigStore::parse(
            &format!("version = 3\n[network.dpi]\n{fields}"),
            Path::new("config.toml"),
        )
    };
    assert!(parse("enabled = true\nstrategy = 'tls_record'").is_ok());
    for bad in [
        "ttl = 0",
        "delay_ms = 101",
        "strategy = 'fake'",
        "http_case = 'other'",
        "split_pos = ['host*3']",
        "split_pos = ['0']",
        "split_pos = ['1','2','3','4','5','6','7','8','9']",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
