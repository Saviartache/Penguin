//! Проверка формата Xray через настоящую схему VLESS, без подключения к сети.

use std::sync::Arc;

use penguin_config::RootConfig;
use penguin_config::schema::{SubscriptionBatch, SubscriptionSettings};
use penguin_engine::direct::SystemDialer;
use penguin_engine::outbounds::{FEATURES, OutboundPool};
use penguin_subscription::feed;
use serde_json::json;

fn response() -> serde_json::Value {
    json!([{
        "remarks": "🇫🇮 Финляндия",
        "outbounds": [
            {
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "vpn.example.org", "port": 443,
                    "users": [{
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "encryption": "none", "flow": "xtls-rprx-vision"
                    }]
                }]},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "tcpSettings": {"header": {"type": "none"}},
                    "realitySettings": {
                        "serverName": "www.example.org", "fingerprint": "chrome",
                        "publicKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                        "shortId": "1234abcd", "spiderX": "/"
                    }
                }
            },
            {"tag": "block", "protocol": "blackhole"}
        ]
    }])
}

#[test]
fn xray_profiles_survive_json_and_validate_with_the_registered_protocol() {
    let id = feed::source_id("https://sub.example.org/secret");
    let batch = SubscriptionBatch {
        profiles: feed::parse(response().to_string().as_bytes(), &id).expect("Xray JSON"),
        id,
        partial: false,
        settings: SubscriptionSettings::default(),
    };
    let wire = serde_json::to_string(&batch).expect("ответ CLI");
    assert!(!wire.contains("secret"));
    let decoded: SubscriptionBatch = serde_json::from_str(&wire).expect("приём в окне");
    let mut config = RootConfig::default();
    config.set_subscription(decoded.id, decoded.settings);
    config.merge_subscription(decoded.profiles, false);
    penguin_config::validate::validate(&config).expect("настройки");
    assert_eq!(config.profiles.len(), 1);
    let mut profile = config.profiles.remove(0);
    assert_eq!(profile.country.as_deref(), Some("FI"));
    assert_eq!(profile.outbound.protocol, "vless");
    let pool = OutboundPool::new(Arc::new(SystemDialer::bootstrapped(&config.dns)));
    // В standalone-сборке CLI движок может содержать только Hysteria 2.
    assert_eq!(
        pool.validate(&profile).is_ok(),
        FEATURES.split(',').any(|feature| feature == "vless")
    );
    profile.outbound.params["reality"]["short_id"] = json!("odd");
    assert!(pool.validate(&profile).is_err());
}
