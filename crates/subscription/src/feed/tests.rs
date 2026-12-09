use penguin_core::base64;
use serde_json::{Value, json};

use super::*;

const ID: &str = "https-test";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

#[test]
fn mihomo_yaml_and_xray_import_the_same_reality_server() {
    let yaml = format!(
        r#"mixed-port: 7890
proxies:
  - {{name: Ignored, type: trojan, server: unrelated.example, port: 443}}
  - name: "🇳🇱 Нидерланды"
    type: vless
    server: vpn.example
    port: 443
    uuid: {UUID}
    network: tcp
    flow: xtls-rprx-vision
    tls: true
    servername: www.example.org
    client-fingerprint: firefox
    reality-opts: {{public-key: {KEY}, short-id: ab12}}
rules: [MATCH,DIRECT]
"#
    );
    let expected = parse(config().to_string().as_bytes(), ID).expect("Xray");
    let (servers, json) = parse_with_format(yaml.as_bytes(), ID).expect("Mihomo");
    assert_eq!(servers, expected);
    assert!(!json);
    let encoded = base64::encode(yaml.as_bytes());
    assert_eq!(parse(encoded.as_bytes(), ID).unwrap(), expected);
    for bad in [
        yaml.replace("tls: true", "tls: false"),
        yaml.replace("port: 443", "port: 65536"),
        yaml.replace("network: tcp", "network: grpc"),
        yaml.replace("short-id: ab12", "short-id: xyz"),
        yaml.replace(KEY, "secret"),
        format!("{yaml}\nproxies: []"),
    ] {
        assert!(parse(bad.as_bytes(), ID).is_err());
    }
}

// Синтетический ответ Xray, без данных реальной подписки.
fn config() -> Value {
    json!({
        "remarks": "🇳🇱 Нидерланды",
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {
                "protocol": "vless", "tag": "proxy",
                "settings": {"vnext": [{
                    "address": "vpn.example", "port": 443,
                    "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]
                }]},
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {
                        "serverName": "www.example.org", "publicKey": KEY,
                        "fingerprint": "firefox", "shortId": "ab12", "spiderX": "/"
                    }
                }
            }
        ],
        "routing": {"rules": [{"outboundTag": "direct"}]}
    })
}

fn link() -> String {
    format!(
        "vless://{UUID}@[2001:db8::1]:443?security=reality&type=tcp&encryption=none&pbk={KEY}&sid=ab12&fp=safari&sni=www.example.org#🇩🇪%20Berlin%201"
    )
}

#[test]
fn imports_only_vless_reality_without_foreign_routing() {
    let rows = parse(config().to_string().as_bytes(), ID).expect("профиль");
    assert_eq!(rows.len(), 1);
    let profile = &rows[0];
    assert_eq!(profile.name, "Нидерланды");
    assert_eq!(profile.country.as_deref(), Some("NL"));
    assert_eq!(profile.subscription.as_deref(), Some(ID));
    assert_eq!(profile.outbound.protocol, "vless");
    assert_eq!(
        profile.outbound.params,
        json!({
            "server": "vpn.example:443", "uuid": UUID, "flow": "xtls-rprx-vision",
            "security": "reality", "transport": "tcp",
            "reality": {
                "server_name": "www.example.org", "public_key": KEY,
                "fingerprint": "firefox", "short_id": "ab12"
            }
        })
    );
    assert!(!format!("{profile:?}").contains(UUID));
}

#[test]
fn flat_xray_settings_and_aliases_preserve_identity_across_rotation() {
    let old = parse(config().to_string().as_bytes(), ID).expect("старый");
    let mut next = config();
    let node = &mut next["outbounds"][1];
    node["settings"] = json!({
        "address": "2001:db8::1", "port": "8443",
        "id": "09de13ce-dc25-41f2-bf93-fda58bebc771", "encryption": "none"
    });
    node["streamSettings"] = json!({
        "network": "raw", "security": "reality",
        "realitySettings": {"password": KEY, "serverName": "www.example.org"}
    });
    let mut other = config();
    other["remarks"] = json!("Sweden 🇸🇪");
    let body = json!([other, next]).to_string();
    let rows = parse(body.as_bytes(), ID).expect("новый");
    assert_eq!(rows[0].country.as_deref(), Some("SE"));
    assert_eq!(rows[1].id, old[0].id);
    assert_eq!(rows[1].outbound.params["server"], "[2001:db8::1]:8443");
    assert!(rows[1].outbound.params.get("flow").is_none());
    assert_ne!(parse(body.as_bytes(), "b").unwrap()[1].id, old[0].id);
}

#[test]
fn links_work_as_text_and_wrapped_base64() {
    let body = format!("#profile-title: test\r\n{}\r\n{}\n", link(), link());
    let rows = parse(body.as_bytes(), ID).expect("ссылки");
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].id, rows[1].id);
    assert_eq!(rows[0].country.as_deref(), Some("DE"));
    assert_eq!(rows[0].name, "Berlin 1");
    assert_eq!(rows[0].outbound.params["reality"]["fingerprint"], "safari");
    let mut encoded = base64::encode(body.as_bytes());
    encoded.insert(10, '\n');
    assert_eq!(rows, parse(encoded.as_bytes(), ID).unwrap());
}

#[test]
fn broken_entry_never_replaces_working_profiles_with_a_partial_result() {
    let root = "/outbounds/1";
    for (field, invalid) in [
        ("/settings/vnext/0/users/0/id", json!("secret")),
        ("/settings/vnext/0/users/0/flow", json!("unsupported")),
        ("/settings/vnext/0/address", json!("a.example/b")),
        ("/settings/vnext/0/port", json!(0)),
        ("/settings/vnext/0/port", json!(65536)),
        ("/streamSettings/realitySettings/shortId", json!("a")),
        ("/streamSettings/realitySettings/shortId", json!("x猫")),
        ("/streamSettings/realitySettings/publicKey", json!("bad")),
        ("/streamSettings/realitySettings/serverName", json!("")),
    ] {
        let mut bad = config();
        *bad.pointer_mut(&format!("{root}{field}")).unwrap() = invalid;
        let body = json!([config(), bad]).to_string();
        let err = parse(body.as_bytes(), ID).expect_err(field);
        assert!(!format!("{err:?} {err}").contains("secret"));
    }
}

#[test]
fn rejects_empty_oversized_and_incompatible_responses() {
    for invalid in ["", "[]", "{}", "<html>error", "vless://%", "vmess://xxx"] {
        assert!(parse(invalid.as_bytes(), ID).is_err());
    }
    for unsupported in ["security=tls", "security=reality&type=grpc"] {
        let body = link().replace("security=reality&type=tcp", unsupported);
        assert!(parse(body.as_bytes(), ID).is_err());
    }
    assert!(parse(&vec![0; MAX_BODY_BYTES + 1], ID).is_err());
    let repeated = format!("{}\n", link()).repeat(513);
    assert!(parse(repeated.as_bytes(), ID).is_err());
}

#[test]
fn source_id_never_contains_the_url() {
    assert_eq!(source_id("abc"), "https-ba7816bf8f01cfea414140de5dae2223");
    assert_ne!(
        source_id("https://a.example"),
        source_id("https://b.example")
    );
}

#[test]
fn omitted_link_sni_uses_domain_but_never_an_ip_or_explicit_empty_name() {
    let domain = link().replace("[2001:db8::1]", "vpn.example");
    let default = domain.replace("&sni=www.example.org", "");
    let rows = parse(default.as_bytes(), ID).expect("SNI домена");
    assert_eq!(
        rows[0].outbound.params["reality"]["server_name"],
        "vpn.example"
    );
    for bad in [
        domain.replace("&sni=www.example.org", "&sni="),
        link().replace("&sni=www.example.org", ""),
        link().replace("#", "&pqv=unsupported#"),
        link().replace("#", "&security=none#"),
        link().replace("%20", "%FF"),
        link().replace("%20", "%ZZ"),
    ] {
        assert!(parse(bad.as_bytes(), ID).is_err());
    }
}

#[test]
fn standalone_outbounds_and_base64_json_do_not_import_incompatible_carriers() {
    let mut second = config()["outbounds"][1].clone();
    second["streamSettings"]["network"] = json!("xhttp");
    let body = json!({"configs": [config()["outbounds"][1], second]});
    let encoded = base64::encode_url(body.to_string().as_bytes());
    let rows = parse(encoded.as_bytes(), ID).expect("JSON в обёртке");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "proxy");
}

#[test]
fn unnamed_servers_do_not_expose_hosts_and_keep_ids_on_rotation() {
    let url = link();
    let (anonymous, _) = url.split_once('#').expect("фрагмент");
    let body = format!("{anonymous}\n{anonymous}");
    let rows = parse(body.as_bytes(), ID).expect("без имён");
    assert_eq!(rows[0].name, "VLESS 1");
    assert_eq!(rows[1].name, "VLESS 2");
    let next = body.replace("[2001:db8::1]", "rotated.example.org");
    let rotated = parse(next.as_bytes(), ID).expect("после ротации");
    assert_eq!(rows[0].id, rotated[0].id);
    assert_eq!(rows[1].id, rotated[1].id);
}

#[test]
fn format_is_identified_after_removing_the_base64_wrapper() {
    for (text, json) in [(config().to_string(), true), (link(), false)] {
        let encoded = base64::encode_url(text.as_bytes());
        for body in [text, encoded] {
            let (profiles, is_json) = parse_with_format(body.as_bytes(), ID).expect("подписка");
            assert_eq!(is_json, json);
            assert_eq!(profiles, parse(body.as_bytes(), ID).unwrap());
        }
    }
}
