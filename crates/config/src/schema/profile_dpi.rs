//! Совместимость первой посылки с обходом DPI.

use std::net::IpAddr;

use penguin_core::dpi::{DpiSettings, DpiStrategy};
use serde_json::Value;

use super::outbound::RawOutbound;
use super::profile::Profile;

/// Возможности внешнего транспорта, вычисленные при сборке профиля.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DpiSupport {
    /// Подходящего открытого приветствия нет.
    Unsupported,
    /// Прямой выход с определением HTTP Host или TLS SNI на каждом соединении.
    Direct,
    /// TLS поверх TCP.
    Tls,
    /// Границы записей uTLS должны сохраняться.
    Reality,
}

impl DpiSupport {
    /// Учитывает выбор пользователя без изменения сохранённых настроек.
    pub fn allows(self, dpi: &DpiSettings) -> bool {
        dpi.enabled && (!dpi.direct_only || self == Self::Direct) && self.supports(dpi.strategy)
    }

    fn supports(self, strategy: DpiStrategy) -> bool {
        match self {
            Self::Unsupported => false,
            Self::Direct | Self::Tls => true,
            Self::Reality => strategy != DpiStrategy::TlsRecord,
        }
    }
}

impl Profile {
    /// Может ли выбранный перенос отправить подходящее приветствие по TCP.
    /// У прямого выхода имя проверяется у каждого сайта, у Pingwin Auto — только на ветке TCP.
    pub fn dpi_support(&self) -> DpiSupport {
        let out = &self.outbound;
        let protocol = out.protocol.as_str();
        let transport = out.field("transport");
        let security = setting(out.field("security"), "tls");
        let carrier = setting(transport, "tcp");
        let tcp = matches!(carrier, "tcp" | "grpc");
        let supported = match protocol {
            "direct" => return DpiSupport::Direct,
            "anytls" | "http2" | "socks5-tls" => true,
            "pingwin" => matches!(setting(transport, "auto"), "auto" | "tcp"),
            "trusttunnel" => setting(transport, "h2") == "h2",
            "trojan" => tcp,
            // С Reality даже XHTTP идёт по HTTP/2. Границы записей uTLS оставляем как есть.
            "vless" if security == "reality" => {
                return if (tcp || carrier == "xhttp")
                    && out.params["reality"]["server_name"]
                        .as_str()
                        .is_some_and(dns_name)
                {
                    DpiSupport::Reality
                } else {
                    DpiSupport::Unsupported
                };
            }
            "vless" | "vmess" => tcp && security == "tls",
            _ => false,
        };
        if supported && has_sni(out) {
            DpiSupport::Tls
        } else {
            DpiSupport::Unsupported
        }
    }
}

fn setting<'a>(field: Option<&'a Value>, default: &'a str) -> &'a str {
    field.map_or(default, |v| v.as_str().unwrap_or_default())
}

fn has_sni(out: &RawOutbound) -> bool {
    let sni = if out.protocol == "pingwin" {
        out.field("sni")
    } else {
        out.field("tls").and_then(|tls| tls.get("sni"))
    };
    if let Some(name) = sni.and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        return dns_name(name);
    }
    out.field("server")
        .and_then(Value::as_str)
        .and_then(|server| server.rsplit_once(':'))
        .is_some_and(|(host, _)| dns_name(host))
}

fn dns_name(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.');
    name.contains('.') && !name.contains(':') && name.parse::<IpAddr>().is_err()
}

#[cfg(test)]
mod tests {
    use penguin_core::dpi::DpiSettings;
    use penguin_core::dpi::DpiStrategy::{Disorder, Multisplit, TlsRecord};
    use serde_json::{Value, json};

    use crate::schema::outbound::RawOutbound;
    use crate::schema::profile::Profile;

    fn profile(protocol: &str, mut params: Value) -> Profile {
        if protocol != "direct" && params.get("server").is_none() {
            params["server"] = json!("vpn.example.org:443");
        }
        Profile::new("test", "Test", RawOutbound::new(protocol, params))
    }

    fn check(protocol: &str, params: Value, expected: bool) {
        let p = profile(protocol, params);
        for strategy in [Multisplit, Disorder, TlsRecord] {
            assert_eq!(
                p.dpi_support().supports(strategy),
                expected,
                "{protocol} {strategy:?}"
            );
        }
    }

    #[test]
    fn changing_profiles_does_not_change_the_saved_preference() {
        let direct = profile("direct", json!({}));
        let vpn = profile("trojan", json!({}));
        let quic = profile("tuic", json!({}));
        let mut dpi = DpiSettings::default();
        assert!(!direct.dpi_support().allows(&dpi));
        assert!(!vpn.dpi_support().allows(&dpi));
        dpi.enabled = true;
        dpi.direct_only = true;
        assert!(direct.dpi_support().allows(&dpi));
        assert!(!vpn.dpi_support().allows(&dpi));
        dpi.direct_only = false;
        assert!(vpn.dpi_support().allows(&dpi));
        assert!(!quic.dpi_support().allows(&dpi));
        assert!(vpn.dpi_support().allows(&dpi));
    }

    #[test]
    fn defaults_match_the_outer_transport() {
        for protocol in [
            "direct",
            "pingwin",
            "anytls",
            "http2",
            "socks5-tls",
            "trojan",
            "trusttunnel",
            "vless",
            "vmess",
        ] {
            check(protocol, json!({}), true);
        }
        for protocol in [
            "http3",
            "hysteria2",
            "juicity",
            "masque",
            "masque-ip",
            "tuic",
            "wireguard",
            "socks5",
            "shadowsocks",
            "i2p",
            "unknown",
        ] {
            check(protocol, json!({}), false);
        }
    }

    #[test]
    fn only_a_tcp_leg_with_tls_can_carry_a_client_hello() {
        for protocol in ["vless", "vmess", "trojan"] {
            check(protocol, json!({"transport":"grpc"}), true);
            check(protocol, json!({"transport":"xhttp"}), false);
            check(protocol, json!({"transport":"ws"}), false);
        }
        for protocol in ["vless", "vmess"] {
            check(protocol, json!({"security":"none"}), false);
            check(protocol, json!({"security":"unknown"}), false);
        }
        check("pingwin", json!({"transport":"auto"}), true);
        check("pingwin", json!({"transport":"tcp"}), true);
        check("pingwin", json!({"transport":"quic"}), false);
        check("trusttunnel", json!({"transport":"h2"}), true);
        check("trusttunnel", json!({"transport":"h3"}), false);
    }

    #[test]
    fn reality_uses_tcp_even_for_xhttp_and_keeps_its_record_intact() {
        for transport in ["tcp", "grpc", "xhttp"] {
            let p = profile(
                "vless",
                json!({
                    "server": "192.0.2.1:443", "transport": transport, "security": "reality",
                    "reality": {"server_name": "cover.example.org"}
                }),
            );
            assert!(p.dpi_support().supports(Multisplit));
            assert!(p.dpi_support().supports(Disorder));
            assert!(!p.dpi_support().supports(TlsRecord));
        }
    }

    #[test]
    fn an_ip_address_needs_an_explicit_dns_name() {
        check("trojan", json!({"server":"[2001:db8::1]:443"}), false);
        check("http2", json!({"server":"192.0.2.1:443"}), false);
        check("http2", json!({"tls":{"sni":"192.0.2.1"}}), false);
        check(
            "http2",
            json!({"server":"192.0.2.1:443","tls":{"sni":"vpn.example.org"}}),
            true,
        );
        check(
            "pingwin",
            json!({"server":"192.0.2.1:443","sni":"vpn.example.org"}),
            true,
        );
    }
}
