//! Реальные адреса подписки при работающем перехвате DNS.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use penguin_core::address::SocketAddress;
use penguin_core::public_ip::public;
use penguin_dns::config::Upstream;
use penguin_dns::upstream::dot::DOT_PORT;
use penguin_dns::{BootstrapResolver, DnsConfig, FakeIpPool, SystemResolver};
use penguin_engine::direct::SystemDialer;
use penguin_ipc::client::{ANSWER_TIMEOUT, Client};
use penguin_ipc::schema::{Request, Response};
use penguin_subscription::remote::TunnelDns;

struct SubscriptionDns {
    pool: FakeIpPool,
    upstreams: Vec<Upstream>,
    recovery: Option<Recovery>,
}

struct Recovery {
    id: String,
    channel: Mutex<Option<Client>>,
}

impl Recovery {
    fn prepare(&self, targets: Vec<SocketAddr>) {
        let request = Request::SubscriptionRoute {
            id: self.id.clone(),
            targets,
        };
        let Ok(mut channel) = self.channel.lock() else {
            return;
        };
        *channel = None;
        let started = std::time::Instant::now();
        let result = crate::settings::exchange_open(request, ANSWER_TIMEOUT);
        if let Ok((client, Response::Ok)) = result {
            *channel = Some(client);
        }
        let code = if channel.is_some() {
            "ok"
        } else {
            "unavailable"
        };
        tracing::info!(
            stage = "subscription_route",
            elapsed_ms = started.elapsed().as_millis() as u64,
            success = channel.is_some(),
            code,
            "запрошен маршрут восстановления подписки"
        );
    }
}

pub(super) fn resolver(config: &DnsConfig, recovery: Option<&str>) -> Option<Arc<dyn TunnelDns>> {
    let pool = FakeIpPool::parse(&config.fake_ip_range).ok()?;
    // UDP/53 снова перехватит тоннель. Не меняем выбранных пользователем поставщиков.
    let upstreams = config
        .upstreams
        .iter()
        .filter(|server| matches!(server, Upstream::Tls { .. }))
        .cloned()
        .collect();
    let recovery = recovery.map(|id| Recovery {
        id: id.to_owned(),
        channel: Mutex::default(),
    });
    Some(Arc::new(SubscriptionDns {
        pool,
        upstreams,
        recovery,
    }))
}

fn dot_targets(upstreams: &[Upstream]) -> Vec<SocketAddr> {
    let mut targets = Vec::new();
    for upstream in upstreams {
        let Upstream::Tls { address, .. } = upstream else {
            continue;
        };
        let Some(target) = SocketAddress::parse_or_port(address.trim(), DOT_PORT)
            .ok()
            .and_then(|addr| addr.as_socket_addr())
        else {
            continue;
        };
        if target.port() != 0 && public(target.ip()) && !targets.contains(&target) {
            targets.push(target);
            // Служба принимает максимум 16 пар IP:порт за один запрос.
            if targets.len() == 16 {
                break;
            }
        }
    }
    targets
}

impl TunnelDns for SubscriptionDns {
    fn is_fake(&self, ip: IpAddr) -> bool {
        matches!(ip.to_canonical(), IpAddr::V4(v4) if self.pool.contains(v4))
    }

    fn lookup(&self, host: &str, timeout: Duration) -> Vec<IpAddr> {
        if self.upstreams.is_empty() {
            return Vec::new();
        }
        if let Some(recovery) = &self.recovery {
            let targets = dot_targets(&self.upstreams);
            if !targets.is_empty() {
                recovery.prepare(targets);
            }
        }
        let sockets = Arc::new(SystemDialer::new(Arc::new(SystemResolver)));
        let Ok(dns) = BootstrapResolver::from_config(&self.upstreams, sockets) else {
            return Vec::new();
        };
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return Vec::new();
        };
        runtime.block_on(async {
            tokio::time::timeout(timeout, dns.resolve_upstreams(host))
                .await
                .unwrap_or_default()
        })
    }

    fn prepare_https(&self, addresses: &[SocketAddr]) {
        if let Some(recovery) = &self.recovery {
            recovery.prepare(addresses.to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_recovery_uses_unique_public_endpoints_and_the_default_port() {
        let upstreams = [
            " 1.1.1.1 ",
            "1.1.1.1",
            "127.0.0.1:853",
            "dns.example",
            "8.8.8.8:0",
            " [2606:4700:4700::1111]:8853 ",
        ]
        .map(|address| Upstream::Tls {
            address: address.into(),
            server_name: "dns.example".into(),
        });
        assert_eq!(
            dot_targets(&upstreams),
            [
                SocketAddr::from(([1, 1, 1, 1], DOT_PORT)),
                "[2606:4700:4700::1111]:8853".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn custom_pool_is_respected_without_using_plain_dns() {
        let config = DnsConfig {
            fake_ip_range: "198.19.0.0/16".into(),
            upstreams: vec![Upstream::Udp {
                address: "127.0.0.1:53".into(),
            }],
            ..Default::default()
        };
        let dns = resolver(&config, None).expect("configured range");
        assert!(dns.is_fake("198.19.0.27".parse().unwrap()));
        assert!(dns.is_fake("::ffff:198.19.0.27".parse().unwrap()));
        assert!(!dns.is_fake("198.18.0.27".parse().unwrap()));
        assert!(dns.lookup("localhost", Duration::from_secs(1)).is_empty());
    }
}
