//! Реальные адреса подписки при работающем перехвате DNS.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use penguin_dns::config::Upstream;
use penguin_dns::{BootstrapResolver, DnsConfig, FakeIpPool, SystemResolver};
use penguin_engine::direct::SystemDialer;
use penguin_subscription::remote::TunnelDns;

struct SubscriptionDns {
    pool: FakeIpPool,
    upstreams: Vec<Upstream>,
}

pub(super) fn resolver(config: &DnsConfig) -> Option<Arc<dyn TunnelDns>> {
    let pool = FakeIpPool::parse(&config.fake_ip_range).ok()?;
    // UDP/53 снова перехватит тоннель. Не меняем выбранных пользователем поставщиков.
    let upstreams = config
        .upstreams
        .iter()
        .filter(|server| matches!(server, Upstream::Tls { .. }))
        .cloned()
        .collect();
    Some(Arc::new(SubscriptionDns { pool, upstreams }))
}

impl TunnelDns for SubscriptionDns {
    fn is_fake(&self, ip: IpAddr) -> bool {
        matches!(ip.to_canonical(), IpAddr::V4(v4) if self.pool.contains(v4))
    }

    fn lookup(&self, host: &str, timeout: Duration) -> Vec<IpAddr> {
        if self.upstreams.is_empty() {
            return Vec::new();
        }
        // Без protect_with: DoT следует обычному маршруту, в том числе через тоннель.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_pool_is_respected_without_using_plain_dns() {
        let config = DnsConfig {
            fake_ip_range: "198.19.0.0/16".into(),
            upstreams: vec![Upstream::Udp {
                address: "127.0.0.1:53".into(),
            }],
            ..Default::default()
        };
        let dns = resolver(&config).expect("configured range");
        assert!(dns.is_fake("198.19.0.27".parse().unwrap()));
        assert!(dns.is_fake("::ffff:198.19.0.27".parse().unwrap()));
        assert!(!dns.is_fake("198.18.0.27".parse().unwrap()));
        assert!(dns.lookup("localhost", Duration::from_secs(1)).is_empty());
    }
}
