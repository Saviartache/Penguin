//! Разрешение назначения для правил маршрутизации. Настройки системного DNS не меняются.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use penguin_config::RootConfig;
use penguin_config::schema::DomainStrategy;
use penguin_config::schema::routing::TunnelMode;
use penguin_dns::config::Upstream;
use penguin_dns::message::{self, RecordType};
use penguin_dns::{DnsHijacker, DnsMode, DnsResult};
use penguin_router::{FlowContext, Router};
use tokio::sync::Semaphore;

/// Один кэш ответов и ограничение параллелизма на все конвейеры движка.
pub struct RoutingDns {
    resolver: ArcSwapOption<DnsHijacker>,
    slots: Semaphore,
}

impl RoutingDns {
    /// Использует только защищённые апстримы из настроек Penguin.
    pub fn new(config: &RootConfig) -> Self {
        Self {
            resolver: ArcSwapOption::from(Self::prepare(config)),
            slots: Semaphore::new(64),
        }
    }

    pub(crate) fn prepare(config: &RootConfig) -> Option<Arc<DnsHijacker>> {
        let manual = config
            .routing
            .rules
            .iter()
            .any(|rule| rule.enabled && rule.when.uses_ip());
        let provider = config.routing.mode != TunnelMode::Block
            && config.subscriptions.values().any(|s| {
                s.use_routing
                    && s.routing
                        .as_ref()
                        .is_some_and(|r| r.strategy != DomainStrategy::AsIs)
            });
        if !manual && !provider {
            return None;
        }
        let mut dns = config.dns.clone();
        dns.mode = DnsMode::Resolve;
        // Запрос к UDP/53 снова перехватит FakeIP.
        dns.upstreams.retain(|u| matches!(u, Upstream::Tls { .. }));
        DnsHijacker::new(&dns)
            .map(Arc::new)
            .inspect_err(|_| {
                tracing::warn!(
                    stage = "routing_dns",
                    code = "unavailable",
                    "нет защищённого DNS для правил маршрутизации"
                );
            })
            .ok()
    }

    pub(crate) fn install(&self, resolver: Option<Arc<DnsHijacker>>) {
        self.resolver.store(resolver);
    }

    /// Дополняет контекст, только если имя не дало решения до первого нужного IP-правила.
    pub async fn resolve(&self, router: &Router, flow: &mut FlowContext) {
        if !router.needs_ip(flow) {
            return;
        }
        let (Some(host), Some(dns)) = (flow.domain(), self.resolver.load_full()) else {
            return;
        };
        let started = Instant::now();
        let lookup = async {
            let _slot = self.slots.acquire().await.ok()?;
            let addresses = addresses(&dns, host).await.ok()?;
            router.choose_ip(flow, &addresses)
        };
        let result = tokio::time::timeout(Duration::from_secs(4), lookup).await;
        if !matches!(result, Ok(Some(_))) {
            tracing::debug!(
                stage = "routing_dns",
                code = if result.is_err() { "timeout" } else { "no_ip" },
                elapsed_ms = started.elapsed().as_millis() as u64,
                "для проверки правил доступно только имя"
            );
        }
        flow.resolved_ip = result.ok().flatten();
    }
}

async fn addresses(dns: &DnsHijacker, host: &str) -> DnsResult<Vec<IpAddr>> {
    for kind in [RecordType::A, RecordType::AAAA] {
        let query = message::build_query(host, kind, message::random_id())?;
        let response = dns.handle(&query).await?;
        let mut addresses = message::extract_addresses(&response)?;
        if !addresses.is_empty() {
            addresses.truncate(32);
            return Ok(addresses);
        }
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use penguin_core::network::Network;
    use penguin_router::ResolvedDecision;
    use serde_json::json;

    use super::*;
    use crate::Engine;

    #[tokio::test]
    async fn manual_ip_exception_resolves_a_domain_even_in_block_mode() {
        let mut config = RootConfig::default();
        config.routing.mode = TunnelMode::Block;
        config.routing.rules = serde_json::from_value(json!([{
            "id": "local", "action": "direct",
            "when": {"all": [{"dest_ip": ["192.0.2.0/24"]}, {"dest_port": [443]}]}
        }]))
        .unwrap();
        let ip = "192.0.2.5".parse().unwrap();
        config.dns.hosts.insert("routing.example".into(), ip);
        let engine = Engine::new(config.clone()).unwrap();
        let mut flow = FlowContext::to_target(
            Network::Tcp,
            "127.0.0.1:1234".parse().unwrap(),
            "routing.example:443".parse().unwrap(),
        );
        engine.resolve_for_rules(&mut flow).await;
        assert_eq!(flow.resolved_ip, Some(ip));
        assert_eq!(
            engine.router().resolve(&flow).decision,
            ResolvedDecision::Direct
        );

        config.routing.rules[0].enabled = false;
        assert!(RoutingDns::prepare(&config).is_none());
        engine.reload(config).unwrap();
        flow.resolved_ip = None;
        engine.resolve_for_rules(&mut flow).await;
        assert_eq!(flow.resolved_ip, None);
        assert_eq!(
            engine.router().resolve(&flow).decision,
            ResolvedDecision::Block
        );
    }
}
