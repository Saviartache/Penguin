//! Разрешение назначения для правил подписки. Настройки системного DNS не меняются.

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
        if config.routing.mode == TunnelMode::Block
            || !config.subscriptions.values().any(|s| {
                s.use_routing
                    && s.routing
                        .as_ref()
                        .is_some_and(|r| r.strategy != DomainStrategy::AsIs)
            })
        {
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
                    "нет защищённого DNS для правил подписки"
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
