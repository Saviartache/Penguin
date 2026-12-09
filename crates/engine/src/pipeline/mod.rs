//! Обработка одного соединения от приёма до закрытия.
//!
//! ```text
//!   входящая точка (SOCKS5 / HTTP / TUN)
//!         │  «хочу соединиться с X»
//!         ▼
//!   кто владелец? ──► penguin-process
//!         ▼
//!   куда вести? ────► penguin-router
//!         ▼
//!   ┌─ Tunnel ─► направление из пула ─► протокол
//!   ├─ Direct ─► прямой выход
//!   └─ Block ──► отказ
//!         ▼
//!   поток с учётом трафика — обратно входящей точке
//! ```

pub mod copy;
pub mod live;
pub mod revocable;
pub mod tcp;
pub mod udp;

use std::sync::Arc;

use async_trait::async_trait;
use penguin_core::id::OutboundId;
use penguin_core::id::RuleId;
use penguin_inbound::inbound::{InboundHandler, InboundRequest};
use penguin_process::resolver::FlowOwnerResolver;
use penguin_proto::datagram::ProxyDatagram;
use penguin_proto::error::ProtocolError;
use penguin_proto::outbound::Outbound;
use penguin_proto::stream::ProxyStream;
use penguin_router::context::FlowContext;
use penguin_router::decision::{Reason, ResolvedDecision, Verdict};
use penguin_router::engine::Router;

use crate::events::{Event, EventBus};

use crate::metrics::counters::Metrics;
use crate::outbounds::OutboundPool;
use crate::pipeline::copy::{Metered, MeteredDatagram};
use crate::pipeline::live::LiveFlows;
use crate::pipeline::revocable::{RevocableDatagram, RevocableStream};

/// Сборка клиента: маршрутизатор, направления, учёт.
pub struct Pipeline {
    router: Arc<Router>,
    routing_dns: Option<Arc<crate::routing::RoutingDns>>,
    outbounds: Arc<OutboundPool>,
    processes: Arc<dyn FlowOwnerResolver>,
    metrics: Arc<Metrics>,
    /// Живые соединения: после смены правил обрываются те, чьё решение изменилось.
    flows: Arc<LiveFlows>,
    /// Искать ли владельца соединения (системный вызов на каждое).
    resolve_process: bool,
    /// Шина решений; в проверках её нет.
    events: Option<EventBus>,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("router", &self.router)
            .field("resolve_process", &self.resolve_process)
            .finish_non_exhaustive()
    }
}

impl Pipeline {
    /// Собирает конвейер.
    pub fn new(
        router: Arc<Router>,
        outbounds: Arc<OutboundPool>,
        processes: Arc<dyn FlowOwnerResolver>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            router,
            routing_dns: None,
            outbounds,
            processes,
            metrics,
            flows: LiveFlows::new(),
            resolve_process: true,
            events: None,
        }
    }

    /// Общий с движком реестр живых соединений.
    pub fn with_flows(mut self, flows: Arc<LiveFlows>) -> Self {
        self.flows = flows;
        self
    }

    /// Подключает кэш DNS для маршрутов подписки.
    pub fn with_routing_dns(mut self, dns: Arc<crate::routing::RoutingDns>) -> Self {
        self.routing_dns = Some(dns);
        self
    }

    async fn route(&self, request: &InboundRequest) -> (FlowContext, Verdict) {
        let mut flow = self.context_of(request);
        if let Some(dns) = &self.routing_dns {
            dns.resolve(&self.router, &mut flow).await;
        }
        let verdict = self.router.resolve(&flow);
        self.announce(&flow, &verdict);
        (flow, verdict)
    }

    /// Куда сообщать о решениях по соединениям.
    pub fn with_events(mut self, events: EventBus) -> Self {
        self.events = Some(events);
        self
    }

    /// Включает или выключает поиск владельца соединения.
    pub fn with_process_lookup(mut self, enabled: bool) -> Self {
        self.resolve_process = enabled;
        self
    }

    /// Учёт трафика.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Маршрутизатор.
    pub fn router(&self) -> &Arc<Router> {
        &self.router
    }

    /// Собирает контекст соединения: адреса, имя, владелец.
    pub fn context_of(&self, request: &InboundRequest) -> FlowContext {
        let mut flow =
            FlowContext::to_target(request.network, request.source, request.target.clone());

        if let Some(domain) = &request.sniffed {
            flow = flow.with_domain(domain.clone());
        }

        if self.resolve_process
            && let Some(owner) = self.processes.owner_of(request.network, request.source)
        {
            flow = flow.with_process(owner);
        }

        flow
    }

    /// Направление под решение; не поднялось — соединение обрывается: напрямую
    /// оно ушло бы мимо тоннеля, которого от него ждали.
    fn outbound_for(&self, decision: &ResolvedDecision) -> Option<Arc<dyn Outbound>> {
        match decision {
            ResolvedDecision::Tunnel(id) => {
                let outbound = self.outbounds.get(id);
                if outbound.is_none() {
                    tracing::warn!(%id, "направление не поднято — соединение оборвано");
                }
                outbound
            }
            ResolvedDecision::Direct => Some(self.outbounds.direct_for(&self.router.active())),
            ResolvedDecision::Block => None,
        }
    }

    /// Сообщает о решении одной строкой — в журнал и в окно.
    fn announce(&self, flow: &FlowContext, verdict: &Verdict) {
        let process = flow.process.as_ref().map(|owner| owner.name.to_string());
        let process_path = flow.process.as_ref().map(|owner| owner.path.to_string());

        tracing::debug!(
            target = %flow.destination,
            process = process.as_deref().unwrap_or("?"),
            decision = %verdict.decision,
            reason = %verdict.reason,
            "решение по соединению"
        );

        if let Some(events) = &self.events {
            events.emit(Event::decision(
                flow.destination.to_string(),
                process,
                process_path,
                verdict.decision.to_string(),
                Self::rule_of(&verdict.reason),
            ));
        }
    }

    /// Правило, по которому принято решение (в том числе из кэша).
    fn rule_of(reason: &Reason) -> Option<RuleId> {
        match reason {
            Reason::Rule { id, .. } => Some(id.clone()),
            Reason::Cached(inner) => Self::rule_of(inner),
            Reason::Mode | Reason::Fallback(_) => None,
        }
    }

    /// Имя направления для учёта.
    fn outbound_id(decision: &ResolvedDecision) -> OutboundId {
        match decision {
            ResolvedDecision::Tunnel(id) => id.clone(),
            ResolvedDecision::Direct | ResolvedDecision::Block => OutboundId::direct(),
        }
    }
}

#[async_trait]
impl InboundHandler for Pipeline {
    async fn open_tcp(
        &self,
        request: &InboundRequest,
    ) -> Result<Box<dyn ProxyStream>, ProtocolError> {
        let (flow, verdict) = self.route(request).await;

        let Some(outbound) = self.outbound_for(&verdict.decision) else {
            return Err(ProtocolError::Unreachable(format!(
                "заблокировано: {}",
                verdict.reason
            )));
        };

        let outbound = self.outbounds.revive(outbound).await?;
        let target = pinned_target(request, &flow, &verdict);
        let stream = outbound
            .connect_tcp(target.as_ref().unwrap_or(&request.target))
            .await?;
        let id = Self::outbound_id(&verdict.decision);
        let metered = Metered::new(stream, Arc::clone(&self.metrics), id);
        let lease = self.flows.register(flow, verdict.decision);
        Ok(Box::new(RevocableStream::new(metered, lease)))
    }

    async fn open_udp(
        &self,
        request: &InboundRequest,
    ) -> Result<Box<dyn ProxyDatagram>, ProtocolError> {
        let (flow, verdict) = self.route(request).await;

        let Some(outbound) = self.outbound_for(&verdict.decision) else {
            return Err(ProtocolError::Unreachable(format!(
                "заблокировано: {}",
                verdict.reason
            )));
        };

        let outbound = self.outbounds.revive(outbound).await?;
        // Напрямую нельзя: QUIC браузера показал бы сайту настоящий адрес. Отказ
        // уводит приложение на TCP; DNS сюда не доходит, его отвечает перехват.
        if !outbound.capabilities().udp {
            tracing::debug!(outbound = %outbound.id(), "направление без UDP — датаграмма отклонена");
            return Err(ProtocolError::Unsupported("UDP"));
        }
        let channel = outbound.bind_udp().await?;
        let id = Self::outbound_id(&verdict.decision);
        let metered = MeteredDatagram::new(channel, Arc::clone(&self.metrics), &id);
        let pin =
            pinned_target(request, &flow, &verdict).map(|target| (request.target.clone(), target));
        let lease = self.flows.register(flow, verdict.decision);
        Ok(Box::new(
            RevocableDatagram::new(Box::new(metered), lease).with_pin(pin),
        ))
    }
}

// Прямое соединение должно использовать проверенный адрес без повторного DNS.
fn pinned_target(
    request: &InboundRequest,
    flow: &FlowContext,
    verdict: &Verdict,
) -> Option<penguin_core::address::SocketAddress> {
    if verdict.decision != ResolvedDecision::Direct || !request.target.host.is_domain() {
        return None;
    }
    Some(std::net::SocketAddr::new(flow.resolved_ip?, request.target.port).into())
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::routing::TunnelMode;
    use penguin_core::address::SocketAddress;
    use penguin_core::network::Network;
    use penguin_dns::resolver::SystemResolver;
    use penguin_process::resolver::NoResolver;

    use super::*;
    use crate::direct::SystemDialer;

    fn pipeline(mode: TunnelMode) -> Pipeline {
        let dialer = Arc::new(SystemDialer::new(Arc::new(SystemResolver)));
        let outbounds = Arc::new(OutboundPool::new(dialer));
        let router = Arc::new(Router::passthrough(mode, OutboundId::new("home")));
        Pipeline::new(router, outbounds, Arc::new(NoResolver), Metrics::new())
    }

    fn request(target: &str) -> InboundRequest {
        InboundRequest {
            source: "127.0.0.1:50000".parse().expect("адрес"),
            target: target.parse().expect("адрес"),
            sniffed: None,
            network: Network::Tcp,
        }
    }

    /// Запоминает, куда направление пыталось соединиться, и отказывает.
    #[derive(Default)]
    struct RecordingDialer {
        dialed: parking_lot::Mutex<Vec<std::net::SocketAddr>>,
    }

    #[async_trait]
    impl penguin_proto::dialer::Dialer for RecordingDialer {
        async fn dial_tcp(
            &self,
            addr: std::net::SocketAddr,
        ) -> Result<tokio::net::TcpStream, ProtocolError> {
            self.dialed.lock().push(addr);
            Err(ProtocolError::Connect("проверка".into()))
        }

        async fn bind_udp(
            &self,
            _local: std::net::SocketAddr,
        ) -> Result<tokio::net::UdpSocket, ProtocolError> {
            Err(ProtocolError::Unsupported("проверка"))
        }

        async fn resolve(&self, _host: &str) -> Result<Vec<std::net::IpAddr>, ProtocolError> {
            Err(ProtocolError::Unsupported("проверка"))
        }
    }

    #[tokio::test]
    async fn sniffed_name_picks_the_rule_but_not_the_address() {
        let rules = serde_json::from_value(serde_json::json!([
            { "id": "dot", "when": { "domain_suffix": ["cloudflare-dns.com"] }, "action": "direct" }
        ]))
        .expect("правила");
        let config = penguin_config::schema::routing::RoutingConfig {
            mode: TunnelMode::Tunnel,
            rules,
            ..Default::default()
        };
        let router = Router::new(
            &config,
            OutboundId::new("home"),
            &penguin_router::CompileContext::default(),
        )
        .expect("собирается");

        let dialer = Arc::new(RecordingDialer::default());
        let outbounds = Arc::new(OutboundPool::new(Arc::clone(&dialer) as _));
        let pipeline = Pipeline::new(
            Arc::new(router),
            outbounds,
            Arc::new(NoResolver),
            Metrics::new(),
        );

        let mut request = request("1.1.1.1:853");
        request.sniffed = Some(penguin_core::address::Address::domain("cloudflare-dns.com"));

        // Без правила по имени — режим тоннеля и отказ без направления.
        let opened = pipeline.open_tcp(&request).await;
        assert!(matches!(opened, Err(ProtocolError::Connect(_))));
        let expected: std::net::SocketAddr = "1.1.1.1:853".parse().expect("адрес");
        assert_eq!(*dialer.dialed.lock(), [expected]);
    }

    #[tokio::test]
    async fn direct_mode_reaches_a_real_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("сокет");
        let addr = listener.local_addr().expect("адрес");
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let pipeline = pipeline(TunnelMode::Direct);
        let stream = pipeline
            .open_tcp(&request(&addr.to_string()))
            .await
            .expect("соединение открыто");
        drop(stream);

        assert_eq!(pipeline.metrics().total().connections, 1);
    }

    #[tokio::test]
    async fn missing_outbound_never_leaks_direct() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("сокет");
        let addr = listener.local_addr().expect("адрес");
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let pipeline = pipeline(TunnelMode::Tunnel);
        let opened = pipeline.open_tcp(&request(&addr.to_string())).await;
        assert!(matches!(opened, Err(ProtocolError::Unreachable(_))));
    }

    /// Направление без UDP, как `i2p`.
    struct TcpOnly;

    #[async_trait::async_trait]
    impl Outbound for TcpOnly {
        fn id(&self) -> OutboundId {
            OutboundId::new("home")
        }

        fn protocol(&self) -> &'static str {
            "tcp-only"
        }

        fn capabilities(&self) -> penguin_proto::capabilities::Capabilities {
            penguin_proto::capabilities::Capabilities::default()
        }

        async fn connect_tcp(
            &self,
            _target: &SocketAddress,
        ) -> Result<Box<dyn penguin_proto::stream::ProxyStream>, ProtocolError> {
            Err(ProtocolError::Unsupported("TCP"))
        }

        async fn bind_udp(&self) -> Result<Box<dyn ProxyDatagram>, ProtocolError> {
            Err(ProtocolError::Unsupported("UDP"))
        }
    }

    // QUIC браузера мимо тоннеля показывал сайту настоящий адрес.
    #[tokio::test]
    async fn udp_without_support_is_refused_not_sent_direct() {
        let pipeline = pipeline(TunnelMode::Tunnel);
        pipeline.outbounds.insert(Arc::new(TcpOnly));

        let mut quic = request("203.0.113.7:443");
        quic.network = Network::Udp;
        let opened = pipeline.open_udp(&quic).await;
        assert!(matches!(opened, Err(ProtocolError::Unsupported("UDP"))));
    }

    #[tokio::test]
    async fn context_carries_the_target() {
        let pipeline = pipeline(TunnelMode::Direct);
        let flow = pipeline.context_of(&request("example.com:443"));
        assert_eq!(flow.destination, SocketAddress::domain("example.com", 443));
        assert!(flow.destination_ip().is_none());
    }

    #[tokio::test]
    async fn blocked_flow_is_refused_with_a_reason() {
        let pipeline = pipeline(TunnelMode::Direct);
        let router = Arc::new(Router::passthrough(
            TunnelMode::Direct,
            OutboundId::new("home"),
        ));
        let blocked = Pipeline {
            router,
            routing_dns: None,
            outbounds: Arc::clone(&pipeline.outbounds),
            processes: Arc::new(NoResolver),
            metrics: Metrics::new(),
            flows: LiveFlows::new(),
            resolve_process: false,
            events: None,
        };
        let decision = ResolvedDecision::Block;
        assert!(blocked.outbound_for(&decision).is_none());
    }
}
