//! Живые соединения и решения, с которыми их открыли. После смены правил решение
//! пересчитывается, и обрываются только соединения, чьё решение стало другим: по процессу,
//! адресу, имени — по чему угодно, что смотрит маршрутизатор.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use parking_lot::Mutex;
use penguin_proto::error::ProtocolError;
use penguin_proto::outbound::Outbound;
use penguin_router::context::FlowContext;
use penguin_router::decision::ResolvedDecision;
use tokio_util::sync::CancellationToken;

use crate::outbounds::OutboundPool;

/// Живые соединения конвейера.
#[derive(Debug, Default)]
pub struct LiveFlows {
    flows: Mutex<HashMap<u64, Flow>>,
    next: AtomicU64,
}

#[derive(Debug)]
struct Flow {
    context: FlowContext,
    decision: ResolvedDecision,
    tunnel: Option<Weak<dyn Outbound>>,
    revoked: CancellationToken,
}

/// Запись соединения: пока она жива, соединение числится живым.
#[derive(Debug)]
pub struct Lease {
    id: u64,
    flows: Arc<LiveFlows>,
    revoked: CancellationToken,
}

impl LiveFlows {
    /// Пустой реестр.
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Записывает соединение с решением, по которому оно открыто.
    pub fn register(self: &Arc<Self>, context: FlowContext, decision: ResolvedDecision) -> Lease {
        self.track(context, decision, None)
    }

    pub(super) fn register_outbound(
        self: &Arc<Self>,
        context: FlowContext,
        decision: ResolvedDecision,
        outbound: &Arc<dyn Outbound>,
        pool: &OutboundPool,
    ) -> Result<Lease, ProtocolError> {
        let ResolvedDecision::Tunnel(id) = &decision else {
            return Ok(self.register(context, decision));
        };
        let id = id.clone();
        let lease = self.track(context, decision, Some(Arc::downgrade(outbound)));
        // Если ротация уже прошла, отказываем здесь. Если ещё нет, она увидит запись.
        if pool.get(&id).is_some_and(|now| Arc::ptr_eq(&now, outbound)) {
            return Ok(lease);
        }
        Err(ProtocolError::Disconnected("направление сменилось".into()))
    }

    fn track(
        self: &Arc<Self>,
        context: FlowContext,
        decision: ResolvedDecision,
        tunnel: Option<Weak<dyn Outbound>>,
    ) -> Lease {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let revoked = CancellationToken::new();
        self.flows.lock().insert(
            id,
            Flow {
                context,
                decision,
                tunnel,
                revoked: revoked.clone(),
            },
        );
        Lease {
            id,
            flows: Arc::clone(self),
            revoked,
        }
    }

    /// Отзывает соединения с изменившимся решением или недостающими данными (`None`).
    pub fn revise<D: Into<Option<ResolvedDecision>>>(
        &self,
        decide: impl Fn(&FlowContext) -> D,
    ) -> usize {
        self.revoke(|flow| decide(&flow.context).into().as_ref() != Some(&flow.decision))
    }

    pub(crate) fn revoke_tunnel(&self, old: &Arc<dyn Outbound>) -> usize {
        let old = Arc::downgrade(old);
        self.revoke(|flow| flow.tunnel.as_ref().is_some_and(|t| t.ptr_eq(&old)))
    }

    fn revoke(&self, should_revoke: impl Fn(&Flow) -> bool) -> usize {
        let flows = self.flows.lock();
        let mut revoked = 0;
        for flow in flows.values() {
            if !flow.revoked.is_cancelled() && should_revoke(flow) {
                flow.revoked.cancel();
                revoked += 1;
            }
        }
        revoked
    }

    /// Сколько соединений живо.
    pub fn len(&self) -> usize {
        self.flows.lock().len()
    }

    /// Живых соединений нет.
    pub fn is_empty(&self) -> bool {
        self.flows.lock().is_empty()
    }
}

impl Lease {
    /// Срабатывает, когда соединение надо оборвать.
    pub fn revoked(&self) -> &CancellationToken {
        &self.revoked
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.flows.flows.lock().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use penguin_core::address::SocketAddress;
    use penguin_core::id::OutboundId;
    use penguin_core::network::Network;

    use super::*;

    fn flow(target: &str) -> FlowContext {
        FlowContext::to_target(
            Network::Tcp,
            "10.0.0.2:50000".parse().expect("адрес"),
            target.parse::<SocketAddress>().expect("адрес"),
        )
    }

    fn tunnel() -> ResolvedDecision {
        ResolvedDecision::Tunnel(OutboundId::new("home"))
    }

    #[test]
    fn only_flows_whose_decision_changed_are_revoked() {
        let flows = LiveFlows::new();
        let moved = flows.register(flow("1.1.1.1:443"), tunnel());
        let kept = flows.register(flow("8.8.8.8:443"), tunnel());

        let revoked = flows.revise(|context| {
            if context.destination == "1.1.1.1:443".parse().expect("адрес") {
                ResolvedDecision::Direct
            } else {
                tunnel()
            }
        });

        assert_eq!(revoked, 1);
        assert!(moved.revoked().is_cancelled());
        assert!(!kept.revoked().is_cancelled());
    }

    #[test]
    fn a_revoked_flow_is_not_counted_twice() {
        let flows = LiveFlows::new();
        let _lease = flows.register(flow("1.1.1.1:443"), tunnel());

        assert_eq!(flows.revise(|_| ResolvedDecision::Block), 1);
        assert_eq!(flows.revise(|_| ResolvedDecision::Block), 0);
    }

    #[test]
    fn a_closed_flow_leaves_the_registry() {
        let flows = LiveFlows::new();
        let lease = flows.register(flow("1.1.1.1:443"), tunnel());
        assert_eq!(flows.len(), 1);

        drop(lease);
        assert!(flows.is_empty());
    }
}
