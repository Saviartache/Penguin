//! Сигналы восстановления сеанса. Временный маршрут подписки доступен
//! только процессу синхронизации и проверенным парам IP:порт.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use parking_lot::Mutex;
use penguin_core::id::OutboundId;
use penguin_core::network::Network;
use penguin_core::public_ip::public;
use penguin_process::resolver::system_resolver;
use penguin_proto::error::ProtocolError;
use penguin_proto::outbound::Outbound;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::outbounds::OutboundPool;

#[derive(Default)]
pub(crate) struct Recovery {
    stalled: AtomicBool,
    route: Mutex<Weak<Route>>,
    pub(crate) network_restored: Notify,
    pub(crate) refresh_routes: AtomicBool,
    pub(crate) watched: OnceLock<(OutboundId, CancellationToken)>,
    pub(crate) check_transport: Notify,
    pub(crate) replaced: Notify,
}

struct Route {
    pid: u32,
    targets: Vec<SocketAddr>,
}

impl Recovery {
    /// Потоки к упавшему серверу ждут общей попытки, иначе каждый стоял бы
    /// за собственным рукопожатием, задерживая в том числе отключение.
    pub(crate) async fn live(
        &self,
        pool: &OutboundPool,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<dyn Outbound>, ProtocolError> {
        if outbound.is_alive() {
            return Ok(outbound);
        }
        let Some((id, cancel)) = self.watched.get().filter(|(id, _)| *id == outbound.id()) else {
            return pool.revive(outbound).await;
        };
        let replaced = self.replaced.notified();
        if pool.is_current(&outbound) {
            self.check_transport.notify_one();
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                () = replaced => {}
                () = tokio::time::sleep(penguin_transport::deadline::DEFAULT) => {}
            }
        }
        pool.get(id)
            .filter(|current| !cancel.is_cancelled() && current.is_alive())
            .ok_or_else(|| ProtocolError::Disconnected("сервер недоступен".into()))
    }

    pub(crate) fn stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }

    pub(crate) fn set_stalled(&self, stalled: bool) {
        if self.stalled.swap(stalled, Ordering::AcqRel) && !stalled {
            *self.route.lock() = Weak::new();
        }
    }

    pub(crate) fn register(&self, pid: u32, targets: Vec<SocketAddr>) -> Option<Box<dyn Send>> {
        if pid == 0
            || !(1..=16).contains(&targets.len())
            || targets.iter().any(|a| a.port() == 0 || !public(a.ip()))
        {
            return None;
        }
        let mut slot = self.route.lock();
        if !self.stalled() {
            return None;
        }
        let route = Arc::new(Route { pid, targets });
        *slot = Arc::downgrade(&route);
        Some(Box::new(route))
    }

    pub(super) fn permits(&self, source: SocketAddr, target: SocketAddr) -> bool {
        self.matches(target, || {
            // Снимок для правил может помнить прежнего владельца порта.
            system_resolver()
                .owner_of(Network::Tcp, source)
                .map(|p| p.pid)
        })
    }

    fn matches(&self, target: SocketAddr, owner: impl FnOnce() -> Option<u32>) -> bool {
        if !self.stalled() {
            return false;
        }
        let route = self.route.lock().clone();
        if !route.upgrade().is_some_and(|r| r.targets.contains(&target)) {
            return false;
        }
        let pid = owner();
        self.stalled()
            && self.route.lock().ptr_eq(&route)
            && route.upgrade().is_some_and(|r| Some(r.pid) == pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_is_limited_to_a_verified_owner_endpoint_and_live_request() {
        let recovery = Recovery::default();
        let target = "1.1.1.1:443".parse().unwrap();
        assert!(recovery.register(11, vec![target]).is_none());
        recovery.set_stalled(true);
        let guard = recovery.register(11, vec![target]).unwrap();
        assert!(recovery.matches(target, || Some(11)));
        assert!(!recovery.matches(target, || Some(12)));
        assert!(!recovery.matches(target, || None));
        assert!(!recovery.matches("1.1.1.1:80".parse().unwrap(), || panic!()));
        assert!(!recovery.matches(target, || {
            drop(guard);
            Some(11)
        }));
        let _guard = recovery.register(11, vec![target]).unwrap();
        recovery.set_stalled(false);
        recovery.set_stalled(true);
        assert!(!recovery.matches(target, || Some(11)));
    }

    #[test]
    fn invalid_targets_never_create_a_route() {
        let recovery = Recovery::default();
        recovery.set_stalled(true);
        let target = "1.1.1.1:853".parse().unwrap();
        assert!(recovery.register(0, vec![target]).is_none());
        assert!(recovery.register(11, vec![target; 17]).is_none());
        for bad in ["127.0.0.1:443", "[::1]:853", "198.18.0.9:443", "1.1.1.1:0"] {
            let targets = vec![target, bad.parse().unwrap()];
            assert!(recovery.register(11, targets).is_none());
        }
    }
}
