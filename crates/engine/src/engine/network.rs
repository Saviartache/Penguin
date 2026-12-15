//! Проверка пути наружу и связи с интернетом. Сеанс может смениться во время проверки.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use penguin_platform::interface::outside_route;

use super::Engine;
use crate::pipeline::recovery::Recovery;

/// Наблюдатель службы. Внешние пробы нужны только при открытом окне.
#[derive(Default)]
pub struct NetworkMonitor {
    misses: u8,
    interrupted: Weak<Recovery>,
}

impl NetworkMonitor {
    /// После двух подряд неудачных проб связь считается потерянной.
    pub fn offline(&self) -> bool {
        self.misses >= 2
    }

    /// До следующей проверки. При потере связи или отсутствии окна проверяем чаще.
    pub fn delay(&self, subscribed: bool) -> Duration {
        let healthy = subscribed && self.misses == 0;
        Duration::from_secs(if healthy { 10 } else { 3 })
    }

    /// Обновляет маршруты работающего сеанса даже без подписчиков.
    /// Возвращает состояние индикатора, если его удалось определить.
    pub async fn check(&mut self, engine: &Engine, subscribed: bool) -> Option<bool> {
        let session = self.refresh_uplink(engine).await;
        if !subscribed {
            *self = Self::default();
            return None;
        }
        let reachable = engine.internet_reachable().await;
        self.observe(reachable, session.as_ref())
    }

    fn observe(
        &mut self,
        reachable: Option<bool>,
        session: Option<&Arc<Recovery>>,
    ) -> Option<bool> {
        match reachable {
            Some(true) => {
                if self.offline()
                    && let Some(current) = session
                    && self.interrupted.ptr_eq(&Arc::downgrade(current))
                {
                    current.network_restored.notify_one();
                }
                *self = Self::default();
                Some(false)
            }
            Some(false) => {
                if self.misses == 0 {
                    self.interrupted = session.map(Arc::downgrade).unwrap_or_default();
                }
                self.misses = (self.misses + 1).min(2);
                self.offline().then_some(true)
            }
            None => {
                if !self.offline() {
                    *self = Self::default();
                }
                None
            }
        }
    }

    async fn refresh_uplink(&mut self, engine: &Engine) -> Option<Arc<Recovery>> {
        let (session, index) = {
            let guard = engine.session.try_lock().ok()?;
            let active = guard.as_ref()?;
            (Arc::clone(active.recovery()), active.uplink.tunnel)
        };
        let started = Instant::now();
        let route = tokio::task::spawn_blocking(move || match index {
            Some(index) => outside_route(index),
            None => Ok(penguin_platform::default_route().ok()),
        })
        .await;
        let Ok(Ok(route)) = route else {
            tracing::debug!(stage = "uplink", code = "lookup", "нет снимка маршрутов");
            return Some(session);
        };
        let mut guard = engine.session.try_lock().ok()?;
        let active = guard.as_mut()?;
        if !Arc::ptr_eq(active.recovery(), &session) {
            return None;
        }
        let repair = session.refresh_routes.swap(false, Ordering::AcqRel);
        match active.uplink.update(route, repair) {
            Ok(None) => {}
            Ok(Some(interface)) => {
                engine.dialer.protect_with(interface);
                self.interrupted = Weak::new();
                session.network_restored.notify_one();
                tracing::info!(
                    stage = "uplink",
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    success = true,
                    code = "restored",
                    "путь до сервера обновлён"
                );
            }
            Err(_) => tracing::warn!(
                stage = "uplink",
                elapsed_ms = started.elapsed().as_millis() as u64,
                success = false,
                code = "route",
                "не удалось обновить маршрут до сервера"
            ),
        }
        Some(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_consecutive_failures_count_and_recovery_is_immediate() {
        let mut monitor = NetworkMonitor::default();
        let session = Arc::default();
        let mut observe = |sample| monitor.observe(sample, Some(&session));
        assert_eq!(observe(Some(false)), None);
        assert_eq!(observe(None), None);
        assert_eq!(observe(Some(false)), None);
        assert_eq!(observe(Some(true)), Some(false));
        assert_eq!(observe(Some(false)), None);
        assert_eq!(observe(Some(false)), Some(true));
        assert_eq!(observe(None), None);
        assert_eq!(observe(Some(false)), Some(true));
        assert_eq!(observe(Some(true)), Some(false));
        assert_eq!(observe(Some(false)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_interrupted_session_receives_a_wakeup() {
        let mut monitor = NetworkMonitor::default();
        let session = Arc::new(Recovery::default());
        let next = Arc::new(Recovery::default());
        let wait = |session: Arc<Recovery>| async move {
            tokio::time::timeout(Duration::from_secs(1), session.network_restored.notified())
                .await
                .is_ok()
        };
        for _ in 0..2 {
            monitor.observe(Some(false), Some(&session));
            monitor.observe(Some(true), Some(&session));
            assert!(!wait(session.clone()).await);
            monitor.observe(Some(false), Some(&session));
            monitor.observe(Some(false), Some(&session));
            monitor.observe(None, Some(&session));
            monitor.observe(Some(true), Some(&session));
            assert!(wait(session.clone()).await);
            monitor.observe(Some(true), Some(&session));
            assert!(!wait(session.clone()).await);
        }
        monitor.observe(Some(false), Some(&session));
        monitor.observe(Some(false), Some(&session));
        monitor.observe(Some(true), Some(&next));
        assert!(!wait(next).await);
        assert!(!wait(session).await);
    }
}
