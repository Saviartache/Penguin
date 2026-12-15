//! Восстановление внутри сеанса. Проверка подписки и замена направления
//! используют одну задачу, поэтому старые параметры не вытеснят новые.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use penguin_core::id::OutboundId;
use penguin_proto::error::ProtocolError;
use penguin_proto::outbound::Outbound;
use tokio::time::{sleep, timeout};

use super::{Health, REPLACE_TIMEOUT, Session};
use crate::events::{Event, LogLevel};
use crate::supervisor::{Decision, decide};

const LIVENESS_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Monitor {
    health: Health,
    // Перечитывание правил может прервать ожидание сервера, но не отменяет обрыв.
    interrupted: Option<Weak<dyn Outbound>>,
    checked_routes: bool,
}

impl Session {
    pub(super) async fn maintain(&self, monitor: &mut Monitor, auto: bool) {
        let id = OutboundId::from(self.profile.clone());
        let Some(old) = self.pool.get(&id) else {
            return std::future::pending().await;
        };
        let resume = monitor
            .interrupted
            .as_ref()
            .is_some_and(|lost| lost.ptr_eq(&Arc::downgrade(&old)));
        let stalled = tokio::select! {
            biased;
            () = self.recovery.network_restored.notified() => false,
            () = std::future::ready(()), if resume => false,
            () = self.disconnected(old.as_ref()) => false,
            failed = self.check(&mut monitor.health, &old, auto) => {
                if !failed {
                    monitor.checked_routes = false;
                    return;
                }
                true
            }
        };
        if !stalled {
            monitor.interrupted = Some(Arc::downgrade(&old));
        }
        if self.reconnect(old, stalled, auto, monitor).await {
            *monitor = Monitor::default();
        }
    }

    async fn disconnected(&self, outbound: &dyn Outbound) {
        while outbound.is_alive() {
            tokio::select! {
                () = sleep(LIVENESS_INTERVAL) => {}
                () = self.recovery.check_transport.notified() => {}
            }
        }
    }

    async fn check(&self, health: &mut Health, old: &Arc<dyn Outbound>, auto: bool) -> bool {
        // Пакетный тоннель может не иметь DNS, MASQUE передаёт только UDP,
        // а I2P открывает поток дольше срока HTTP-проверки.
        let can_confirm =
            old.capabilities().remote_dns && !matches!(old.protocol(), "masque" | "i2p");
        if !auto && !can_confirm {
            return std::future::pending().await;
        }
        sleep(health.delay()).await;
        let downloaded = || self.counters.snapshot().downloaded;
        let started = Instant::now();
        let answered = health.check(downloaded(), old.as_ref()).await;
        if !self.pool.is_current(old) {
            *health = Health::default();
            return false;
        }
        let stalled = health.observe(downloaded(), answered);
        if auto {
            self.subscription_status(started, stalled);
            if stalled && can_confirm {
                // Даём приоритет уже запрошенному обновлению реквизитов.
                sleep(Duration::from_secs(3)).await;
            }
        }
        stalled && can_confirm
    }

    async fn reconnect(
        &self,
        old: Arc<dyn Outbound>,
        stalled: bool,
        auto: bool,
        monitor: &mut Monitor,
    ) -> bool {
        let mut attempt = 0;
        let mut announce = tokio::time::Instant::now();
        if !stalled {
            self.events.emit(Event::log(
                LogLevel::Info,
                "восстанавливается соединение с сервером",
            ));
        }
        loop {
            let started = Instant::now();
            let replace = self.pool.reconnect(Arc::clone(&old), stalled);
            let error = match timeout(REPLACE_TIMEOUT, replace).await {
                Ok(Ok(Some(previous))) => {
                    self.installed(previous, started, false);
                    return true;
                }
                Ok(Ok(None)) => return true,
                Ok(Err(err)) => err,
                Err(_) => ProtocolError::Connect("истекло время переподключения".into()),
            };
            if error.is_retryable() && !monitor.checked_routes {
                self.recovery.refresh_routes.store(true, Ordering::Release);
                monitor.checked_routes = true;
            }
            if auto && !stalled && attempt > 0 && tokio::time::Instant::now() >= announce {
                self.subscription_status(started, true);
                announce = tokio::time::Instant::now() + Duration::from_secs(30);
            }
            let Decision::Retry {
                delay,
                attempt: next,
            } = after_failure(&error, started, attempt)
            else {
                self.await_new_config(auto, started).await
            };
            // Если заблокированы оба проверочных узла, даём старому направлению
            // показать, что данные всё же идут, до следующей попытки.
            if stalled {
                return false;
            }
            attempt = next;
            tokio::select! {
                () = self.recovery.network_restored.notified() => {}
                () = sleep(delay) => {}
            }
        }
    }

    async fn await_new_config(&self, auto: bool, started: Instant) -> ! {
        self.events.emit(Event::log(
            LogLevel::Error,
            "не удалось восстановить соединение",
        ));
        if !auto {
            std::future::pending::<()>().await;
        }
        loop {
            sleep(Duration::from_secs(30)).await;
            self.subscription_status(started, true);
        }
    }
}

fn after_failure(error: &ProtocolError, started: Instant, attempt: u32) -> Decision {
    let temporary = error.is_retryable();
    if attempt == 0 || !temporary {
        tracing::warn!(
            stage = "reconnect",
            success = false,
            attempt = attempt.saturating_add(1),
            elapsed_ms = started.elapsed().as_millis() as u64,
            code = if temporary { "handshake" } else { "permanent" },
            "не удалось восстановить соединение"
        );
    }
    decide(error, attempt)
}
