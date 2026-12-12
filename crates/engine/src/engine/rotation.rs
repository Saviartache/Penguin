//! Один наблюдатель на сеанс. Смена настроек отменяет незавершённое рукопожатие.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use penguin_config::RootConfig;
use penguin_config::schema::profile::Profile;
use penguin_core::id::{OutboundId, ProfileId};
use penguin_core::state::TunnelState;
use penguin_core::stats::Counters;
use penguin_proto::outbound::Outbound;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use super::Engine;
use super::health::Health;
use crate::events::{Event, EventBus, LogLevel};
use crate::outbounds::OutboundPool;
use crate::pipeline::live::LiveFlows;
use crate::pipeline::recovery::Recovery;

const REPLACE_TIMEOUT: Duration = Duration::from_secs(25);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

struct Session {
    profile: ProfileId,
    group: String,
    pool: Arc<OutboundPool>,
    flows: Arc<LiveFlows>,
    events: EventBus,
    counters: Arc<Counters>,
    recovery: Arc<Recovery>,
}

impl Engine {
    pub(super) fn watch_subscription(
        &self,
        profile: &Profile,
        recovery: &Arc<Recovery>,
        cancel: CancellationToken,
    ) {
        let Some(group) = profile.subscription.clone() else {
            return;
        };
        let session = Session {
            profile: profile.id.clone(),
            group,
            pool: Arc::clone(&self.outbounds),
            flows: Arc::clone(&self.flows),
            counters: self.metrics.outbound(&profile.id.clone().into()),
            events: self.events.clone(),
            recovery: Arc::clone(recovery),
        };
        tokio::spawn(session.run(self.config.subscribe(), cancel));
    }

    /// Временный маршрут для синхронизации недоступной активной HTTPS-подписки.
    /// Возвращённый объект хранится только до закрытия проверенного канала IPC.
    pub fn subscription_route(
        &self,
        pid: u32,
        id: &str,
        targets: Vec<SocketAddr>,
    ) -> Option<Box<dyn Send>> {
        let session = self.session.try_lock().ok()?;
        let TunnelState::Connected { profile, .. } = self.state() else {
            return None;
        };
        let config = self.config();
        if !id.starts_with("https-")
            || config.profile(&profile)?.subscription.as_deref() != Some(id)
            || !config.subscriptions.get(id)?.auto_update
        {
            return None;
        }
        session.as_ref()?.recovery().register(pid, targets)
    }
}

impl Session {
    async fn run(self, mut changes: watch::Receiver<Arc<RootConfig>>, cancel: CancellationToken) {
        let mut health = Health::default();
        let mut updated = None;
        let mut failures = 0_u32;
        loop {
            let config = Arc::clone(&changes.borrow_and_update());
            let profile = config
                .profile(&self.profile)
                .filter(|p| p.subscription.as_ref() == Some(&self.group));
            let policy = config.subscriptions.get(&self.group);
            let auto = policy.is_some_and(|p| p.auto_update) && profile.is_some();
            if !auto {
                self.recovery.set_stalled(false);
                health = Health::default();
            }
            let mut retry = false;
            if let Some(profile) = profile {
                let stamp = policy.map(|p| p.updated_at);
                let force = self.recovery.stalled() && updated != stamp;
                let started = Instant::now();
                let attempt = self.pool.replace_managed(profile, force);
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    changed = changes.changed() => {
                        if changed.is_err() { return }
                        continue;
                    }
                    result = timeout(REPLACE_TIMEOUT, attempt) => result,
                };
                match result {
                    Ok(Ok(old)) => {
                        updated = stamp;
                        failures = 0;
                        if let Some(old) = old {
                            self.installed(old, started).await;
                            health = Health::default();
                        }
                    }
                    failure => {
                        failures = failures.saturating_add(1);
                        let temporary = match &failure {
                            Ok(Err(err)) => err.is_retryable(),
                            _ => true,
                        };
                        retry = temporary && failures <= 3;
                        self.failed(started, failures);
                    }
                }
            }
            drop(config);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    changed = changes.changed() => {
                        if changed.is_err() { return }
                        break;
                    }
                    () = sleep(Duration::from_secs(5 * u64::from(failures))), if retry => break,
                    () = self.check(&mut health), if auto && !retry => {}
                }
            }
        }
    }

    async fn installed(&self, old: Arc<dyn Outbound>, started: Instant) {
        let outbound = old.id();
        let revoked = self.flows.revoke_tunnel(&old);
        self.recovery.set_stalled(false);
        self.events.emit(Event::ProfileChanged { outbound });
        self.events.emit(Event::log(
            LogLevel::Info,
            "новые параметры подписки применены к тоннелю",
        ));
        tracing::info!(
            stage = "subscription_rotate",
            success = true,
            count = revoked,
            elapsed_ms = started.elapsed().as_millis() as u64,
            code = "ok",
            "направление подписки заменено"
        );
        if !matches!(timeout(CLOSE_TIMEOUT, old.close()).await, Ok(Ok(()))) {
            tracing::warn!(
                stage = "subscription_rotate",
                code = "close",
                "ошибка закрытия прежнего направления"
            );
        }
    }

    fn failed(&self, started: Instant, attempt: u32) {
        tracing::warn!(
            stage = "subscription_rotate",
            success = false,
            attempt,
            elapsed_ms = started.elapsed().as_millis() as u64,
            code = "handshake",
            "не удалось заменить направление подписки"
        );
        if attempt == 1 {
            self.events.emit(Event::log(
                LogLevel::Warning,
                "новые параметры подписки недоступны, сохранено прежнее соединение",
            ));
        }
    }

    async fn check(&self, health: &mut Health) {
        sleep(health.delay()).await;
        let downloaded = || self.counters.snapshot().downloaded;
        let Some(outbound) = self.pool.get(&OutboundId::from(self.profile.clone())) else {
            return;
        };
        let started = Instant::now();
        let answered = health.check(downloaded(), outbound.as_ref()).await;
        let stalled = health.observe(downloaded(), answered);
        if self.recovery.stalled() != stalled {
            let (level, message, code) = if stalled {
                (LogLevel::Warning, "тоннель подписки не отвечает", "timeout")
            } else {
                (LogLevel::Info, "тоннель подписки снова отвечает", "ok")
            };
            self.events.emit(Event::log(level, message));
            tracing::info!(
                stage = "subscription_probe",
                success = !stalled,
                elapsed_ms = started.elapsed().as_millis() as u64,
                code,
                "состояние связи с сервером изменилось"
            );
        }
        self.recovery.set_stalled(stalled);
        if stalled {
            self.events.emit(Event::SubscriptionStalled {
                profile: self.profile.clone(),
            });
        }
    }
}
