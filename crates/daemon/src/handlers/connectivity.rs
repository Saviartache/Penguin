//! Одна проверка на все окна. Она не задерживает поток событий движка.

use std::sync::Arc;
use std::time::{Duration, Instant};

use penguin_engine::Engine;
use penguin_engine::engine::NetworkMonitor;
use penguin_ipc::schema::Event;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

pub(super) async fn monitor(
    engine: Arc<Engine>,
    events: broadcast::Sender<Event>,
    cancel: CancellationToken,
) {
    let mut network = NetworkMonitor::default();
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
        let subscribed = events.receiver_count() > 0;
        let was_offline = network.offline();
        let started = Instant::now();
        let report = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = network.check(&engine, subscribed) => result,
        };
        delay = network.delay(subscribed);
        if let Some(offline) = report {
            if was_offline != offline {
                tracing::info!(
                    stage = "connectivity",
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    success = !offline,
                    code = if offline { "unreachable" } else { "restored" },
                    "изменился доступ в интернет"
                );
            }
            // Снимок нужен и новому окну после переподключения IPC.
            let _ = events.send(Event::Connectivity { offline });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_stops_the_monitor_without_a_subscriber() {
        let engine = Engine::new(Default::default()).expect("движок");
        let (events, _) = broadcast::channel(1);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(monitor(engine, events, cancel.clone()));
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("остановка без ожидания таймера")
            .expect("задача");
    }
}
