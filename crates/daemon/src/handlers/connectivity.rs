//! Одна проверка на все окна. Она не задерживает поток событий движка.

use std::sync::Arc;
use std::time::{Duration, Instant};

use penguin_engine::Engine;
use penguin_ipc::schema::Event;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

const REGULAR: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(3);

pub(super) async fn monitor(
    engine: Arc<Engine>,
    events: broadcast::Sender<Event>,
    cancel: CancellationToken,
) {
    let mut misses = 0;
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
        if events.receiver_count() == 0 {
            misses = 0;
            delay = RETRY;
            continue;
        }
        let started = Instant::now();
        let reachable = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = engine.internet_reachable() => result,
        };
        let was_offline = misses >= 2;
        let report = observe(&mut misses, reachable);
        delay = if misses == 0 { REGULAR } else { RETRY };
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

fn observe(misses: &mut u8, reachable: Option<bool>) -> Option<bool> {
    match reachable {
        Some(true) => {
            *misses = 0;
            Some(false)
        }
        Some(false) => {
            *misses = (*misses + 1).min(2);
            (*misses == 2).then_some(true)
        }
        None => {
            if *misses == 1 {
                *misses = 0;
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_consecutive_failures_count_and_recovery_is_immediate() {
        let mut misses = 0;
        assert_eq!(observe(&mut misses, Some(false)), None);
        assert_eq!(observe(&mut misses, None), None);
        assert_eq!(observe(&mut misses, Some(false)), None);
        assert_eq!(observe(&mut misses, Some(true)), Some(false));
        assert_eq!(observe(&mut misses, Some(false)), None);
        assert_eq!(observe(&mut misses, Some(false)), Some(true));
        assert_eq!(observe(&mut misses, None), None);
        assert_eq!(observe(&mut misses, Some(false)), Some(true));
        assert_eq!(observe(&mut misses, Some(true)), Some(false));
        assert_eq!(observe(&mut misses, Some(false)), None);
    }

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
