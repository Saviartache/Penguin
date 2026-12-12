//! Перевод событий движка в формат IPC.

use penguin_engine::events::{CHANNEL_CAPACITY, Event as Inner, EventBus, LogLevel as InnerLevel};
use penguin_ipc::schema::{Event, LogLevel};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

pub(super) fn forward(bus: &EventBus, cancel: CancellationToken) -> broadcast::Sender<Event> {
    let mut incoming = bus.subscribe();
    let (events, _) = broadcast::channel(CHANNEL_CAPACITY);
    let outgoing = events.clone();
    tokio::spawn(async move {
        loop {
            let event = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                event = incoming.recv() => event,
            };
            match event {
                Ok(event) => {
                    if let Some(translated) = translate(event) {
                        let _ = outgoing.send(translated);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!(skipped, "пропущены события движка");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    events
}

fn translate(event: Inner) -> Option<Event> {
    Some(match event {
        Inner::State { state } => Event::State { state },
        Inner::SubscriptionStalled { profile } => Event::SubscriptionStalled { profile },
        Inner::Throughput {
            rate,
            total,
            connections,
        } => Event::Throughput {
            rate,
            total,
            connections,
        },
        Inner::Log { level, message } => Event::Log {
            level: match level {
                InnerLevel::Info => LogLevel::Info,
                InnerLevel::Warning => LogLevel::Warning,
                InnerLevel::Error => LogLevel::Error,
            },
            message,
        },
        Inner::Decision {
            target,
            process,
            process_path,
            decision,
            rule,
        } => Event::Decision {
            target,
            process,
            process_path,
            decision,
            rule,
        },
        Inner::Progress { message } => Event::Progress { message },
        Inner::RulesReloaded { count } => Event::RulesReloaded { count },
        Inner::ProfileChanged { .. } => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_change_has_no_wire_event() {
        let event = Inner::ProfileChanged {
            outbound: penguin_core::id::OutboundId::new("home"),
        };
        assert!(translate(event).is_none());
    }

    #[tokio::test]
    async fn log_levels_survive_translation() {
        let bus = EventBus::new();
        let cancel = CancellationToken::new();
        let mut events = forward(&bus, cancel.clone()).subscribe();
        bus.emit(Inner::log(InnerLevel::Warning, "сеть пропала"));
        let Event::Log { level, message } = events.recv().await.expect("событие") else {
            panic!("не то событие");
        };
        assert_eq!(level, LogLevel::Warning);
        assert_eq!(message, "сеть пропала");
        cancel.cancel();
        assert_eq!(
            events.recv().await,
            Err(broadcast::error::RecvError::Closed)
        );
        assert_eq!(bus.subscribers(), 0);
    }
}
