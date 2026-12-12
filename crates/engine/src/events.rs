//! Шина событий наружу: состояние, скорость, журнал, решения маршрутизатора.
//!
//! Канал широковещательный и с потерями: отставший подписчик пропускает
//! события, а не задерживает движок.

use penguin_core::id::{OutboundId, ProfileId, RuleId};
use penguin_core::state::TunnelState;
use penguin_core::stats::{Throughput, Traffic};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Сколько событий держать для отставшего подписчика.
pub const CHANNEL_CAPACITY: usize = 256;

/// Что произошло.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Event {
    /// Состояние тоннеля изменилось.
    State {
        /// Новое состояние.
        state: TunnelState,
    },

    /// Через профиль подписки дважды не прошла проверка обмена данными.
    SubscriptionStalled {
        /// Профиль проверенного сеанса.
        profile: ProfileId,
    },

    /// Очередной замер скорости.
    Throughput {
        /// Мгновенная скорость.
        rate: Throughput,
        /// Счётчики с начала сеанса.
        total: Traffic,
        /// Сколько соединений открыто прямо сейчас.
        connections: u64,
    },

    /// Строка журнала, которую стоит показать пользователю.
    Log {
        /// Насколько это важно.
        level: LogLevel,
        /// Текст.
        message: String,
    },

    /// Шаг долгого подключения (запуск i2pd, загрузка узлов I2P); гаснет со сменой состояния.
    Progress {
        /// Что идёт сейчас.
        message: String,
    },

    /// Решение по соединению (сотни событий в секунду под нагрузкой).
    Decision {
        /// Куда шло соединение.
        target: String,
        /// Какое приложение.
        process: Option<String>,
        /// Полный путь к нему: по нему правило узнаёт приложение.
        process_path: Option<String>,
        /// Что решено.
        decision: String,
        /// Сработавшее правило, если оно было.
        rule: Option<String>,
    },

    /// Профиль сменился.
    ProfileChanged {
        /// Новое направление.
        outbound: OutboundId,
    },

    /// Правила пересобраны.
    RulesReloaded {
        /// Сколько правил получилось.
        count: usize,
    },
}

impl Event {
    /// Событие журнала.
    pub fn log(level: LogLevel, message: impl Into<String>) -> Self {
        Self::Log {
            level,
            message: message.into(),
        }
    }

    /// Событие решения.
    pub fn decision(
        target: impl Into<String>,
        process: Option<String>,
        process_path: Option<String>,
        decision: impl Into<String>,
        rule: Option<RuleId>,
    ) -> Self {
        Self::Decision {
            target: target.into(),
            process,
            process_path,
            decision: decision.into(),
            rule: rule.map(|id| id.to_string()),
        }
    }
}

/// Важность строки журнала.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Ход работы.
    Info,
    /// Что-то пошло не так, но работа продолжается.
    Warning,
    /// Работа прервана.
    Error,
}

/// Шина событий.
#[derive(Debug, Clone)]
pub struct EventBus {
    sender: broadcast::Sender<Event>,
}

impl EventBus {
    /// Заводит шину.
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(CHANNEL_CAPACITY);
        Self { sender }
    }

    /// Отправляет событие; без подписчиков это не ошибка.
    pub fn emit(&self, event: Event) {
        let _ = self.sender.send(event);
    }

    /// Подписывается на события.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.sender.subscribe()
    }

    /// Сколько сейчас подписчиков.
    pub fn subscribers(&self) -> usize {
        self.sender.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delivers_to_subscribers() {
        let bus = EventBus::new();
        let mut first = bus.subscribe();
        let mut second = bus.subscribe();

        bus.emit(Event::log(LogLevel::Info, "поехали"));

        assert!(matches!(
            first.recv().await.expect("событие"),
            Event::Log { .. }
        ));
        assert!(matches!(
            second.recv().await.expect("событие"),
            Event::Log { .. }
        ));
    }

    #[test]
    fn emitting_without_subscribers_is_fine() {
        let bus = EventBus::new();
        assert_eq!(bus.subscribers(), 0);
        bus.emit(Event::log(LogLevel::Info, "никто не слышит"));
    }

    #[tokio::test]
    async fn slow_subscriber_loses_events_instead_of_blocking() {
        let bus = EventBus::new();
        let mut slow = bus.subscribe();

        for step in 0..(CHANNEL_CAPACITY * 2) {
            bus.emit(Event::log(LogLevel::Info, format!("событие {step}")));
        }

        assert!(matches!(
            slow.recv().await,
            Err(broadcast::error::RecvError::Lagged(_))
        ));
        assert!(slow.recv().await.is_ok());
    }

    #[test]
    fn events_survive_serialization() {
        let event = Event::decision(
            "example.com:443",
            Some("chrome.exe".to_owned()),
            Some("c:/chrome/chrome.exe".to_owned()),
            "напрямую",
            Some(RuleId::new("r1")),
        );
        let json = serde_json::to_string(&event).expect("сериализуется");
        let back: Event = serde_json::from_str(&json).expect("разбирается");
        assert_eq!(back, event);
    }

    #[test]
    fn state_events_survive_serialization() {
        let event = Event::State {
            state: TunnelState::Disconnected,
        };
        let json = serde_json::to_string(&event).expect("сериализуется");
        assert_eq!(
            serde_json::from_str::<Event>(&json).expect("разбирается"),
            event
        );
    }
}
