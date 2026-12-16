//! Подписка iced на поток событий демона: слушает, а не опрашивает, и сама
//! переподключается (демон может быть не запущен, перезапущен, упасть).

use std::time::Duration;

use penguin_ipc::client::{ANSWER_TIMEOUT, EventStream};
use penguin_ipc::{IpcError, IpcResult};
use uikit::Subscription;
use uikit::futures::stream;

use crate::app::message::{IpcMessage, Message};

/// Пауза перед повторной попыткой: чаще — шум в журнале, реже — задержка после запуска.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(8);

/// Подписка на события демона.
pub fn events() -> Subscription<Message> {
    // Идентификатор берётся из указателя на функцию; замыкание без захвата.
    Subscription::run(|| {
        stream::unfold(Stage::Disconnected(Duration::ZERO), |stage| async move {
            match stage {
                Stage::Disconnected(delay) => Some(connect(delay).await),
                Stage::Listening(mut stream) => match stream.next().await {
                    Ok(event) => Some((
                        Message::Ipc(IpcMessage::Event(Box::new(event))),
                        Stage::Listening(stream),
                    )),
                    Err(err) => Some((
                        Message::Ipc(IpcMessage::Disconnected(err.to_string())),
                        Stage::Disconnected(RECONNECT_DELAY),
                    )),
                },
            }
        })
    })
}

enum Stage {
    /// Связи нет, надо подключиться.
    Disconnected(Duration),
    /// Слушаем события.
    Listening(EventStream),
}

async fn connect(delay: Duration) -> (Message, Stage) {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let result = tokio::time::timeout(ANSWER_TIMEOUT * 2, initial_state())
        .await
        .unwrap_or(Err(IpcError::NoAnswer));
    match result {
        Ok((snapshot, stream)) => (Message::Ipc(snapshot), Stage::Listening(stream)),
        Err(err) => (
            Message::Ipc(IpcMessage::Disconnected(err.to_string())),
            Stage::Disconnected(next_delay(delay)),
        ),
    }
}

fn next_delay(delay: Duration) -> Duration {
    delay.saturating_mul(2).clamp(RECONNECT_DELAY, MAX_DELAY)
}

/// Сначала подписка, чтобы во время чтения состояния не потерять события.
async fn initial_state() -> IpcResult<(IpcMessage, EventStream)> {
    let stream = super::client::connect().await?.subscribe().await?;
    let mut client = super::client::connect().await?;
    let config = Box::new(client.config().await?);
    let status = Box::new(client.status().await?);
    Ok((IpcMessage::Connected { status, config }, stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_delay_is_reasonable() {
        assert!(RECONNECT_DELAY >= Duration::from_millis(500));
        assert!(RECONNECT_DELAY <= Duration::from_secs(5));
    }

    #[test]
    fn failing_to_connect_backs_off_and_stays_bounded() {
        let mut delay = Duration::ZERO;
        for seconds in [1, 2, 4, 8, 8] {
            delay = next_delay(delay);
            assert_eq!(delay, Duration::from_secs(seconds));
        }
    }

    #[test]
    fn old_version_and_stale_build_do_not_trigger_autoconnect() {
        use penguin_ipc::client::matches_current as compatible;

        let version = env!("CARGO_PKG_VERSION");
        assert!(compatible(version, "42", "42"));
        assert!(!compatible("old", "42", "42"));
        assert!(!compatible(version, "41", "42"));
    }
}
