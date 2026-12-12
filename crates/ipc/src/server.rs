//! Серверная сторона: приём соединений и диспетчеризация.
//!
//! После [`Request::Subscribe`] соединение передаёт только события, после
//! [`Request::SubscriptionRoute`] лишь удерживает временный маршрут.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::error::{IpcError, IpcResult};
use crate::schema::{Event, Request, Response};
use crate::transport::Listener;

mod connection;
#[cfg(test)]
mod subscription_tests;

const MAX_CLIENTS: usize = 32;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Кто отвечает на запросы.
#[async_trait]
pub trait Handler: Send + Sync + 'static {
    /// Отвечает на запрос.
    async fn handle(&self, request: Request) -> Response;

    /// Подписка на события для нового клиента.
    fn subscribe(&self) -> broadcast::Receiver<Event>;

    /// Временный маршрут для обновления подписки. PID клиента удостоверяет ОС.
    /// При отказе возвращает `None`, при успехе маршрут снимается с удалением объекта.
    fn subscription_route(
        &self,
        _pid: u32,
        _id: &str,
        _targets: Vec<SocketAddr>,
    ) -> Option<Box<dyn Send>> {
        None
    }
}

/// Сервер канала управления.
pub struct Server {
    handler: Arc<dyn Handler>,
}

impl Server {
    /// Создаёт сервер.
    pub fn new(handler: Arc<dyn Handler>) -> Self {
        Self { handler }
    }

    /// Обслуживает уже занятый канал до отмены.
    ///
    /// Занимать его ([`crate::transport::listen`]) надо до восстановления сети: второй
    /// демон не должен успеть тронуть её, не узнав о первом.
    pub async fn serve_with_listener(
        &self,
        mut listener: Listener,
        cancel: CancellationToken,
    ) -> IpcResult<()> {
        tracing::info!("канал управления открыт");
        let mut clients = JoinSet::<()>::new();
        let mut failures = 0u32;

        loop {
            let accepted = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                result = clients.join_next(), if !clients.is_empty() => {
                    if let Some(Err(err)) = result {
                        tracing::error!(panic = err.is_panic(), "обработчик IPC прерван");
                    }
                    continue;
                }
                accepted = listener.accept(), if clients.len() < MAX_CLIENTS => accepted,
            };

            let stream = match accepted {
                Ok(stream) => {
                    failures = 0;
                    stream
                }
                Err(err) => {
                    failures += 1;
                    tracing::warn!(attempts = failures, error_kind = ?err.kind(), "ошибка приёма IPC");
                    if failures >= 8 {
                        cancel.cancel();
                        drain(&mut clients).await;
                        return Err(err.into());
                    }
                    let delay = Duration::from_millis(25 << failures);
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(delay) => {}
                    }
                    continue;
                }
            };

            let handler = Arc::clone(&self.handler);
            let cancel = cancel.clone();
            clients.spawn(async move {
                match connection::serve(stream, handler, cancel).await {
                    Ok(()) => {}
                    Err(IpcError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {}
                    Err(IpcError::AccessDenied) => tracing::warn!("отказ в доступе к IPC"),
                    Err(IpcError::NoAnswer) => tracing::debug!("клиент IPC не отвечает"),
                    Err(_) => tracing::debug!("клиент IPC отключился с ошибкой"),
                }
            });
        }

        drop(listener);
        drain(&mut clients).await;
        tracing::info!("канал управления закрыт");
        Ok(())
    }
}

async fn drain(clients: &mut JoinSet<()>) {
    // Shutdown сначала отменяет сервер, затем отправляет последний ответ.
    let wait = async {
        while let Some(result) = clients.join_next().await {
            if result.is_err() {
                tracing::warn!("задача IPC прервана при остановке");
            }
        }
    };
    if timeout(DRAIN_TIMEOUT, wait).await.is_err() {
        tracing::warn!(count = clients.len(), "завершаем оставшиеся задачи IPC");
        clients.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::connection::stream_events;
    use super::*;
    use crate::{codec, transport};

    struct Echo {
        events: broadcast::Sender<Event>,
    }

    #[async_trait]
    impl Handler for Echo {
        async fn handle(&self, request: Request) -> Response {
            match request {
                Request::Ping => Response::Pong {
                    version: "тест".to_owned(),
                    build: "тест".to_owned(),
                },
                other => Response::error(format!("не умею {}", other.name()), false),
            }
        }

        fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.events.subscribe()
        }
    }

    pub(super) fn handler() -> (Arc<dyn Handler>, broadcast::Sender<Event>) {
        let (events, _) = broadcast::channel(16);
        (
            Arc::new(Echo {
                events: events.clone(),
            }),
            events,
        )
    }

    #[tokio::test]
    async fn a_prebound_listener_serves_requests_and_cancels() {
        // Свой канал, не служебный.
        let label = format!("penguin-prebound-test-{}", std::process::id());
        #[cfg(unix)]
        let (listener, path) = {
            let path = std::env::temp_dir().join(&label).join("control.sock");
            (transport::listen_at(&path).unwrap(), path)
        };
        #[cfg(windows)]
        let listener = transport::windows::Listener::bind(&label).unwrap();
        let (handler, _events) = handler();
        let server = Server::new(handler);
        let cancel = CancellationToken::new();
        let serving = server.serve_with_listener(listener, cancel.clone());
        let client = async {
            #[cfg(unix)]
            let mut stream = transport::connect_at(&path).await.unwrap();
            #[cfg(windows)]
            let mut stream = transport::windows::connect_to(&label, false).await.unwrap();
            codec::write(&mut stream, &Request::Ping).await.unwrap();
            assert!(matches!(
                codec::read::<_, Response>(&mut stream).await.unwrap(),
                Response::Pong { .. }
            ));
            cancel.cancel();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(serving, client);
            result.unwrap();
        })
        .await
        .expect("prebound server responded and stopped");
        #[cfg(unix)]
        let _ = std::fs::remove_dir(path.parent().unwrap());
    }

    #[tokio::test]
    async fn handler_answers_a_ping() {
        let (handler, _events) = handler();
        assert!(matches!(
            handler.handle(Request::Ping).await,
            Response::Pong { .. }
        ));
        assert!(handler.handle(Request::Status).await.is_error());
    }

    #[tokio::test]
    async fn cancellation_releases_a_blocked_subscriber() {
        let (events, receiver) = broadcast::channel(1);
        let (mut writer, _reader) = tokio::io::duplex(1);
        events
            .send(Event::Log {
                level: crate::schema::LogLevel::Info,
                message: "no reader".into(),
            })
            .expect("subscriber");
        let cancel = CancellationToken::new();
        let stream = stream_events(&mut writer, receiver, cancel.clone());
        tokio::pin!(stream);
        tokio::select! {
            biased;
            result = &mut stream => panic!("write should be blocked: {result:?}"),
            () = tokio::task::yield_now() => cancel.cancel(),
        }
        timeout(Duration::from_secs(1), stream)
            .await
            .expect("cancelled write")
            .expect("clean shutdown");
    }

    #[tokio::test]
    async fn lagging_subscriber_does_not_break_the_stream() {
        let (events, receiver) = broadcast::channel(2);
        for step in 0..10 {
            let _ = events.send(Event::Log {
                level: crate::schema::LogLevel::Info,
                message: format!("событие {step}"),
            });
        }

        let mut sink = Vec::new();
        let cancel = CancellationToken::new();
        cancel.cancel();

        stream_events(&mut sink, receiver, cancel)
            .await
            .expect("поток завершился штатно");
    }
}
