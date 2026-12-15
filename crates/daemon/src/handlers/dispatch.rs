//! Диспетчер команд. Все изменения файлов проходят через одну очередь.

use std::sync::Arc;

use async_trait::async_trait;
use penguin_config::ConfigStore;
use penguin_engine::Engine;
use penguin_ipc::schema::{Event, Request, Response};
use penguin_ipc::server::Handler;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use super::{events, geoip, i2pd, processes, profiles, rules, tunnel};

/// Версия демона.
///
/// Уходит в ответе на `Ping`; интерфейс сверяет со своей.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Обработчик запросов демона.
pub(crate) struct DaemonHandler {
    engine: Arc<Engine>,
    /// Куда писать настройки; про файлы движок не знает.
    store: Arc<ConfigStore>,
    writes: Arc<tokio::sync::Mutex<()>>,
    /// События, переведённые в формат провода.
    events: broadcast::Sender<Event>,
    /// Остановка демона; общая с командой «стоп» диспетчера и [`Request::Shutdown`].
    cancel: CancellationToken,
    /// Отпечаток запущенного файла, снятый при создании: на диске он мог смениться.
    build: String,
}

impl std::fmt::Debug for DaemonHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonHandler")
            .field("state", &self.engine.state())
            .finish()
    }
}

impl DaemonHandler {
    /// Создаёт обработчик и запускает перевод событий.
    pub(crate) fn new(
        engine: Arc<Engine>,
        store: Arc<ConfigStore>,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        let events = events::forward(engine.events(), cancel.clone());
        tokio::spawn(super::connectivity::monitor(
            Arc::clone(&engine),
            events.clone(),
            cancel.clone(),
        ));
        Arc::new(Self {
            engine,
            store,
            writes: Arc::new(tokio::sync::Mutex::new(())),
            events,
            cancel,
            build: penguin_platform::build_stamp(),
        })
    }

    async fn persist(
        &self,
        work: impl FnOnce(&Arc<Engine>, &ConfigStore) -> Response + Send + 'static,
    ) -> Response {
        let guard = Arc::clone(&self.writes).lock_owned().await;
        if self.cancel.is_cancelled() {
            return Response::error("служба останавливается", false);
        }
        let engine = Arc::clone(&self.engine);
        let store = Arc::clone(&self.store);
        let result = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            work(&engine, &store)
        })
        .await;
        result.unwrap_or_else(|_| {
            tracing::error!("задача записи службы прервана");
            Response::error("запись прервана", false)
        })
    }
}

#[async_trait]
impl Handler for DaemonHandler {
    async fn handle(&self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong {
                version: VERSION.to_owned(),
                build: self.build.clone(),
            },

            Request::Status => tunnel::status(&self.engine),
            Request::Connect { profile } => tunnel::connect(&self.engine, profile).await,
            Request::Disconnect => tunnel::disconnect(&self.engine).await,
            Request::Shutdown => tunnel::shutdown(&self.engine, &self.cancel).await,

            Request::GetConfig => profiles::get_config(&self.engine),
            Request::SetConfig { config } => {
                self.persist(move |engine, store| profiles::set_config(engine, store, *config))
                    .await
            }
            Request::Probe { profile } => profiles::probe_profiles(&self.engine, profile).await,
            Request::ProbeTunnel => tunnel::probe(&self.engine).await,

            Request::Explain {
                destination,
                process,
                udp,
            } => rules::explain(&self.engine, &destination, process.as_deref(), udp).await,

            Request::ListProcesses => tokio::task::spawn_blocking(processes::list)
                .await
                .unwrap_or_else(|_| {
                    tracing::error!("не удалось получить список приложений");
                    Response::error("список приложений недоступен", false)
                }),

            Request::CheckGeoIp { sha256 } => {
                self.persist(move |engine, store| Response::UploadStatus {
                    current: engine.has_geoip()
                        && geoip::matches_database(&store.paths().geoip_file(), sha256),
                })
                .await
            }
            Request::CheckI2pd => {
                self.persist(|engine, _| Response::UploadStatus {
                    current: engine.i2pd_installed(),
                })
                .await
            }

            Request::PutGeoIp {
                offset,
                total,
                data,
            } => {
                self.persist(move |engine, store| {
                    geoip::put(engine, &store.paths().geoip_file(), offset, total, &data)
                })
                .await
            }

            Request::PutI2pd {
                offset,
                total,
                data,
            } => {
                self.persist(move |engine, store| {
                    i2pd::put(engine, &store.paths().i2pd_dir(), offset, total, &data)
                })
                .await
            }

            // Обрабатываются сервером. Без подтверждённого PID маршрут не выдаётся.
            Request::SubscriptionRoute { .. } => Response::error("маршрут недоступен", false),
            Request::Subscribe => Response::Ok,
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    fn subscription_route(
        &self,
        pid: u32,
        id: &str,
        targets: Vec<std::net::SocketAddr>,
    ) -> Option<Box<dyn Send>> {
        self.engine.subscription_route(pid, id, targets)
    }
}

#[cfg(test)]
mod tests {
    use penguin_config::RootConfig;
    use penguin_core::state::TunnelState;

    use super::*;

    fn handler() -> (tempfile::TempDir, Arc<DaemonHandler>) {
        let engine = Engine::new(RootConfig::default()).expect("движок собирается");
        let dir = tempfile::tempdir().expect("каталог");
        let store = ConfigStore::new(penguin_config::Paths::rooted(dir.path()));
        let handler = DaemonHandler::new(engine, Arc::new(store), CancellationToken::new());
        (dir, handler)
    }

    #[tokio::test]
    async fn ping_reports_the_version() {
        let (_dir, handler) = handler();
        let Response::Pong { version, .. } = handler.handle(Request::Ping).await else {
            panic!("не тот ответ");
        };
        assert_eq!(version, VERSION);
        assert!(!version.is_empty());
    }

    #[tokio::test]
    async fn status_works_without_a_tunnel() {
        let (_dir, handler) = handler();
        let Response::Status(status) = handler.handle(Request::Status).await else {
            panic!("не тот ответ");
        };
        assert_eq!(status.state, TunnelState::Disconnected);
    }

    #[tokio::test]
    async fn missing_assets_and_unloaded_geoip_still_need_uploads() {
        let (_dir, handler) = handler();
        let missing = Response::UploadStatus { current: false };
        assert_eq!(handler.handle(Request::CheckI2pd).await, missing);
        let path = handler.store.paths().geoip_file();
        penguin_config::write_private(&path, b"broken").unwrap();
        assert!(handler.engine.load_geoip(&path).is_err());
        let mut file = penguin_config::open_regular(&path).unwrap();
        let sha256 = penguin_platform::file_sha256(&mut file, 1024).unwrap();
        assert_eq!(
            handler.handle(Request::CheckGeoIp { sha256 }).await,
            missing
        );
    }

    #[tokio::test]
    async fn probing_an_idle_tunnel_does_not_connect_a_profile() {
        let (_dir, handler) = handler();
        let Response::Probes { results } = handler.handle(Request::ProbeTunnel).await else {
            panic!("нет результата замера");
        };
        assert!(results.is_empty());
        assert_eq!(handler.engine.state(), TunnelState::Disconnected);
    }

    #[tokio::test]
    async fn connect_without_profiles_says_what_is_wrong() {
        let (_dir, handler) = handler();
        let response = handler.handle(Request::Connect { profile: None }).await;
        let Response::Error {
            message,
            needs_user_action,
        } = response
        else {
            panic!("подключение без профилей не должно удаваться");
        };
        assert!(needs_user_action, "пользователю надо добавить профиль");
        assert!(message.contains("профил"), "невнятное сообщение: {message}");
    }

    #[tokio::test]
    async fn config_round_trips_through_the_channel() {
        let (_dir, handler) = handler();
        let Response::Config(config) = handler.handle(Request::GetConfig).await else {
            panic!("не тот ответ");
        };
        assert_eq!(config.version, penguin_config::SCHEMA_VERSION);

        let response = handler.handle(Request::SetConfig { config }).await;
        assert!(!response.is_error(), "настройки не приняты: {response:?}");
    }

    #[tokio::test]
    async fn shutdown_stops_the_daemon() {
        let (_dir, handler) = handler();
        assert!(!handler.handle(Request::Shutdown).await.is_error());
        assert!(handler.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn cancellation_rejects_pending_writes() {
        let (_dir, handler) = handler();
        handler.cancel.cancel();
        let request = Request::SetConfig {
            config: Box::default(),
        };
        assert!(handler.handle(request).await.is_error());
        assert!(!handler.store.paths().config_file().exists());
    }
}
