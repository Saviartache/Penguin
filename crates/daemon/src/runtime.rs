//! Сборка зависимостей и жизненный цикл процесса.
//!
//! Один порядок для запуска службой и обычным процессом; отличается источник
//! сигнала остановки.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use penguin_config::{ConfigStore, Paths, RootConfig};
use penguin_engine::Engine;
use penguin_ipc::server::Server;
use tokio_util::sync::CancellationToken;

use crate::handlers::DaemonHandler;

pub(crate) enum Phase {
    Ready,
    Stopping,
}

pub(crate) async fn run_with_paths(
    paths: Option<Paths>,
    cancel: CancellationToken,
    report: impl Fn(Phase) -> Result<()>,
) -> Result<()> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    let result = run_inner(paths, cancel, report).await;
    if result.is_err() {
        tracing::error!(stage = "runtime", "сбой службы");
    }
    result
}

async fn run_inner(
    paths: Option<Paths>,
    cancel: CancellationToken,
    report: impl Fn(Phase) -> Result<()>,
) -> Result<()> {
    let started = Instant::now();
    // Блокировку отпускаем последней, после сокета и восстановления сети.
    let _single = tokio::task::spawn_blocking(crate::instance::lock_daemon)
        .await
        .context("ожидание блокировки прервано")??;
    if cancel.is_cancelled() {
        return Ok(());
    }
    tracing::info!("блокировка демона получена");
    let listener = penguin_ipc::transport::listen()
        .inspect_err(|_| tracing::error!(stage = "bind", "не удалось открыть IPC"))
        .context("could not bind control transport")?;
    let (engine, store) = initialize(paths)?;
    if cancel.is_cancelled() {
        return Ok(());
    }
    let handler = DaemonHandler::new(Arc::clone(&engine), Arc::new(store), cancel.clone());
    let server = Server::new(handler);
    report(Phase::Ready)?;
    tracing::info!(
        elapsed_ms = started.elapsed().as_millis() as u64,
        "демон готов"
    );
    let result = server.serve_with_listener(listener, cancel.clone()).await;
    cancel.cancel();
    let stopping = report(Phase::Stopping);
    let cleanup = engine.disconnect().await;
    if cleanup.is_err() {
        tracing::error!("тоннель опущен не полностью");
    }
    result.context("канал управления завершился с ошибкой")?;
    cleanup.context("не удалось восстановить сеть")?;
    stopping
}

fn initialize(paths: Option<Paths>) -> Result<(Arc<Engine>, ConfigStore)> {
    let store = open_store(paths)?;
    let config = startup_config(&store)?;

    crate::logging::set_level(config.app.log_level);

    if store
        .init_if_missing(&config)
        .context("создание настроек службы")?
    {
        tracing::info!("создан файл настроек");
    }

    // Убрать следы убитого запуска (запрет трафика, адаптер, DNS) до движка;
    // свой адаптер узнаём по адресу из настроек
    penguin_platform::leftovers::recover(config.network.tun.ipv4);

    let engine = Engine::new(config)
        .inspect_err(|_| tracing::error!(stage = "engine", "не удалось собрать движок"))
        .context("не удалось собрать движок")?;
    engine.use_i2pd(store.paths().i2pd_dir());
    // Без базы правила по странам молчат, пока окно её не пришлёт
    let geoip = store.paths().geoip_file();
    if geoip.exists() && engine.load_geoip(&geoip).is_err() {
        tracing::warn!("база GeoIP не загружена");
    }
    Ok((engine, store))
}

fn startup_config(store: &ConfigStore) -> Result<RootConfig> {
    store
        .load()
        .inspect_err(|err| {
            tracing::error!(stage = err.stage(), "не удалось прочитать настройки службы");
        })
        .context("проверьте файл настроек службы")
}

/// Запускает демона до Ctrl+C. Журнал настраивает вызывающий.
pub fn run_foreground(config_dir: Option<PathBuf>) -> Result<()> {
    run_blocking_paths(config_dir.map(Paths::rooted))
}

pub(crate) fn run_blocking_paths(paths: Option<Paths>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("не удалось создать среду выполнения")?;

    runtime.block_on(async {
        let cancel = CancellationToken::new();

        let signal = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                if wait_for_stop().await {
                    tracing::info!("получен сигнал остановки");
                    cancel.cancel();
                }
            })
        };

        let result = run_with_paths(paths, cancel, |_| Ok(())).await;
        signal.abort();
        result
    })
}

/// Ждёт Ctrl+C или `SIGTERM` (останов службой). `false` — сигналы не разобрать.
#[cfg(unix)]
async fn wait_for_stop() -> bool {
    use tokio::signal::unix::{SignalKind, signal};

    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        return tokio::signal::ctrl_c().await.is_ok();
    };

    tokio::select! {
        Ok(()) = tokio::signal::ctrl_c() => true,
        Some(()) = terminate.recv() => true,
        else => false,
    }
}

/// Ждёт Ctrl+C; службу Windows останавливает диспетчер.
#[cfg(not(unix))]
async fn wait_for_stop() -> bool {
    tokio::signal::ctrl_c().await.is_ok()
}

fn open_store(paths: Option<Paths>) -> Result<ConfigStore> {
    match paths {
        Some(paths) => Ok(ConfigStore::new(paths)),
        None => ConfigStore::discover().context("не удалось определить каталог настроек"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_directory_is_used() {
        let store = open_store(Some(Paths::rooted("C:/penguin-test"))).expect("открывается");
        assert!(store.paths().config_file().starts_with("C:/penguin-test"));
    }

    #[test]
    fn missing_file_allows_first_start() {
        let temp = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(temp.path()));
        assert_eq!(
            startup_config(&store).expect("first start"),
            RootConfig::default()
        );
    }

    #[test]
    fn unsupported_or_invalid_configuration_is_never_replaced_with_defaults() {
        let temp = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(temp.path()));
        for raw in [
            "version = 9999",
            "version = 9999\nfuture_setting = true",
            "version = 2",
            "version = 3\n[routing]\nmode = 'off'",
            "version = 3\nactive_profile = 'missing'",
            "[app]",
            "invalid [",
        ] {
            let path = store.paths().config_file();
            std::fs::write(&path, raw).expect("fixture");
            assert!(startup_config(&store).is_err());
            assert_eq!(std::fs::read_to_string(path).expect("original"), raw);
        }
    }

    #[tokio::test]
    async fn cancelled_immediately_still_shuts_down_cleanly() {
        let cancel = CancellationToken::new();
        cancel.cancel();

        let temp = tempfile::tempdir().expect("temporary directory");
        let directory = temp.path().join("must-not-be-created");
        run_with_paths(Some(Paths::rooted(&directory)), cancel, |_| Ok(()))
            .await
            .expect("cancelled startup is a no-op");
        assert!(!directory.exists());
        let cancel = CancellationToken::new();
        cancel.cancel();
        run_with_paths(None, cancel, |_| Ok(()))
            .await
            .expect("no discovery or IPC on cancellation");
    }
}
