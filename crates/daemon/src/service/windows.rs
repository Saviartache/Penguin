//! Точка входа службы Windows и обработка управляющих команд.
//!
//! Running сообщается после создания движка и открытия IPC.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

use crate::runtime::{self, Phase};

/// Каталог настроек; глобальный, т.к. точку входа вызывает диспетчер.
static CONFIG_DIR: OnceLock<Option<PathBuf>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Запускает демона как службу.
pub fn run(config_dir: Option<PathBuf>) -> Result<()> {
    CONFIG_DIR
        .set(config_dir)
        .map_err(|_| anyhow::anyhow!("диспетчер служб уже запускался"))?;

    service_dispatcher::start(penguin_platform::service::SERVICE_NAME, ffi_service_main)
        .context("не удалось подключиться к диспетчеру служб")
}

/// Точка входа службы.
fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = serve() {
        tracing::error!(%err, "служба завершилась с ошибкой");
    }
}

/// Обслуживает службу от запуска до остановки.
fn serve() -> Result<()> {
    let cancel = CancellationToken::new();

    // Первым: иначе диспетчер не сможет остановить службу
    let handler = {
        let cancel = cancel.clone();
        move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                tracing::info!("получена команда остановки");
                cancel.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle =
        service_control_handler::register(penguin_platform::service::SERVICE_NAME, handler)
            .context("не удалось зарегистрировать обработчик службы")?;

    let result = execute(status_handle, cancel);
    let stopped = report(status_handle, ServiceState::Stopped, result.is_err());
    if stopped.is_err() {
        tracing::error!("не удалось подтвердить остановку диспетчеру");
    }
    result.and(stopped)
}

fn execute(handle: ServiceStatusHandle, cancel: CancellationToken) -> Result<()> {
    report(handle, ServiceState::StartPending, false)?;
    let paths = super::paths::service_paths(CONFIG_DIR.get().cloned().flatten())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("не удалось создать среду выполнения")?;

    runtime.block_on(runtime::run_with_paths(Some(paths), cancel, |phase| {
        let state = match phase {
            Phase::Ready => ServiceState::Running,
            Phase::Stopping => ServiceState::StopPending,
        };
        report(handle, state, false)
    }))
}

fn report(handle: ServiceStatusHandle, state: ServiceState, failed: bool) -> Result<()> {
    tracing::info!(status = ?state, success = !failed, "состояние службы Windows");
    handle
        .set_service_status(status(state, failed))
        .context("не удалось сообщить состояние диспетчеру служб")
}

fn status(state: ServiceState, failed: bool) -> ServiceStatus {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: if failed {
            ServiceExitCode::ServiceSpecific(1)
        } else {
            ServiceExitCode::NO_ERROR
        },
        checkpoint: u32::from(pending),
        wait_hint: if pending {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_phases_do_not_advertise_readiness_or_controls() {
        for state in [ServiceState::StartPending, ServiceState::StopPending] {
            let pending = status(state, false);
            assert!(pending.controls_accepted.is_empty());
            assert!(pending.checkpoint > 0);
            assert!(!pending.wait_hint.is_zero());
        }
        let ready = status(ServiceState::Running, false);
        assert!(ready.controls_accepted.contains(ServiceControlAccept::STOP));
        assert_eq!(ready.checkpoint, 0);
        assert_ne!(
            status(ServiceState::Stopped, true).exit_code,
            ServiceExitCode::NO_ERROR
        );
    }

    #[test]
    fn config_dir_is_settable_once() {
        let _ = CONFIG_DIR.set(Some(PathBuf::from("C:/penguin")));
        assert!(CONFIG_DIR.get().is_some());
    }

    #[test]
    fn service_name_matches_the_installer() {
        assert_eq!(penguin_platform::service::SERVICE_NAME, "PenguinVpn");
    }
}
