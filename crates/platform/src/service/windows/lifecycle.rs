//! Запуск и остановка с общим ограничением времени на переход.

use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE};
use windows_service::service::{Service, ServiceAccess, ServiceState, ServiceStatus as Report};

use super::manager::{classify, is_code, open};
use crate::service::ServiceStatus;
use crate::service::windows_transition::{Action, Phase, next};
use crate::{PlatformError, PlatformResult};

const TIMEOUT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(200);

/// Состояние службы. Только ERROR_SERVICE_DOES_NOT_EXIST означает отсутствие.
pub fn status() -> PlatformResult<ServiceStatus> {
    let Some(service) = open(ServiceAccess::QUERY_STATUS)? else {
        return Ok(ServiceStatus::NotInstalled);
    };
    Ok(match query(&service)?.current_state {
        ServiceState::Running => ServiceStatus::Running,
        ServiceState::Stopped => ServiceStatus::Stopped,
        _ => ServiceStatus::Transitioning,
    })
}

/// Запускает остановленную службу и ждёт подтверждения SCM.
pub fn start() -> PlatformResult<()> {
    let service = open(ServiceAccess::START | ServiceAccess::QUERY_STATUS)?
        .ok_or_else(|| PlatformError::Service("служба не установлена".into()))?;
    transition(&service, Phase::Running)
}

/// Останавливает работающую службу и ждёт подтверждения SCM.
pub fn stop() -> PlatformResult<()> {
    if let Some(service) = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)? {
        transition(&service, Phase::Stopped)?;
    }
    Ok(())
}

fn query(service: &Service) -> PlatformResult<Report> {
    service
        .query_status()
        .map_err(|err| classify(err, "состояние службы"))
}

fn phase(state: ServiceState) -> Phase {
    match state {
        ServiceState::Stopped => Phase::Stopped,
        ServiceState::StartPending => Phase::Starting,
        ServiceState::Running => Phase::Running,
        ServiceState::StopPending => Phase::Stopping,
        ServiceState::Paused => Phase::Paused,
        _ => Phase::Changing,
    }
}

fn transition(service: &Service, target: Phase) -> PlatformResult<()> {
    let started = Instant::now();
    let mut previous = None;
    let mut requested = false;
    loop {
        let report = query(service)?;
        let state = report.current_state;
        if previous != Some(state) {
            tracing::info!(?state, ?target, elapsed_ms = ?started.elapsed().as_millis(), "SCM");
            previous = Some(state);
        }
        let action = next(phase(state), target, requested);
        if action == Action::Done {
            return Ok(());
        }
        if started.elapsed() >= TIMEOUT {
            tracing::error!(
                ?target,
                ?state,
                checkpoint = report.checkpoint,
                "таймаут SCM"
            );
            return Err(PlatformError::Service(format!(
                "превышено время перехода из {state:?} в {target:?}"
            )));
        }
        if action != Action::Wait {
            request(service, action, &report)?;
            requested = true;
        }
        std::thread::sleep(POLL);
    }
}

fn request(service: &Service, action: Action, report: &Report) -> PlatformResult<()> {
    match action {
        Action::Start => match service.start::<&str>(&[]) {
            Ok(()) => Ok(()),
            Err(err) if is_code(&err, ERROR_SERVICE_ALREADY_RUNNING) => Ok(()),
            Err(err) => Err(classify(err, "не удалось запустить службу")),
        },
        Action::Stop => match service.stop() {
            Ok(_) => Ok(()),
            Err(err) if is_code(&err, ERROR_SERVICE_NOT_ACTIVE) => Ok(()),
            Err(err) => Err(classify(err, "не удалось остановить службу")),
        },
        Action::Failed => {
            tracing::error!(code = ?report.exit_code, "служба завершилась при запуске");
            Err(PlatformError::Service(format!(
                "служба завершилась при запуске: {:?}",
                report.exit_code
            )))
        }
        Action::Paused => Err(PlatformError::Service("служба приостановлена".into())),
        Action::InProgress | Action::Wait | Action::Done => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_of_a_missing_service_is_not_an_error() {
        if let Err(err) = status() {
            assert!(err.needs_privileges(), "неожиданная ошибка: {err}");
        }
    }
}
