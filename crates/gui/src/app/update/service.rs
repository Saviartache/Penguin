//! Запуск и остановка службы от имени окна.

use std::process::Output;
use std::time::{Duration, Instant};

use penguin_ipc::schema::{LogLevel, Request, Response};
use penguin_platform::elevate::ELEVATION_REFUSED;
use uikit::{Task, window};

use crate::app::App;
use crate::app::message::{HomeMessage, Message, ServiceOutcome, WindowMessage};

const ENSURE_TIMEOUT: Duration = Duration::from_secs(180);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Только явный запуск или повтор кнопкой. Переподключение IPC прав не просит.
pub fn bootstrap() -> Task<Message> {
    Task::perform(ensure(), |ready| {
        Message::Home(HomeMessage::ServiceChecked(ready))
    })
}

pub(super) fn retry(app: &mut App) -> Task<Message> {
    let connection = &mut app.state_mut().connection;
    if connection.online || connection.is_busy_with_service() {
        return Task::none();
    }
    connection.starting = true;
    connection.push_log(LogLevel::Info, crate::i18n::s().service_starting.to_owned());
    bootstrap()
}

async fn ensure() -> ServiceOutcome {
    let started = Instant::now();
    tracing::info!("проверка службы через service ensure");
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => return ServiceOutcome::Failed(err.to_string()),
    };
    let mut command = crate::self_exec::child(&executable, &["service", "ensure"]);
    let result = tokio::time::timeout(ENSURE_TIMEOUT, command.output()).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(Ok(output)) => {
            tracing::info!(elapsed_ms, code = ?output.status.code(), "service ensure завершён");
            outcome(output)
        }
        Ok(Err(err)) => {
            tracing::error!(elapsed_ms, kind = ?err.kind(), "сбой запуска service ensure");
            ServiceOutcome::Failed(err.to_string())
        }
        Err(_) => {
            tracing::error!(elapsed_ms, "истёк срок service ensure");
            ServiceOutcome::Failed(crate::i18n::s().service_silent.to_owned())
        }
    }
}

fn outcome(output: Output) -> ServiceOutcome {
    match output.status.code() {
        Some(0) => ServiceOutcome::Ready,
        Some(ELEVATION_REFUSED) => ServiceOutcome::Refused,
        _ => ServiceOutcome::Failed(crate::self_exec::failure(&output.stderr, output.status)),
    }
}

pub(super) fn checked(app: &mut App, outcome: ServiceOutcome) -> Task<Message> {
    let connection = &mut app.state_mut().connection;
    connection.starting = false;
    if connection.stopping {
        connection.online = outcome == ServiceOutcome::Ready;
        return finish_close(app);
    }
    if connection.online {
        return Task::none();
    }
    let message = match outcome {
        ServiceOutcome::Ready => {
            connection.error = None;
            return Task::none();
        }
        ServiceOutcome::Refused => crate::i18n::s().service_needs_rights.to_owned(),
        ServiceOutcome::Failed(reason) => reason,
    };
    connection.mark_offline(message.clone());
    connection.push_log(LogLevel::Error, message);
    super::subscriptions::service_result(app)
}

pub(super) fn close(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    let connection = &mut state.connection;
    if connection.stopping {
        return Task::none();
    }
    if !connection.online && !connection.starting && state.writing.is_none() {
        return window::close(app.window());
    }
    connection.stopping = true;
    connection.reload = None;
    state.servers.sync.running = None;
    connection.push_log(LogLevel::Info, crate::i18n::s().service_stopping.to_owned());
    if state.writing.is_some() {
        tracing::info!("ожидание записи настроек перед выходом");
        return Task::none();
    }
    finish_close(app)
}

pub(super) fn finish_close(app: &App) -> Task<Message> {
    let connection = &app.state().connection;
    if connection.starting || app.state().writing.is_some() || app.state().servers.sync.forgetting {
        Task::none()
    } else if connection.online {
        shutdown()
    } else {
        window::close(app.window())
    }
}

fn shutdown() -> Task<Message> {
    Task::perform(shutdown_service(), |()| {
        Message::Window(WindowMessage::Stopped)
    })
}

pub(super) async fn shutdown_service() {
    let started = Instant::now();
    let request = crate::ipc::client::send(Request::Shutdown);
    let result = tokio::time::timeout(SHUTDOWN_TIMEOUT, request).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(Ok(Response::Ok)) => tracing::info!(elapsed_ms, "остановка службы подтверждена"),
        Ok(Ok(_)) => tracing::error!(elapsed_ms, "служба не подтвердила остановку"),
        Ok(Err(_)) => tracing::warn!(elapsed_ms, "при остановке потеряна связь со службой"),
        Err(_) => tracing::error!(elapsed_ms, "истёк срок остановки службы"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_and_service_failure_are_distinct() {
        for (code, expected) in [
            (0, ServiceOutcome::Ready),
            (ELEVATION_REFUSED, ServiceOutcome::Refused),
            (1, ServiceOutcome::Failed("failed".to_owned())),
        ] {
            let output = tokio::process::Command::new("/bin/sh")
                .args(["-c", &format!("echo failed >&2; exit {code}")])
                .output()
                .await
                .expect("exit");
            assert_eq!(outcome(output), expected);
        }
    }

    #[test]
    fn closing_during_start_waits_and_stops_once() {
        let (mut app, _) = App::new(uikit::ThemeType::Dark, false);
        assert_eq!(close(&mut app).units(), 0);
        assert!(app.state().connection.stopping);
        assert!(checked(&mut app, ServiceOutcome::Ready).units() > 0);
        assert_eq!(close(&mut app).units(), 0);
    }

    #[test]
    fn closing_waits_for_the_last_write_even_on_failure() {
        use super::super::commands;

        let mut app = App::online_for_test();
        let _ = commands::save_rules(&mut app);
        let _ = commands::save_rules(&mut app);
        assert_eq!(close(&mut app).units(), 0);
        assert_eq!(commands::saved(&mut app, Ok(())).units(), 1);
        assert!(app.state().writing.is_some());
        assert_eq!(commands::saved(&mut app, Err("denied".into())).units(), 1);
        assert!(app.state().writing.is_none());
        assert_eq!(close(&mut app).units(), 0);
    }
}
