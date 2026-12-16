//! Обновление программы.
//!
//! В сеть окно не ходит: проверку и установку делает отдельный процесс — это же приложение,
//! запущенное как `penguin update check|install`. Окно читает его вывод и перезапускается.

use std::path::PathBuf;
use std::process::Command;

use penguin_ipc::schema::LogLevel;
use penguin_update::CheckReport;
use uikit::Task;

use crate::app::App;
use crate::app::message::{Message, UpdateMessage, WindowMessage};
use crate::app::state::UpdateStatus;
use crate::app::update::service::shutdown_service;

/// Разбирает сообщения обновления.
pub fn handle(app: &mut App, message: UpdateMessage) -> Task<Message> {
    match message {
        UpdateMessage::Check => begin_check(app, true),
        UpdateMessage::Checked { manual, result } => checked(app, manual, result),
        UpdateMessage::Install => install(app),
        UpdateMessage::Dismissed => {
            app.state_mut().updates.dialog = false;
            Task::none()
        }
        UpdateMessage::Installed(result) => installed(app, result),
    }
}

/// Проверка при запуске: раз за сеанс, если включена.
pub fn startup_check(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    if std::mem::replace(&mut state.updates.startup_done, true) {
        return Task::none();
    }
    if !state.config.app.check_updates {
        return Task::none();
    }
    begin_check(app, false)
}

fn begin_check(app: &mut App, manual: bool) -> Task<Message> {
    let updates = &mut app.state_mut().updates;
    if matches!(
        updates.status,
        UpdateStatus::Checking | UpdateStatus::Installing | UpdateStatus::Restarting
    ) {
        return Task::none();
    }
    updates.status = UpdateStatus::Checking;
    Task::perform(check(), move |result| {
        Message::Update(UpdateMessage::Checked { manual, result })
    })
}

fn checked(app: &mut App, manual: bool, result: Result<CheckReport, String>) -> Task<Message> {
    let state = app.state_mut();
    match result {
        Ok(CheckReport {
            available: Some(found),
            ..
        }) => {
            if !manual {
                let strings = crate::i18n::s();
                state.connection.push_log(
                    LogLevel::Info,
                    format!("{}: {}", strings.update_available, found.version),
                );
            }
            state.updates.status = UpdateStatus::Available(found);
            state.updates.dialog = true;
        }
        Ok(_) => {
            state.updates.status = UpdateStatus::Idle;
            if manual {
                state
                    .connection
                    .push_log(LogLevel::Info, crate::i18n::s().update_latest.to_owned());
            }
        }
        Err(reason) => failed(app, reason),
    }
    Task::none()
}

fn install(app: &mut App) -> Task<Message> {
    let updates = &mut app.state_mut().updates;
    if !matches!(updates.status, UpdateStatus::Available(_)) {
        return Task::none();
    }
    updates.dialog = false;
    updates.status = UpdateStatus::Installing;
    Task::perform(run_install(), |result| {
        Message::Update(UpdateMessage::Installed(result))
    })
}

fn installed(app: &mut App, result: Result<PathBuf, String>) -> Task<Message> {
    let updates = &mut app.state_mut().updates;
    match result {
        Ok(executable) => {
            updates.status = UpdateStatus::Restarting;
            app.state_mut().connection.stopping = true;
            if app.state().writing.is_some() || app.state().servers.sync.forgetting {
                app.state_mut().updates.restart_after_save = Some(executable);
                return Task::none();
            }
            restart_after_save(app, executable)
        }
        Err(reason) => {
            failed(app, reason);
            app.state_mut().connection.stopping = false;
            Task::none()
        }
    }
}

fn failed(app: &mut App, reason: String) {
    let state = app.state_mut();
    tracing::warn!(stage = "update", "операция обновления не удалась");
    state.updates.status = UpdateStatus::Idle;
    state.updates.dialog = false;
    let label = crate::i18n::s().update_failed;
    let message = if reason.contains(['/', '\\', '@']) || reason.chars().any(char::is_control) {
        label.to_owned()
    } else {
        format!("{label}: {reason}")
    };
    state.connection.push_log(LogLevel::Error, message);
}

pub(super) fn restart_after_save(app: &App, executable: PathBuf) -> Task<Message> {
    let online = app.state().connection.online;
    Task::perform(restart(online, executable), |result| match result {
        Ok(()) => Message::Window(WindowMessage::Stopped),
        Err(reason) => Message::Update(UpdateMessage::Installed(Err(reason))),
    })
}

async fn check() -> Result<CheckReport, String> {
    tokio::task::spawn_blocking(|| {
        let output = crate::self_exec::run_self(&["update", "check", "--json"])?;
        parse_report(&output)
    })
    .await
    .map_err(|err| err.to_string())?
}

async fn run_install() -> Result<PathBuf, String> {
    tokio::task::spawn_blocking(|| {
        // До подмены: на Linux после неё путь работающего файла заканчивается на «(deleted)».
        let executable = std::env::current_exe().map_err(|err| err.to_string())?;
        crate::self_exec::run_self(&["update", "install"])?;
        Ok(executable)
    })
    .await
    .map_err(|err| err.to_string())?
}

/// Опускает службу, запускает новую сборку и отдаёт окну команду закрыться.
async fn restart(online: bool, executable: PathBuf) -> Result<(), String> {
    if online {
        shutdown_service().await;
    }
    let spawn = move || Command::new(executable).env(crate::RESTARTED, "1").spawn();
    tokio::task::spawn_blocking(spawn)
        .await
        .map_err(|err| err.to_string())?
        .map(drop)
        .map_err(|err| {
            tracing::error!(kind = ?err.kind(), "новая сборка не запустилась");
            err.to_string()
        })
}

fn parse_report(stdout: &[u8]) -> Result<CheckReport, String> {
    serde_json::from_slice(stdout).map_err(|err| format!("ответ проверки не разобрался: {err}"))
}

#[cfg(test)]
mod tests {
    use penguin_update::Available;

    use super::*;

    fn app() -> App {
        let (app, _task) = App::new(uikit::ThemeType::Dark, false);
        app
    }

    fn found() -> Available {
        Available {
            version: "0.8.0".into(),
            page_url: "https://github.com/Saviartache/penguin/releases/tag/v0.8.0".into(),
            archive_name: "a".into(),
            archive_url: "b".into(),
            sums_url: "c".into(),
        }
    }

    fn report(available: Option<Available>) -> CheckReport {
        CheckReport {
            current: "0.7.2".into(),
            available,
        }
    }

    #[test]
    fn a_found_release_is_offered_and_announced_once_at_startup() {
        let mut app = app();
        let before = app.state().connection.log.len();

        let _ = checked(&mut app, false, Ok(report(Some(found()))));

        assert_eq!(app.state().updates.status, UpdateStatus::Available(found()));
        assert_eq!(app.state().connection.log.len(), before + 1);
    }

    #[test]
    fn a_found_release_opens_the_dialog_and_closing_keeps_the_offer() {
        let mut app = app();
        let _ = checked(&mut app, true, Ok(report(Some(found()))));
        assert!(app.state().updates.dialog);

        let _ = handle(&mut app, UpdateMessage::Dismissed);
        assert!(!app.state().updates.dialog);
        assert_eq!(app.state().updates.status, UpdateStatus::Available(found()));
    }

    #[test]
    fn no_news_opens_no_dialog() {
        let mut app = app();
        let _ = checked(&mut app, true, Ok(report(None)));
        assert!(!app.state().updates.dialog);
    }

    #[test]
    fn a_manual_check_does_not_write_to_the_journal() {
        let mut app = app();
        let before = app.state().connection.log.len();

        let _ = checked(&mut app, true, Ok(report(Some(found()))));

        assert_eq!(app.state().connection.log.len(), before);
    }

    #[test]
    fn no_news_is_reported_as_latest() {
        let mut app = app();
        let _ = checked(&mut app, true, Ok(report(None)));
        assert_eq!(app.state().updates.status, UpdateStatus::Idle);
        assert_eq!(
            app.state().connection.log[0].message,
            crate::i18n::s().update_latest
        );
    }

    #[test]
    fn both_background_and_manual_failures_go_to_the_log() {
        let mut app = app();
        for manual in [false, true] {
            let _ = checked(&mut app, manual, Err("нет сети".into()));
            assert_eq!(app.state().updates.status, UpdateStatus::Idle);
            assert!(!app.state().updates.dialog);
        }
        assert_eq!(app.state().connection.log.len(), 2);
        for line in &app.state().connection.log {
            assert_eq!(line.level, LogLevel::Error);
            assert!(line.message.contains("нет сети"));
        }
    }

    #[test]
    fn startup_decides_once_and_respects_the_setting() {
        let mut app = app();
        app.state_mut().config.app.check_updates = false;

        let _ = startup_check(&mut app);
        assert!(app.state().updates.startup_done);
        assert_eq!(app.state().updates.status, UpdateStatus::Idle);

        // Второй вызов — после включения — ничего не меняет: решено на сеанс.
        app.state_mut().config.app.check_updates = true;
        let _ = startup_check(&mut app);
        assert_eq!(app.state().updates.status, UpdateStatus::Idle);
    }

    #[test]
    fn install_needs_an_offered_release() {
        let mut app = app();
        let _ = install(&mut app);
        assert_eq!(app.state().updates.status, UpdateStatus::Idle);

        app.state_mut().updates.status = UpdateStatus::Available(found());
        let _ = install(&mut app);
        assert_eq!(app.state().updates.status, UpdateStatus::Installing);
    }

    #[test]
    fn a_busy_check_is_not_started_twice() {
        let mut app = app();
        app.state_mut().updates.status = UpdateStatus::Installing;
        let _ = begin_check(&mut app, true);
        assert_eq!(app.state().updates.status, UpdateStatus::Installing);
    }

    #[test]
    fn a_failed_install_keeps_the_window_open_with_the_reason() {
        let mut app = app();
        let _ = installed(&mut app, Err("SHA-256 не сошёлся".into()));
        assert_eq!(app.state().updates.status, UpdateStatus::Idle);
        assert!(app.state().connection.log[0].message.contains("SHA-256"));
    }

    #[test]
    fn update_paths_and_urls_do_not_reach_the_journal() {
        let mut app = app();
        for reason in ["/private/update", "https://example.org/token", r"C:\test"] {
            let _ = installed(&mut app, Err(reason.into()));
            let line = app.state().connection.log.back().expect("ошибка");
            assert_eq!(line.message, crate::i18n::s().update_failed);
        }
    }

    #[tokio::test]
    async fn a_missing_new_executable_keeps_the_window_usable() {
        let mut app = app();
        app.state_mut().connection.stopping = true;
        let failure = restart(false, PathBuf::new()).await.expect_err("no file");
        let task = installed(&mut app, Err(failure));
        assert_eq!(task.units(), 0);
        assert!(!app.state().connection.stopping);
        assert_eq!(app.state().updates.status, UpdateStatus::Idle);
        assert_eq!(app.state().connection.log[0].level, LogLevel::Error);
    }

    #[test]
    fn the_report_the_cli_prints_is_understood() {
        let json = serde_json::to_vec(&report(Some(found()))).expect("json");
        assert_eq!(parse_report(&json).expect("разбор"), report(Some(found())));
        assert!(parse_report(b"not json").is_err());
    }
}
