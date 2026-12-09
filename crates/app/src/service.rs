//! Проверка установки, запуск через штатное разрешение и ремонт с повышением прав.

use anyhow::{Context, Result, ensure};
use penguin_platform::service::{self, ServiceStatus};

use crate::args::{Cli, ServiceCommand};

pub(crate) fn prepares_service(command: &ServiceCommand) -> bool {
    matches!(
        command,
        ServiceCommand::Ensure
            | ServiceCommand::Install
            | ServiceCommand::Start
            | ServiceCommand::Restart
    )
}

/// Успех требует ответа текущей сборки именно под учётной записью клиента.
pub(crate) fn try_user_start() -> Result<bool> {
    if !service::registered_verbatim() {
        tracing::info!("нужна установка или обновление службы");
        return Ok(false);
    }
    let status = service::status()?;
    match status {
        ServiceStatus::Running => return penguin_daemon::current_service_ready(),
        ServiceStatus::Transitioning if !cfg!(windows) => {
            tracing::info!("ожидание перехода службы");
        }
        ServiceStatus::Stopped | ServiceStatus::Transitioning => {
            tracing::info!("запуск с правами контроллера");
            if let Err(err) = service::user_start::request() {
                tracing::warn!("пользовательский запуск отклонён");
                if penguin_daemon::current_service_ready()? {
                    return Ok(true);
                }
                return if err.needs_privileges() || cfg!(target_os = "linux") {
                    Ok(false)
                } else {
                    Err(err.into())
                };
            }
        }
        ServiceStatus::NotInstalled => return Ok(false),
    }
    Ok(penguin_daemon::wait_until_ready().is_ok())
}

pub(crate) fn run(command: ServiceCommand, cli: &Cli) -> Result<()> {
    tracing::info!(operation = ?command, "команда службы");
    if command == ServiceCommand::Status {
        return penguin_daemon::status();
    }
    let _serial = penguin_daemon::instance::lock_service_commands()?;
    if command == ServiceCommand::Uninstall {
        return penguin_daemon::uninstall();
    }
    if command == ServiceCommand::Stop {
        return service::stop().context("не удалось остановить службу");
    }
    let status = service::status().context("не удалось узнать состояние службы")?;
    let register = needs_registration(command, status, service::registered_verbatim())?;
    tracing::info!(
        ?status,
        registered = !register,
        "проверена регистрация службы"
    );
    let was_running = matches!(
        status,
        ServiceStatus::Running | ServiceStatus::Transitioning
    );
    #[cfg(windows)]
    if was_running && penguin_daemon::approved_controller_sid()? != cli.controller_sid {
        tracing::info!("остановка службы перед сменой контроллера");
        service::stop().context("не удалось закрыть доступ прежнего контроллера")?;
    }
    let changed = penguin_daemon::prepare_service(
        cli.controller_uid,
        cli.import_config.as_deref(),
        cli.controller_sid.as_deref(),
    )?;
    if register {
        penguin_daemon::install()?;
    }
    #[cfg(windows)]
    service::user_start::allow_sid(cli.controller_sid.as_deref())?;
    #[cfg(unix)]
    service::user_start::allow(cli.controller_uid)?;
    if command != ServiceCommand::Install || was_running {
        let repair_pipe = cfg!(windows) && cli.elevated_helper && command == ServiceCommand::Ensure;
        start(register || changed || repair_pipe || command == ServiceCommand::Restart)?;
    }
    Ok(())
}

fn needs_registration(
    command: ServiceCommand,
    status: ServiceStatus,
    registered: bool,
) -> Result<bool> {
    let missing = status == ServiceStatus::NotInstalled;
    ensure!(
        !missing || matches!(command, ServiceCommand::Ensure | ServiceCommand::Install),
        "служба не установлена, выполните penguin service ensure"
    );
    Ok(missing || !registered || command == ServiceCommand::Install)
}

fn start(restart: bool) -> Result<()> {
    let status = service::status()?;
    if matches!(
        status,
        ServiceStatus::Running | ServiceStatus::Transitioning
    ) {
        if !restart && penguin_daemon::wait_until_ready().is_ok() {
            println!("Служба готова.");
            return Ok(());
        }
        tracing::info!("перезапуск службы");
        service::stop().context("не удалось остановить прежнюю службу")?;
    }
    service::start().context("не удалось запустить службу")?;
    penguin_daemon::wait_until_ready()?;
    println!("Служба готова.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_commands_that_can_launch_prepare_configuration_and_access() {
        use ServiceCommand::*;
        for command in [Ensure, Install, Start, Restart] {
            assert!(prepares_service(&command));
        }
        for command in [Stop, Uninstall, Status] {
            assert!(!prepares_service(&command));
        }
    }

    #[test]
    fn registration_repairs_stale_builds_without_implicit_install_on_start() {
        use ServiceCommand::*;
        use ServiceStatus::*;
        assert!(needs_registration(Start, NotInstalled, false).is_err());
        assert!(needs_registration(Restart, NotInstalled, false).is_err());
        assert!(needs_registration(Ensure, NotInstalled, false).expect("install"));
        assert!(needs_registration(Install, Running, true).expect("explicit"));
        for command in [Ensure, Start, Restart] {
            assert!(needs_registration(command, Stopped, false).expect("repair"));
            assert!(!needs_registration(command, Running, true).expect("reuse"));
        }
    }
}
