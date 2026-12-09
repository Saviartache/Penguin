//! Выбор журнала до исполнения команды и до запроса прав.

use std::time::Duration;

use penguin_config::{ConfigError, Paths};
use penguin_platform::PlatformError;

use crate::args::{Cli, Command};

pub(crate) fn init(cli: &Cli, elevated: bool) {
    let paths = if cli.service || (elevated && cli.needs_elevation()) {
        Paths::machine()
    } else if let Some(dir) = &cli.config_dir {
        Some(Paths::rooted(dir))
    } else if elevated {
        Paths::machine().filter(|paths| {
            paths.data_dir().is_dir() && penguin_daemon::prepare_machine_directories().is_ok()
        })
    } else {
        Paths::user().ok()
    };
    let dir = paths.map(|paths| paths.logs_dir());
    let role = prefix(cli);
    penguin_daemon::logging::init(dir.as_deref(), role, cli.writes_to_console(), cli.verbose);
    tracing::info!(
        role,
        pid = std::process::id(),
        version = env!("CARGO_PKG_VERSION"),
        elevated,
        "запуск Penguin"
    );
}

fn prefix(cli: &Cli) -> &'static str {
    match cli.command {
        Some(Command::Service(_)) => "service.log",
        Some(Command::Client(_)) => "cli.log",
        None if cli.service => "penguin.log",
        None if cli.foreground => "foreground.log",
        None => "gui.log",
    }
}

pub(crate) fn finished(result: &anyhow::Result<()>, elapsed: Duration) {
    let elapsed_ms = elapsed.as_millis() as u64;
    if let Err(error) = result {
        let io = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>());
        tracing::error!(
            elapsed_ms,
            stage = failure_stage(error),
            error_kind = ?io.map(std::io::Error::kind),
            os_code = ?io.and_then(std::io::Error::raw_os_error),
            "ошибка выполнения"
        );
    } else {
        tracing::info!(elapsed_ms, "работа завершена");
    }
}

fn failure_stage(error: &anyhow::Error) -> &'static str {
    if let Some(error) = error.downcast_ref::<ConfigError>() {
        return match error {
            ConfigError::Parse { .. } => "config.parse",
            ConfigError::Invalid { .. } => "config.validate",
            ConfigError::FutureVersion { .. } => "config.version",
            ConfigError::Locked => "config.lock",
            ConfigError::NoConfigDir => "config.directory",
            ConfigError::Io { .. } => "config.io",
        };
    }
    match error.downcast_ref::<PlatformError>() {
        Some(PlatformError::PermissionDenied(_)) => "permissions",
        Some(PlatformError::Service(_)) => "service",
        Some(_) => "platform",
        None => "command",
    }
}

#[cfg(test)]
mod tests {
    use penguin_cli::args::Parsed;

    use super::*;

    #[test]
    fn roles_have_independent_files_and_console_policy() {
        for (args, file, console) in [
            (vec![], "gui.log", false),
            (vec!["doctor"], "cli.log", true),
            (vec!["service", "status"], "service.log", true),
            (vec!["--service"], "penguin.log", false),
            (vec!["--foreground"], "foreground.log", true),
        ] {
            let args = args.into_iter().map(String::from).collect();
            let Ok(Parsed::Run(cli)) = crate::args::parse(args) else {
                panic!("command");
            };
            assert_eq!(prefix(&cli), file);
            assert_eq!(cli.writes_to_console(), console);
        }
    }
}
