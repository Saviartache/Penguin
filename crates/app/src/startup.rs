//! Подготовка данных и передача команды через границу привилегий.

use anyhow::{Context, Result};

use crate::args::{Cli, Command, ServiceCommand};
use crate::{logging, service, single};

pub(crate) fn run(mut cli: Cli) -> Result<()> {
    let started = std::time::Instant::now();
    let elevated = penguin_platform::is_elevated();
    anyhow::ensure!(
        !cli.elevated_helper || elevated,
        "помощник не получил права администратора"
    );
    if elevated && cli.command.is_none() && !cli.service && !cli.foreground {
        #[cfg(windows)]
        penguin_platform::window::show_elevated_warning();
        anyhow::bail!("откройте Penguin без повышения прав, администратор нужен только службе");
    }
    anyhow::ensure!(
        !cli.service || elevated,
        "службе нужны права администратора"
    );
    if elevated && (cli.service || cli.needs_elevation()) {
        penguin_daemon::prepare_machine_directories()?;
    }
    logging::init(&cli, elevated);
    let result = launch(&mut cli, elevated);
    logging::finished(&result, started.elapsed());
    result
}

fn launch(cli: &mut Cli, elevated: bool) -> Result<()> {
    if !elevated && uses_profile(cli) {
        let copied = penguin_config::Paths::user()?.migrate_user_data()?;
        if copied > 0 {
            tracing::info!(copied, "перенесены данные пользователя");
        }
    }
    prepare_arguments(cli, elevated)?;
    if cli.needs_elevation() && !elevated {
        if matches!(cli.command, Some(Command::Service(ServiceCommand::Ensure)))
            && service::try_user_start()?
        {
            println!("Служба готова.");
            return Ok(());
        }
        return elevate_and_exit(cli);
    }

    match &cli.command {
        Some(Command::Service(command)) => service::run(*command, cli),
        Some(Command::Client(command)) => {
            penguin_cli::run(command, cli.config_dir.as_deref(), cli.json)
        }
        None if cli.service => penguin_daemon::service::run_as_service(cli.config_dir.take()),
        None if cli.foreground => penguin_daemon::runtime::run_foreground(cli.config_dir.take()),
        None => {
            // Второе окно тихо уступает первому.
            let Some(_single) = single::lock_window()? else {
                tracing::info!("окно уже открыто");
                return Ok(());
            };
            penguin_gui::run(cli.tray).context("окно не открылось")
        }
    }
}

fn uses_profile(cli: &Cli) -> bool {
    use penguin_cli::args::Command as Client;

    match &cli.command {
        Some(Command::Service(command)) => service::prepares_service(command),
        Some(Command::Client(Client::Update(_) | Client::Deploy(_))) => false,
        _ => cli.config_dir.is_none() && !cli.service,
    }
}

/// Сохраняет пользователя до смены окружения.
fn prepare_arguments(cli: &mut Cli, elevated: bool) -> Result<()> {
    let no_import =
        cli.controller_uid.is_none() && cli.controller_sid.is_none() && cli.import_config.is_none();
    let Some(Command::Service(command)) = &cli.command else {
        anyhow::ensure!(no_import, "параметры контроллера требуют команды службы");
        return Ok(());
    };
    anyhow::ensure!(
        cli.config_dir.is_none(),
        "команды управления службой используют системный каталог"
    );
    if !service::prepares_service(command) {
        anyhow::ensure!(no_import, "эта команда не меняет контроллер");
        return Ok(());
    }
    anyhow::ensure!(
        !penguin_platform::build_stamp().is_empty(),
        "не удалось определить сборку клиента"
    );
    if !elevated {
        // HOME повышенной учётной записи источником импорта быть не может.
        cli.controller_uid = penguin_daemon::current_user_id();
        cli.controller_sid = penguin_daemon::current_controller_sid()?;
        if cli.import_config.is_none() {
            let path = penguin_config::Paths::user()?.config_file();
            if path.try_exists()? {
                cli.import_config = Some(path);
            }
        }
    } else if cli.controller_sid.is_none() {
        cli.controller_sid = match penguin_daemon::approved_controller_sid()? {
            Some(sid) => Some(sid),
            None => penguin_daemon::current_controller_sid()?,
        };
    }
    if let Some(path) = &cli.import_config {
        cli.import_config = Some(std::path::absolute(path).context("invalid import path")?);
    }
    Ok(())
}

/// Перезапускает себя с правами и завершает текущий процесс.
fn elevate_and_exit(cli: &Cli) -> Result<()> {
    let arguments = elevated_arguments(cli);
    let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();

    tracing::info!("запрошены права администратора");
    if penguin_platform::run_elevated(&borrowed)? {
        tracing::info!("помощник завершил команду службы");
        if matches!(cli.command, Some(Command::Service(ServiceCommand::Ensure))) {
            anyhow::ensure!(
                penguin_daemon::current_service_ready()?,
                "нет доступа к службе после установки"
            );
        }
        return Ok(());
    }
    tracing::warn!("пользователь отклонил запрос прав");
    std::process::exit(penguin_platform::elevate::ELEVATION_REFUSED);
}

/// Помощник не запрашивает повышение повторно.
fn elevated_arguments(cli: &Cli) -> Vec<String> {
    let name = match cli.command {
        Some(Command::Service(ServiceCommand::Ensure)) => "ensure",
        Some(Command::Service(ServiceCommand::Install)) => "install",
        Some(Command::Service(ServiceCommand::Uninstall)) => "uninstall",
        Some(Command::Service(ServiceCommand::Restart)) => "restart",
        Some(Command::Service(ServiceCommand::Start)) => "start",
        Some(Command::Service(ServiceCommand::Stop)) => "stop",
        // Остальные команды отсеяны в `needs_elevation`.
        _ => "status",
    };
    let mut arguments = vec![
        "service".to_owned(),
        name.to_owned(),
        "--elevated-helper".to_owned(),
    ];

    if let Some(dir) = &cli.config_dir {
        // Кавычки пути ставит платформа, передающая аргументы одной строкой.
        arguments.extend(["--config-dir".to_owned(), dir.display().to_string()]);
    }
    if cli.verbose {
        arguments.push("--verbose".to_owned());
    }
    if let Some(uid) = cli.controller_uid {
        arguments.extend(["--controller-uid".to_owned(), uid.to_string()]);
    }
    if let Some(sid) = &cli.controller_sid {
        arguments.extend(["--controller-sid".to_owned(), sid.clone()]);
    }
    if let Some(path) = &cli.import_config {
        arguments.extend(["--import-config".to_owned(), path.display().to_string()]);
    }
    arguments
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args;
    use penguin_cli::args::Parsed;

    fn parse(args: &[String]) -> Cli {
        match args::parse(args.to_vec()) {
            Ok(Parsed::Run(cli)) => cli,
            other => panic!("не запуск: {other:?}"),
        }
    }

    fn cli(args: &[&str]) -> Cli {
        parse(
            &args
                .iter()
                .skip(1)
                .map(|arg| (*arg).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn elevated_arguments_keep_the_command() {
        assert_eq!(
            elevated_arguments(&cli(&["penguin", "service", "ensure"])),
            ["service", "ensure", "--elevated-helper"]
        );
        assert_eq!(
            elevated_arguments(&cli(&["penguin", "service", "install"])),
            ["service", "install", "--elevated-helper"]
        );
    }

    #[test]
    fn elevated_arguments_keep_the_config_directory() {
        let arguments = elevated_arguments(&cli(&[
            "penguin",
            "service",
            "ensure",
            "--config-dir",
            "C:/penguin",
        ]));

        assert!(arguments.iter().any(|argument| argument == "--config-dir"));
        assert!(
            arguments
                .iter()
                .any(|argument| argument.contains("penguin"))
        );
    }

    #[test]
    fn a_path_with_spaces_stays_one_argument() {
        // Кавычки поставит платформа; здесь они стали бы частью имени.
        let arguments = elevated_arguments(&cli(&[
            "penguin",
            "service",
            "ensure",
            "--config-dir",
            "C:/Program Files/Penguin",
        ]));

        let path = arguments.last().expect("путь есть");
        assert_eq!(path, "C:/Program Files/Penguin");
    }

    #[test]
    fn verbose_survives_the_elevation() {
        let arguments = elevated_arguments(&cli(&["penguin", "service", "ensure", "--verbose"]));
        assert!(arguments.iter().any(|argument| argument == "--verbose"));
    }

    #[test]
    fn desktop_identity_and_import_source_survive_elevation() {
        let original = cli(&[
            "penguin",
            "service",
            "ensure",
            "--controller-uid",
            "501",
            "--import-config",
            "/Users/alice/My Settings/config.toml",
        ]);
        let reparsed = parse(&elevated_arguments(&original));
        assert_eq!(reparsed.controller_uid, Some(501));
        assert_eq!(reparsed.import_config, original.import_config);
    }

    #[test]
    fn windows_controller_and_redirected_documents_survive_uac() {
        let original = cli(&[
            "penguin",
            "service",
            "ensure",
            "--controller-sid",
            "S-1-5-21-1-2-3-1001",
            "--import-config",
            "D:/Документы/Saviartache's Projects/k7m3v9qx/config/config.toml",
        ]);
        let reparsed = parse(&elevated_arguments(&original));
        assert_eq!(reparsed.controller_sid, original.controller_sid);
        assert_eq!(reparsed.import_config, original.import_config);
    }

    #[test]
    fn service_commands_do_not_silently_ignore_custom_config() {
        let mut cli = cli(&["penguin", "service", "ensure", "--config-dir", "custom"]);
        assert!(prepare_arguments(&mut cli, false).is_err());
    }

    #[test]
    fn read_only_commands_cannot_grant_control() {
        let mut cli = cli(&["penguin", "service", "status", "--controller-uid", "501"]);
        assert!(prepare_arguments(&mut cli, false).is_err());
    }

    #[test]
    fn maintenance_and_explicit_profiles_do_not_migrate_user_files() {
        for args in [
            &["penguin", "service", "status"][..],
            &["penguin", "service", "stop"],
            &["penguin", "update", "check"],
            &["penguin", "profiles", "list", "--config-dir", "test"],
        ] {
            assert!(!uses_profile(&cli(args)));
        }
        assert!(uses_profile(&cli(&["penguin", "service", "ensure"])));
        assert!(uses_profile(&cli(&["penguin"])));
    }
}
