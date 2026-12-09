//! Команды терминала: `socks`, `http`, `rules`, `profiles`, `doctor`.
//!
//! Роль выбирает `crates/app`. Модуль `settings` выбирает файл или IPC.

pub mod args;
pub mod askpass;
pub mod commands;
pub mod output;
mod settings;

use anyhow::{Context, Result};
use args::Command;
use output::Format;
use settings::Settings;

/// Выполняет команду терминала.
pub fn run(command: &Command, config_dir: Option<&std::path::Path>, json: bool) -> Result<()> {
    let format = Format::from_flag(json);
    let load = || Settings::open(config_dir)?.load();
    let paths = || penguin_config::Paths::user_or_rooted(config_dir);
    tracing::info!(operation = operation(command), "команда клиента");
    match command {
        Command::Socks(socks) => block_on(commands::socks::run(
            &load()?,
            socks,
            commands::socks::Kind::Socks5,
        )),
        Command::Http(http) => block_on(commands::socks::run(
            &load()?,
            http,
            commands::socks::Kind::Http,
        )),
        Command::Profiles(command) => commands::profiles::run(&load()?, command, format),
        Command::Rules(command) => commands::rules::run(&load()?, command, format),
        Command::Doctor => commands::doctor::run(config_dir, format),
        Command::Update(update) => commands::update::run(update, format),
        Command::Geoip(servers) => commands::geoip::run(servers, &paths()?, format),
        Command::Deploy(args::DeployCommand::Pingwin) => commands::deploy::run(format),
        Command::I2pd(args::I2pdCommand::Install) => commands::i2pd::install(&paths()?, format),
        Command::Subscription(command) => commands::subscription::run(command, config_dir, format),
    }
}

fn operation(command: &Command) -> &'static str {
    match command {
        Command::Socks(_) => "socks",
        Command::Http(_) => "http",
        Command::Profiles(_) => "profiles",
        Command::Rules(_) => "rules",
        Command::Doctor => "doctor",
        Command::Update(_) => "update",
        Command::Geoip(_) => "geoip",
        Command::Deploy(_) => "deploy",
        Command::I2pd(_) => "i2pd",
        Command::Subscription(_) => "subscription",
    }
}

/// Пул потоков нужен только локальному прокси.
fn block_on<F: std::future::Future<Output = Result<()>>>(future: F) -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("не удалось создать среду выполнения")?
        .block_on(future)
}
