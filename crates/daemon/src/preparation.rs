//! Подготовка с повышенными правами до регистрации и запуска службы.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use penguin_config::{ConfigStore, Paths, migrate, validate};

#[cfg(unix)]
#[path = "preparation_unix.rs"]
mod unix;

const MAX_CONFIG_SIZE: u64 = 4 * 1024 * 1024;

/// Готовит машинные каталоги и импортирует настройки; нужны права. Имеющиеся
/// настройки не заменяются. Возвращает `true`, если сменился доступ контроллера
/// (нужен перезапуск слушателя).
pub fn prepare_service(
    controller_uid: Option<u32>,
    import_config: Option<&Path>,
    controller_sid: Option<&str>,
) -> Result<bool> {
    let machine = machine_paths()?;
    #[cfg(unix)]
    ensure!(controller_sid.is_none(), "SID requires Windows");
    #[cfg(windows)]
    {
        ensure!(controller_uid.is_none(), "UID requires Unix");
        if let Some(sid) = controller_sid {
            ensure!(
                penguin_core::identity::valid_controller_sid(sid),
                "invalid controller SID"
            );
        }
    }
    prepare_directories(&machine, 0)?;
    prepare_config(&machine, controller_uid, import_config, 0, controller_sid)?;
    #[cfg(unix)]
    let approval = controller_uid.map(penguin_ipc::authorize_controller);
    #[cfg(windows)]
    let approval = controller_sid.map(penguin_ipc::authorize_controller_sid);
    let changed = approval
        .transpose()
        .context("could not authorize service controller")?
        .unwrap_or(false);
    tracing::info!(changed, "настройки и доступ службы подготовлены");
    Ok(changed)
}

fn machine_paths() -> Result<Paths> {
    ensure!(
        penguin_platform::privilege::is_elevated(),
        "service preparation requires elevated privileges"
    );
    Paths::machine().context("machine configuration directory is unavailable")
}

/// Защищает машинные каталоги до открытия журналов и блокировок.
pub fn prepare_machine_directories() -> Result<()> {
    prepare_directories(&machine_paths()?, 0)
}

fn prepare_directories(paths: &Paths, owner: u32) -> Result<()> {
    #[cfg(unix)]
    for directory in [paths.config_dir(), paths.data_dir()] {
        unix::prepare_directory(directory, owner)
            .context("could not prepare private machine directory")?;
    }
    #[cfg(windows)]
    {
        use penguin_platform::machine_directory::{Access, protect};

        let _ = owner;
        let root = paths
            .config_dir()
            .parent()
            .context("missing service root")?;
        let parent = root.parent().context("missing publisher directory")?;
        protect(parent, Access::SharedParent)?;
        for dir in [root, paths.config_dir(), paths.data_dir()] {
            protect(dir, Access::Private).context("unsafe machine directory")?;
        }
    }
    Ok(())
}

fn prepare_config(
    paths: &Paths,
    controller_uid: Option<u32>,
    source: Option<&Path>,
    owner: u32,
    controller_sid: Option<&str>,
) -> Result<()> {
    #[cfg(windows)]
    let _ = owner;
    let target = paths.config_file();
    if target.try_exists()? || std::fs::symlink_metadata(&target).is_ok() {
        #[cfg(unix)]
        unix::protect_config(&target, owner)?;
        return Ok(());
    }
    let Some(source) = source else {
        return Ok(());
    };
    let raw = read_import(source, controller_uid, controller_sid)?;
    // Ошибки могут содержать пароли: источник отбрасываем
    let config = ConfigStore::parse(&raw, source)
        .and_then(migrate::migrate)
        .and_then(|config| {
            validate::validate(&config)?;
            Ok(config)
        })
        .map_err(|_| anyhow::anyhow!("imported configuration is invalid or unsupported"))?;
    penguin_router::ruleset::RuleSet::compile(&config.routing, &Default::default())
        .map_err(|_| anyhow::anyhow!("imported configuration is invalid or unsupported"))?;
    let body = toml::to_string_pretty(&config)
        .map_err(|_| anyhow::anyhow!("could not serialize imported configuration"))?;
    let changed = penguin_config::create_private(&target, body.as_bytes())?;
    tracing::info!(changed, "импорт настроек службы завершён");
    Ok(())
}

fn read_import(
    source: &Path,
    controller_uid: Option<u32>,
    controller_sid: Option<&str>,
) -> Result<String> {
    #[cfg(unix)]
    let file = {
        let _ = controller_sid;
        unix::open_import(source, controller_uid)?
    };
    #[cfg(windows)]
    let file = {
        let _ = controller_uid;
        windows::open_import(source, controller_sid)?
    };
    let metadata = file.metadata().context("could not inspect import source")?;
    ensure!(metadata.is_file(), "import source must be a regular file");
    ensure!(
        metadata.len() <= MAX_CONFIG_SIZE,
        "import source exceeds 4 MiB"
    );
    let mut raw = String::new();
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_string(&mut raw)
        .context("could not read import source as UTF-8")?;
    ensure!(
        raw.len() as u64 <= MAX_CONFIG_SIZE,
        "import source exceeds 4 MiB"
    );
    Ok(raw)
}

#[cfg(windows)]
#[path = "preparation_windows.rs"]
mod windows;

#[cfg(test)]
#[path = "preparation_tests.rs"]
mod tests;
