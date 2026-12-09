//! i2pd для протокола I2P: закреплённый выпуск в каталог пользователя.
//!
//! Окно зовёт это само (`AGENTS.md` §1.11) и передаёт файл службе: каталог
//! пользователя служба не читает, а запускает только совпавший с суммой.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use penguin_config::Paths;
use penguin_i2pd::Build;
use penguin_i2pd::release::{TAG, VERSION, file_name};
use serde::Serialize;

use crate::output::{Format, emit};

/// Файл ~5–10 МБ; предел с запасом.
const LIMIT: u64 = 64 * 1024 * 1024;

/// Что поставлено.
#[derive(Debug, Serialize)]
struct Installed {
    path: PathBuf,
    version: &'static str,
}

/// Качает i2pd, если его нет или он не тот; печатает путь.
pub fn install(paths: &Paths, format: Format) -> Result<()> {
    let build = Build::current()?;
    let path = paths.i2pd_dir().join(file_name());

    if !matches_pinned(&build, &path) {
        let bytes = penguin_update::download_release_asset(TAG, build.asset, LIMIT)?;
        build.verify(&bytes)?;
        penguin_config::write_private(&path, &bytes).context("сохранение i2pd")?;
        tracing::info!(bytes = bytes.len(), "проверенная копия i2pd сохранена");
    }

    emit(
        format,
        &Installed {
            path,
            version: VERSION,
        },
        |installed| format!("i2pd {} — {}", installed.version, installed.path.display()),
    );
    Ok(())
}

fn matches_pinned(build: &Build, path: &Path) -> bool {
    use std::io::Read;
    let Ok(file) = penguin_config::open_regular(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes).is_ok()
        && bytes.len() as u64 <= LIMIT
        && build.verify(&bytes).is_ok()
}
