//! i2pd для протокола I2P: закреплённый выпуск в каталог пользователя.
//!
//! Окно зовёт это само (`AGENTS.md` §1.11) и передаёт файл службе: каталог
//! пользователя служба не читает, а запускает только совпавший с суммой.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use penguin_config::Paths;
use penguin_i2pd::Build;
use penguin_i2pd::release::{MAX_BINARY_BYTES, TAG, VERSION, file_name};
use serde::Serialize;

use crate::output::{Format, emit};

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
        let bytes = penguin_update::download_release_asset(TAG, build.asset, MAX_BINARY_BYTES)?;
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
    penguin_config::open_regular(path).is_ok_and(|file| build.verify_file(path, &file).is_ok())
}
