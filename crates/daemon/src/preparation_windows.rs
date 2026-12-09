//! Импорт файла рабочего стола через дескриптор, проверенный до чтения.

use std::fs::File;
use std::path::{Component, Path, Prefix};

use anyhow::{Context, Result, ensure};

pub(super) fn open_import(source: &Path, controller_sid: Option<&str>) -> Result<File> {
    let sid = controller_sid.context("Windows config import requires a controller SID")?;
    ensure!(local_path(source), "config import requires a local path");
    let file = penguin_config::open_regular(source).context("could not open import source")?;
    penguin_platform::machine_directory::verify_import_owner(&file, sid)
        .context("import source must be owned by the controller")?;
    Ok(file)
}

fn local_path(source: &Path) -> bool {
    source.is_absolute()
        && matches!(
            source.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_relative_unc_or_device_paths() {
        assert!(local_path(Path::new(r"C:\Documents\config.toml")));
        assert!(local_path(Path::new(r"\\?\C:\Documents\config.toml")));
        for path in [
            "config.toml",
            r"C:config.toml",
            r"\\server\share\config.toml",
            r"\\?\UNC\server\share\config.toml",
            r"\\.\pipe\config.toml",
        ] {
            assert!(!local_path(Path::new(path)));
        }
    }
}
