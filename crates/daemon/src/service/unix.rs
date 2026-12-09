//! Запуск под управлением systemd и launchd.

use std::path::PathBuf;

use anyhow::Result;

use super::paths::service_paths;

/// Запускает демона под управлением systemd или launchd.
pub fn run(config_dir: Option<PathBuf>) -> Result<()> {
    let paths = service_paths(config_dir)?;
    crate::runtime::run_blocking_paths(Some(paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_paths_do_not_depend_on_directory_existence_or_home() {
        for directory in [None, Some(PathBuf::from("/etc/penguin"))] {
            let paths = service_paths(directory).expect("machine paths");
            assert_eq!(paths.config_dir(), std::path::Path::new("/etc/penguin"));
            assert_eq!(paths.data_dir(), std::path::Path::new("/var/lib/penguin"));
        }
    }

    // Каталог данных закрыт (0700): `nobody` не дошёл бы до файла i2pd.
    #[test]
    fn i2pd_lives_outside_the_closed_data_directory() {
        let paths = service_paths(None).expect("machine paths");
        assert!(!paths.i2pd_dir().starts_with(paths.data_dir()));
    }
}
