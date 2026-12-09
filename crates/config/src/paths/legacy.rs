//! Однократное копирование известных файлов без замены и удаления оригиналов.

use std::io;

use super::{ConfigError, ConfigResult, Paths};
use crate::private::{copy_private, create_private};

impl Paths {
    /// Вызывать от имени пользователя до первого чтения настроек и запроса прав.
    pub fn migrate_user_data(&self) -> ConfigResult<usize> {
        let done = self.data_dir.join(".migrated-v1");
        if done.try_exists().map_err(|e| ConfigError::io(&done, e))? {
            return Ok(0);
        }
        let count = self.copy_legacy(&previous()?)?;
        create_private(&done, b"1\n").map_err(|e| ConfigError::io(done, e))?;
        Ok(count)
    }

    fn copy_legacy(&self, old: &Self) -> ConfigResult<usize> {
        let mut copied = 0;
        for (src, dest) in [
            (old.config_file(), self.config_file()),
            (old.theme_file(), self.theme_file()),
            (old.subscriptions_file(), self.subscriptions_file()),
            (old.geoip_file(), self.geoip_file()),
            (
                old.config_dir.join("config.toml.bak"),
                self.config_dir.join("config.toml.bak"),
            ),
        ] {
            if dest.try_exists().map_err(|e| ConfigError::io(&dest, e))? {
                continue;
            }
            match std::fs::symlink_metadata(&src) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(ConfigError::io(src, e)),
                Ok(meta) if !meta.is_file() => {
                    return Err(ConfigError::io(src, io::ErrorKind::InvalidInput.into()));
                }
                Ok(_) => {}
            }
            if copy_private(&src, &dest, false).map_err(|e| ConfigError::io(dest, e))? {
                copied += 1;
            }
        }
        Ok(copied)
    }
}

fn previous() -> ConfigResult<Paths> {
    let config = dirs::config_dir().ok_or(ConfigError::NoConfigDir)?;
    #[cfg(windows)]
    {
        let root = config.join("Saviartache").join("Penguin");
        Ok(Paths::new(root.join("config"), root.join("data")))
    }
    #[cfg(target_os = "macos")]
    {
        let root = config.join("Saviartache.Penguin");
        Ok(Paths::new(root.clone(), root))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let data = dirs::data_dir().ok_or(ConfigError::NoConfigDir)?;
        Ok(Paths::new(config.join("penguin"), data.join("penguin")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_keeps_both_originals_and_newer_files() {
        let temp = tempfile::tempdir().expect("tempdir");
        let old = Paths::rooted(temp.path().join("old"));
        let new = Paths::rooted(temp.path().join("new"));
        old.ensure_dirs().expect("old");
        new.ensure_dirs().expect("new");
        std::fs::write(old.subscriptions_file(), "device").expect("old key");
        std::fs::write(old.config_file(), "old").expect("old config");
        std::fs::write(new.config_file(), "new").expect("new config");
        assert_eq!(new.copy_legacy(&old).expect("copy"), 1);
        assert_eq!(new.copy_legacy(&old).expect("retry"), 0);
        assert_eq!(std::fs::read(new.config_file()).expect("read"), b"new");
        for paths in [old, new] {
            assert_eq!(
                std::fs::read(paths.subscriptions_file()).expect("key"),
                b"device"
            );
        }
    }
}
