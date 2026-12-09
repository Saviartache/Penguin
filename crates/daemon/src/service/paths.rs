//! Служба не использует настройки профиля SYSTEM или root.

use std::path::PathBuf;

use anyhow::{Context, Result};
use penguin_config::Paths;

pub(super) fn service_paths(config_dir: Option<PathBuf>) -> Result<Paths> {
    let machine = Paths::machine().context("machine configuration paths are unavailable")?;
    if let Some(dir) = config_dir
        && dir != machine.config_dir()
    {
        return Ok(Paths::rooted(dir));
    }
    Ok(machine)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_machine_config_keeps_service_data_directory() {
        let paths = Paths::machine().expect("machine paths");
        let found = service_paths(Some(paths.config_dir().to_owned())).expect("service paths");
        assert_eq!(found.data_dir(), paths.data_dir());
    }
}
