//! Запуск под управлением systemd и launchd.

use anyhow::Result;

/// Запускает демона под управлением systemd или launchd.
pub fn run() -> Result<()> {
    let paths = crate::preparation::machine_paths()?;
    crate::runtime::run_blocking_paths(Some(paths))
}
