//! Одобренный SID хранится под ACL машинного каталога.

use std::io::Read;
use std::path::PathBuf;

use penguin_core::identity::valid_controller_sid;

use crate::{IpcError, IpcResult};

fn record() -> IpcResult<PathBuf> {
    penguin_config::Paths::machine()
        .map(|paths| paths.config_dir().join("controller.sid"))
        .ok_or(IpcError::AccessDenied)
}

pub(crate) fn approved() -> IpcResult<Option<String>> {
    let file = match penguin_config::open_regular(&record()?) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let mut sid = String::new();
    file.take(64).read_to_string(&mut sid)?;
    if !valid_controller_sid(&sid) {
        return Err(IpcError::InvalidController("invalid controller SID"));
    }
    Ok(Some(sid))
}

/// Сохраняет SID после подготовки защищённого каталога и блокировки команд службы.
pub fn authorize_controller_sid(sid: &str) -> IpcResult<bool> {
    if !valid_controller_sid(sid) {
        return Err(IpcError::InvalidController("invalid controller SID"));
    }
    if approved().is_ok_and(|old| old.as_deref() == Some(sid)) {
        return Ok(false);
    }
    penguin_config::write_private(&record()?, sid.as_bytes())?;
    tracing::info!("пользователь канала управления изменён");
    Ok(true)
}
