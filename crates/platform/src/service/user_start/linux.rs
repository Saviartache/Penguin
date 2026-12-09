//! Linux: запуск разрешает правило polkit; `systemctl` просит systemd через D-Bus.

use std::path::Path;

use nix::unistd::{Uid, User};

use super::polkit::{RULE_PATH, RULES_DIR, rule_for};
use crate::command;
use crate::error::{PlatformError, PlatformResult};
use crate::service::linux::SYSTEMCTL;
use crate::service::stage;
use crate::service::systemd::UNIT;

/// Разрешает запуск контроллеру через polkit.
pub fn allow(controller_uid: Option<u32>) -> PlatformResult<()> {
    let Some(uid) = controller_uid else {
        return Ok(());
    };
    if !Path::new(RULES_DIR).is_dir() {
        // До 0.106 polkit читает только .pkla, а они не различают юниты.
        tracing::warn!("нет {RULES_DIR}: запуск службы из окна будет спрашивать пароль");
        return Ok(());
    }
    let rule = rule_for(&user_name(uid)?).ok_or_else(|| {
        PlatformError::Service("имя пользователя не годится для правила polkit".to_owned())
    })?;

    stage::write_description(Path::new(RULE_PATH), &rule)?;
    tracing::info!("правило запуска polkit установлено");
    Ok(())
}

pub(in crate::service) fn revoke() -> PlatformResult<()> {
    match std::fs::remove_file(RULE_PATH) {
        Ok(()) => tracing::info!("правило запуска polkit удалено"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

/// Запускает через systemd без запроса пароля.
pub fn request() -> PlatformResult<()> {
    // Правила polkit могут быть недоступны на чтение пользователю.
    command::run(SYSTEMCTL, &["--no-ask-password", "start", UNIT])
        .map(|_| ())
        .map_err(|err| {
            tracing::warn!(code = err.code(), "не удалось запустить службу без пароля");
            if err.code().is_some() && !has_grant() {
                return PlatformError::PermissionDenied(
                    "нет подтверждённого правила запуска polkit".into(),
                );
            }
            err.into_error(PlatformError::Service, "запуск службы")
        })
}

fn has_grant() -> bool {
    user_name(Uid::effective().as_raw())
        .ok()
        .and_then(|name| rule_for(&name))
        .is_some_and(|rule| std::fs::read_to_string(RULE_PATH).is_ok_and(|text| text == rule))
}

fn user_name(uid: u32) -> PlatformResult<String> {
    User::from_uid(Uid::from_raw(uid))
        .map_err(|err| PlatformError::Service(format!("учётная запись {uid}: {err}")))?
        .map(|user| user.name)
        .ok_or_else(|| PlatformError::Service(format!("нет учётной записи {uid}")))
}
