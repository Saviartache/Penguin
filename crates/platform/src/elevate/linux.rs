//! Linux: права через `pkexec` (polkit показывает окно рабочего стола; `sudo` ждёт терминал).

use crate::command;
use crate::error::{PlatformError, PlatformResult};

/// Программа, запрашивающая права у polkit.
const PKEXEC: &str = "pkexec";

/// Окно закрыли, не ответив (код `pkexec`, не переводится).
const DISMISSED: i32 = 126;

/// Проверка не пройдена: не тот пароль или нет права становиться администратором.
const NOT_AUTHORISED: i32 = 127;

/// Выполняет команду через polkit. Отмена возвращает `Ok(false)`.
pub fn run_elevated(args: &[&str]) -> PlatformResult<bool> {
    let executable = std::env::current_exe()
        .map_err(|err| PlatformError::Service(format!("не удалось узнать свой путь: {err}")))?;

    let executable = executable
        .to_str()
        .ok_or_else(|| PlatformError::Service("путь программы не в UTF-8".into()))?;
    let mut arguments = vec![executable];
    arguments.extend_from_slice(args);

    tracing::info!("запрос прав через polkit");
    match command::run(PKEXEC, &arguments) {
        Ok(_) => Ok(true),
        Err(err) if err.is_not_found() => Err(PlatformError::PermissionDenied(format!(
            "не найдена программа `{PKEXEC}`: установите polkit или используйте sudo"
        ))),
        Err(err) if err.code() == Some(DISMISSED) => {
            tracing::info!("человек отказался дать права");
            Ok(false)
        }
        Err(err) if err.code() == Some(NOT_AUTHORISED) => {
            tracing::warn!("polkit не подтвердил права");
            Err(PlatformError::PermissionDenied("отказ polkit".into()))
        }
        // Настоящий сбой не должен выглядеть как отказ.
        Err(err) => Err(err.into_error(PlatformError::Service, "повышение прав")),
    }
}
