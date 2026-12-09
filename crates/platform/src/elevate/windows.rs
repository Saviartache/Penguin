//! Запуск через UAC с проверкой результата команды.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, SW_HIDE};
use windows::core::{HSTRING, PCWSTR, w};

use super::arguments::{checked_exit, command_line};
use crate::error::{PlatformError, PlatformResult};

// Два ожидания IPC, остановка и запуск через SCM, запас на копирование.
const WAIT_TIMEOUT_MS: u32 = 150_000;

/// Выполняет команду через UAC. Аргументы без кавычек. Отмена возвращает `Ok(false)`.
#[allow(unsafe_code, reason = "запуск через ShellExecuteExW")]
pub fn run_elevated(args: &[&str]) -> PlatformResult<bool> {
    let executable = std::env::current_exe()?;
    let file = HSTRING::from(executable.as_os_str());
    let parameters = HSTRING::from(command_line(args)?);
    let _apartment = crate::com::Apartment::enter();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        // SAFETY: заимствованный HWND, без передачи владения.
        hwnd: unsafe { GetForegroundWindow() },
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    tracing::info!("запрос прав администратора через UAC");
    // SAFETY: строки в info живут до конца вызова.
    match unsafe { ShellExecuteExW(&mut info) } {
        Ok(()) => {}
        Err(err) if err.code() == ERROR_CANCELLED.to_hresult() => {
            tracing::info!("запрос UAC отменён");
            return Ok(false);
        }
        Err(err) => {
            tracing::error!(hresult = err.code().0, "ошибка запроса UAC");
            return Err(PlatformError::Service(format!(
                "не удалось запросить права администратора: {err}"
            )));
        }
    }

    let process = info.hProcess;
    if process.is_invalid() {
        return Err(PlatformError::Service("UAC не вернул процесс".into()));
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS передаёт вызывающему владение.
    let process = unsafe { OwnedHandle::from_raw_handle(process.0) };
    wait(&process)
}

#[allow(unsafe_code, reason = "ожидание процесса и чтение кода завершения")]
fn wait(process: &OwnedHandle) -> PlatformResult<bool> {
    let handle = HANDLE(process.as_raw_handle());
    // SAFETY: process владеет дескриптором до возврата из функции.
    match unsafe { WaitForSingleObject(handle, WAIT_TIMEOUT_MS) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            tracing::error!(timeout_ms = WAIT_TIMEOUT_MS, "истёк срок ожидания команды");
            return Err(PlatformError::Service("команда ещё не завершилась".into()));
        }
        _ => return Err(std::io::Error::last_os_error().into()),
    }
    let mut code = 0;
    // SAFETY: процесс завершён, буфер DWORD доступен до конца вызова.
    unsafe { GetExitCodeProcess(handle, &mut code) }
        .map_err(|err| PlatformError::Service(format!("код завершения команды: {err}")))?;
    checked_exit(code)
}
