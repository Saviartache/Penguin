//! Проверка прав: сказать «нужен администратор» до попытки, а не после ошибки драйвера.

/// Запущены ли мы с повышенными правами.
#[cfg(windows)]
#[allow(unsafe_code, reason = "чтение токена процесса")]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: псевдодескриптор процесса и локальный `token`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: буфер — `elevation` указанного размера.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut(&mut elevation).cast()),
            u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &mut returned,
        )
    }
    .is_ok();

    // SAFETY: `token` открыт выше и закрывается ровно раз.
    let _ = unsafe { CloseHandle(token) };

    ok && elevation.TokenIsElevated != 0
}

/// Запущены ли мы от суперпользователя.
#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    nix::unistd::geteuid().is_root()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_checks_agree() {
        let first = is_elevated();
        for _ in 0..100 {
            assert_eq!(is_elevated(), first);
        }
    }
}
