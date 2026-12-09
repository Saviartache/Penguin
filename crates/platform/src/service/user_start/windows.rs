//! Право запуска в DACL службы Windows.

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SetServiceObjectSecurity,
};
use windows::core::{PCWSTR, w};

use crate::error::{PlatformError, PlatformResult};

/// `WRITE_DAC`: право сменить DACL.
const WRITE_DAC: u32 = 0x0004_0000;

/// Разрешает старт только контроллеру, администраторам и системе.
#[allow(unsafe_code, reason = "смена дескриптора безопасности службы")]
pub fn allow_sid(controller: Option<&str>) -> PlatformResult<()> {
    let sddl: Vec<u16> = super::acl::descriptor(controller)?
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl` оканчивается нулём и живёт до конца вызова.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|err| PlatformError::Service(format!("дескриптор службы: {err}")))?;

    // SAFETY: строки — константы с нулём; описатели закрываются ровно раз, дескриптор
    // освобождается после последнего использования.
    let result = unsafe {
        let applied = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).and_then(
            |manager| {
                let applied =
                    OpenServiceW(manager, w!("PenguinVpn"), WRITE_DAC).and_then(|service| {
                        let applied = SetServiceObjectSecurity(
                            service,
                            DACL_SECURITY_INFORMATION,
                            descriptor,
                        );
                        let _ = CloseServiceHandle(service);
                        applied
                    });
                let _ = CloseServiceHandle(manager);
                applied
            },
        );
        LocalFree(HLOCAL(descriptor.0));
        applied
    };
    result.map_err(|err| PlatformError::Service(format!("право запуска службы: {err}")))?;
    tracing::info!(
        controller = controller.is_some(),
        "обновлены права запуска службы"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_service_name_matches() {
        assert_eq!(crate::service::SERVICE_NAME, "PenguinVpn");
    }
}
