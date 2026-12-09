//! Доступ к SCM и коды ошибок Win32.

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, WIN32_ERROR};
use windows_service::service::{Service, ServiceAccess};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::service::SERVICE_NAME;
use crate::{PlatformError, PlatformResult};

pub(super) fn manager(access: ServiceManagerAccess) -> PlatformResult<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|err| classify(err, "не удалось обратиться к диспетчеру служб"))
}

pub(super) fn open(access: ServiceAccess) -> PlatformResult<Option<Service>> {
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => Ok(Some(service)),
        Err(err) if is_code(&err, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
        Err(err) => Err(classify(err, "не удалось открыть службу")),
    }
}

pub(super) fn is_code(err: &windows_service::Error, code: WIN32_ERROR) -> bool {
    matches!(err, windows_service::Error::Winapi(io) if io.raw_os_error() == Some(code.0 as i32))
}

pub(super) fn classify(err: windows_service::Error, context: &str) -> PlatformError {
    if let windows_service::Error::Winapi(io) = &err {
        tracing::warn!(operation = context, win32 = io.raw_os_error(), "ошибка SCM");
        if is_code(&err, ERROR_ACCESS_DENIED) {
            return PlatformError::PermissionDenied(context.to_owned());
        }
        return PlatformError::Service(format!("{context}: {io}"));
    }
    PlatformError::Service(format!("{context}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_errors_do_not_depend_on_the_system_language() {
        let err = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(5));
        assert!(!is_code(&err, ERROR_SERVICE_DOES_NOT_EXIST));
        assert!(classify(err, "SCM").needs_privileges());
    }
}
