//! Регистрация защищённой копии без удаления действующей службы.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use penguin_core::wintun::DLL;
use windows_service::service::{
    ServiceAccess, ServiceConfig, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceType,
};
use windows_service::service_manager::ServiceManagerAccess;
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;

use super::manager::{classify, manager, open};
use crate::machine_directory::{Access, protect};
use crate::service::windows_image::{
    IMAGES, executable_of, install_driver, next_image, verified_driver,
};
use crate::service::{SERVICE_DISPLAY_NAME, SERVICE_NAME, stage};
use crate::{PlatformError, PlatformResult};

fn directory() -> PlatformResult<PathBuf> {
    dirs_sys::known_folder(FOLDERID_ProgramFiles)
        .filter(|root| root.is_absolute())
        .map(|root| root.join(SERVICE_NAME))
        .ok_or_else(|| PlatformError::Service("не найден Program Files".into()))
}

fn config() -> PlatformResult<Option<ServiceConfig>> {
    open(ServiceAccess::QUERY_CONFIG)?
        .map(|service| {
            service
                .query_config()
                .map_err(|err| classify(err, "чтение регистрации службы"))
        })
        .transpose()
}

fn image_of(config: &ServiceConfig) -> Option<&Path> {
    executable_of(config.executable_path.to_str()?).map(Path::new)
}

/// Путь из регистрации SCM, если команда запускает именно службу.
pub fn registered_executable() -> PlatformResult<Option<PathBuf>> {
    Ok(config()?.as_ref().and_then(image_of).map(Path::to_owned))
}

/// Проверяет роль, параметры SCM и актуальность защищённой копии.
pub fn runs_current_build() -> bool {
    let (Ok(Some(config)), Ok(dir)) = (config(), directory()) else {
        return false;
    };
    let Some(path) = image_of(&config) else {
        return false;
    };
    config.service_type == ServiceType::OWN_PROCESS
        && config.start_type == ServiceStartType::AutoStart
        && config.account_name.as_deref() == Some(OsStr::new("LocalSystem"))
        && IMAGES.iter().any(|name| path == dir.join(name))
        && stage::runs_current_build(path)
        && verified_driver(&dir.join(DLL)).is_ok()
}

/// Ставит или обновляет службу без остановки работающей копии.
pub fn install(executable: &Path) -> PlatformResult<()> {
    if !crate::is_elevated() {
        return Err(PlatformError::PermissionDenied("установка службы".into()));
    }
    let existing = open(ServiceAccess::CHANGE_CONFIG)?;
    let registered = registered_executable()?;
    let dir = directory()?;
    protect(&dir, Access::Executable)?;
    install_driver(executable, &dir)?;
    let target = next_image(&dir, registered.as_deref());
    stage::stage_into(executable, &target)?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: SERVICE_DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target,
        launch_arguments: vec!["--service".into()],
        dependencies: vec![],
        account_name: Some("LocalSystem".into()),
        account_password: None,
    };

    let service = if let Some(service) = existing {
        service
            .change_config(&info)
            .map_err(|err| classify(err, "обновление регистрации службы"))?;
        service
    } else {
        manager(ServiceManagerAccess::CREATE_SERVICE)?
            .create_service(&info, ServiceAccess::CHANGE_CONFIG)
            .map_err(|err| classify(err, "установка службы"))?
    };
    service
        .set_description("Клиент Penguin: тоннель, маршрутизация и защита от утечек")
        .map_err(|err| classify(err, "описание службы"))?;
    tracing::info!(updated = registered.is_some(), "служба зарегистрирована");
    Ok(())
}

/// Останавливает службу и удаляет только файлы, созданные установщиком.
pub fn uninstall() -> PlatformResult<()> {
    super::stop()?;
    if let Some(service) = open(ServiceAccess::DELETE)? {
        service
            .delete()
            .map_err(|err| classify(err, "удаление службы"))?;
    }
    let dir = directory()?;
    if dir.try_exists()? {
        protect(&dir, Access::Executable)?;
        for name in IMAGES.into_iter().chain([DLL]) {
            let path = dir.join(name);
            if path.try_exists()? {
                std::fs::remove_file(path)?;
            }
        }
        if std::fs::read_dir(&dir)?.next().is_none() {
            std::fs::remove_dir(dir)?;
        }
    }
    tracing::info!("служба удалена");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_without_privileges_says_why() {
        if !crate::is_elevated() {
            let executable = std::env::current_exe().unwrap();
            assert!(install(&executable).unwrap_err().needs_privileges());
        }
    }

    #[test]
    fn service_name_is_stable() {
        assert_eq!(SERVICE_NAME, "PenguinVpn");
    }
}
