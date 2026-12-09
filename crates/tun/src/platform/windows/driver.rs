//! Загрузка Wintun только из каталога текущей программы.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use penguin_core::wintun::{DLL, SIZE, verified};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
};

use crate::error::{TunError, TunResult};

/// Проверяет SHA-256 и удерживает запрет записи и удаления до загрузки DLL.
pub fn load_driver() -> TunResult<wintun::Wintun> {
    let executable = std::env::current_exe()?.canonicalize()?;
    let directory = executable.parent().ok_or(TunError::InvalidDriver)?;
    let path = directory.join(DLL);
    let file = verified_file(&path).inspect_err(|err| {
        tracing::error!(
            missing = matches!(err, TunError::DriverMissing(_)),
            "Wintun отклонён"
        );
    })?;
    #[allow(unsafe_code, reason = "загрузка проверенного образа Wintun")]
    // SAFETY: абсолютный путь и проверенные байты, файл открыт без SHARE_WRITE/DELETE.
    let loaded = unsafe { wintun::load_from_path(&path) };
    drop(file);
    loaded.map_err(|_| {
        tracing::error!("не удалось загрузить проверенную DLL Wintun");
        TunError::InvalidDriver
    })
}

fn verified_file(path: &Path) -> TunResult<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => TunError::driver_missing(path.parent().unwrap_or(path)),
            std::io::ErrorKind::PermissionDenied => TunError::PermissionDenied,
            _ => err.into(),
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || metadata.len() != SIZE as u64
    {
        return Err(TunError::InvalidDriver);
    }
    let mut bytes = vec![0; SIZE];
    (&file).read_exact(&mut bytes)?;
    if !verified(&bytes) {
        return Err(TunError::InvalidDriver);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_driver_is_never_loaded() {
        let executable = std::env::current_exe().unwrap();
        assert!(matches!(
            verified_file(&executable),
            Err(TunError::InvalidDriver)
        ));
        assert!(matches!(
            verified_file(&executable.join("missing.dll")),
            Err(TunError::DriverMissing(_)) | Err(TunError::Io(_))
        ));
    }
}
