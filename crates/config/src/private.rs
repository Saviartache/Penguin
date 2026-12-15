//! Запись рядом с целью, без общих временных имён.

use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, Write};
use std::path::Path;

use tempfile::NamedTempFile;

use crate::{ConfigError, ConfigResult};

pub(crate) fn create_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)
}

pub(crate) fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
}

/// Блокирует изменение файла до закрытия дескриптора. Блокировку не удалять.
pub fn lock_private(path: &Path) -> ConfigResult<File> {
    let lock = private_options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(|e| ConfigError::io(path, e))?;
    if !lock
        .metadata()
        .map_err(|e| ConfigError::io(path, e))?
        .is_file()
    {
        return Err(ConfigError::io(path, io::ErrorKind::InvalidInput.into()));
    }
    lock.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => ConfigError::Locked,
        TryLockError::Error(e) => ConfigError::io(path, e),
    })?;
    Ok(lock)
}

/// Открывает обычный файл для чтения без перехода по ссылке в последнем компоненте.
pub fn open_regular(path: &Path) -> io::Result<File> {
    let file = private_options().read(true).open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(file)
}

fn temporary(path: &Path) -> io::Result<NamedTempFile> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    create_dir(dir)?;
    NamedTempFile::new_in(dir)
}

/// Атомарно заменяет файл с приватными данными. На Unix права нового файла — 0600.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut temp = temporary(path)?;
    temp.write_all(contents)?;
    publish(temp, path, true).map(drop)
}

pub(crate) fn matches_private(file: &mut File, contents: &[u8]) -> io::Result<bool> {
    let metadata = file.metadata()?;
    if metadata.len() != contents.len() as u64 {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
            return Ok(false);
        }
    }
    let mut buf = [0; 8192];
    for chunk in contents.chunks(buf.len()) {
        file.read_exact(&mut buf[..chunk.len()])?;
        if &buf[..chunk.len()] != chunk {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn backup(mut input: File, target: &Path) -> io::Result<()> {
    input.rewind()?;
    let mut temp = temporary(target)?;
    let modified = input.metadata()?.modified()?;
    io::copy(&mut input, &mut temp)?;
    temp.as_file().set_modified(modified)?;
    publish(temp, target, true).map(drop)
}

/// Создаёт приватный файл атомарно. Возвращает `false`, если цель уже существует.
pub(crate) fn create_private(path: &Path, contents: &[u8]) -> io::Result<bool> {
    let mut temp = temporary(path)?;
    temp.write_all(contents)?;
    publish(temp, path, false)
}

fn publish(temp: NamedTempFile, path: &Path, replace: bool) -> io::Result<bool> {
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path).map_err(|e| e.error)?;
    } else if let Err(err) = temp.persist_noclobber(path) {
        if err.error.kind() == io::ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(err.error);
    }
    #[cfg(unix)]
    File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_never_clobbers_an_existing_file() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("config.toml");
        assert!(create_private(&target, b"original")?);
        assert!(!create_private(&target, b"replacement")?);
        assert_eq!(std::fs::read_to_string(&target)?, "original");
        assert_eq!(std::fs::read_dir(temp.path())?.count(), 1);
        Ok(())
    }
}
