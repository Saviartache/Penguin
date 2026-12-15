//! Установка присланного файла: сверка с закреплённой суммой и подмена целиком.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{I2pdError, I2pdResult};
use crate::release::{Build, file_name};

/// Исполняемый файл в каталоге `home`.
pub fn binary(home: &Path) -> PathBuf {
    home.join(file_name())
}

/// Публикует загрузку службы в том же защищённом каталоге.
pub(crate) fn install(home: &Path, part: &Path) -> I2pdResult<()> {
    if part.parent() != Some(home) || part.extension().is_none_or(|ext| ext != "part") {
        return Err(I2pdError::io(part, io::ErrorKind::InvalidInput.into()));
    }
    publish(part, &binary(home), Build::current()?)
}

fn publish(part: &Path, target: &Path, build: Build) -> I2pdResult<()> {
    let file = open_binary(part)?;
    build.verify_file(part, &file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|err| I2pdError::io(part, err))?;
    }
    drop(file);
    std::fs::rename(part, target).map_err(|err| I2pdError::io(target, err))
}

/// Сверяет установленный файл перед запуском: таблица могла смениться с обновлением Penguin.
pub fn check(home: &Path) -> I2pdResult<PathBuf> {
    let target = binary(home);
    let file = open_binary(&target)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().map_err(|err| I2pdError::io(&target, err))?;
        if metadata.mode() & 0o7777 != 0o755 {
            return Err(I2pdError::io(
                &target,
                io::ErrorKind::PermissionDenied.into(),
            ));
        }
    }
    Build::current()?.verify_file(&target, &file)?;
    Ok(target)
}

fn open_binary(path: &Path) -> I2pdResult<File> {
    let metadata = std::fs::symlink_metadata(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => I2pdError::NotInstalled,
        _ => I2pdError::io(path, err),
    })?;
    if !metadata.is_file() {
        return Err(I2pdError::io(path, io::ErrorKind::InvalidInput.into()));
    }
    let file = File::open(path).map_err(|err| I2pdError::io(path, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata().map_err(|err| I2pdError::io(path, err))?;
        if opened.nlink() != 1 || opened.ino() != metadata.ino() || opened.dev() != metadata.dev() {
            return Err(I2pdError::io(path, io::ErrorKind::PermissionDenied.into()));
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILD: Build = Build {
        os: "test",
        arch: "test",
        asset: "test",
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    };

    #[test]
    fn publishes_the_verified_upload_without_a_second_copy() {
        let dir = tempfile::tempdir().expect("directory");
        let part = dir.path().join("upload.part");
        let target = binary(dir.path());
        std::fs::write(&part, b"abc").expect("upload");
        #[cfg(unix)]
        let original = std::fs::metadata(&part).expect("metadata");
        publish(&part, &target, BUILD).expect("install");
        assert!(!part.exists());
        assert_eq!(std::fs::read(&target).expect("installed"), b"abc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let installed = target.metadata().expect("metadata");
            assert_eq!(installed.ino(), original.ino());
            assert_eq!(installed.mode() & 0o7777, 0o755);
        }
    }

    #[test]
    fn verification_covers_the_entire_file_regardless_of_cursor_position() {
        use std::io::{Seek, SeekFrom};

        let dir = tempfile::tempdir().expect("directory");
        let part = dir.path().join("upload.part");
        std::fs::write(&part, b"prefixabc").expect("upload");
        let mut file = open_binary(&part).expect("open");
        file.seek(SeekFrom::Start(6)).expect("seek");
        assert!(BUILD.verify_file(&part, &file).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn links_cannot_change_another_files_permissions() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let dir = tempfile::tempdir().expect("directory");
        let original = dir.path().join("original");
        let part = dir.path().join("upload.part");
        let target = binary(dir.path());
        std::fs::write(&original, b"abc").expect("original");
        let mode = original.metadata().expect("metadata").mode();
        symlink(&original, &part).expect("symlink");
        assert!(publish(&part, &target, BUILD).is_err());
        std::fs::remove_file(&part).expect("unlink");
        std::fs::hard_link(&original, &part).expect("hard link");
        assert!(publish(&part, &target, BUILD).is_err());
        assert_eq!(original.metadata().expect("metadata").mode(), mode);
        assert!(!target.exists());
    }

    #[test]
    fn corrupt_upload_cannot_replace_the_installed_file() {
        let dir = tempfile::tempdir().expect("directory");
        let part = dir.path().join("upload.part");
        let target = binary(dir.path());
        std::fs::write(&target, b"old").expect("original");
        std::fs::write(&part, b"abd").expect("upload");
        assert!(matches!(
            publish(&part, &target, BUILD),
            Err(I2pdError::ChecksumMismatch { .. })
        ));
        assert_eq!(std::fs::read(target).expect("original"), b"old");
    }
}
