//! Публикация копии в защищённом каталоге с сохранением времени сборки.

use std::path::Path;

use crate::error::{PlatformError, PlatformResult};

/// Ошибка с именем файла: отказ без пути не лечится.
pub(super) fn at(path: &Path, err: &std::io::Error) -> PlatformError {
    PlatformError::Service(format!("{}: {err}", path.display()))
}

/// Отказ прочитать саму программу. На macOS это чаще согласие (TCC для внешних томов, «Рабочего
/// стола», «Загрузок»), а не права, и лечится иначе.
#[cfg(target_os = "macos")]
fn unreadable_source(path: &Path, err: &std::io::Error) -> PlatformError {
    if err.kind() != std::io::ErrorKind::PermissionDenied {
        return at(path, err);
    }
    PlatformError::Service(format!(
        "macOS не даёт службе прочитать {}: перенесите программу в /Applications \
         или разрешите ей доступ в «Конфиденциальность и безопасность»",
        path.display()
    ))
}

#[cfg(not(target_os = "macos"))]
fn unreadable_source(path: &Path, err: &std::io::Error) -> PlatformError {
    at(path, err)
}

#[cfg(unix)]
pub(super) fn stage(source: &Path, directory: &str, target: &str) -> PlatformResult<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let directory = Path::new(directory);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(directory)
        .map_err(|err| at(directory, &err))?;
    let metadata = directory.symlink_metadata()?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(PlatformError::Service("небезопасный каталог службы".into()));
    }
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))
        .map_err(|err| at(directory, &err))?;
    stage_into(source, Path::new(target))
}

#[cfg(unix)]
pub(super) fn write_description(path: &Path, text: &str) -> PlatformResult<()> {
    use std::io::Write;

    publish(path, 0o644, |file| file.write_all(text.as_bytes()))
}

pub(super) fn stage_into(source: &Path, target: &Path) -> PlatformResult<()> {
    let mut options = std::fs::File::options();
    options.read(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(
        &mut options,
        windows::Win32::Storage::FileSystem::FILE_SHARE_READ.0,
    );
    let mut reader = options
        .open(source)
        .map_err(|err| unreadable_source(source, &err))?;
    let metadata = reader.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(PlatformError::Service("неверный файл службы".into()));
    }
    let modified = metadata.modified()?;
    publish(target, 0o755, |file| {
        let size = std::io::copy(&mut reader, file)?;
        if size != metadata.len() || reader.metadata()?.modified()? != modified {
            return Err(std::io::Error::other("файл службы изменился при установке"));
        }
        file.set_modified(modified)
    })?;
    tracing::info!(
        bytes = metadata.len(),
        "копия программы службы подготовлена"
    );
    Ok(())
}

pub(super) fn publish(
    target: &Path,
    mode: u32,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> PlatformResult<()> {
    let dir = target
        .parent()
        .ok_or_else(|| PlatformError::Service("нет каталога установки".into()))?;
    #[cfg(windows)]
    let _ = mode;
    let result = (|| -> std::io::Result<()> {
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        let file = temp.as_file_mut();
        write(file)?;
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        file.sync_all()?;
        temp.persist(target).map_err(|err| err.error)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    result.map_err(|err| {
        tracing::error!(kind = ?err.kind(), "файл службы не опубликован");
        at(target, &err)
    })
}

/// Чужой формат регистрации требует повторной установки.
#[cfg(unix)]
pub(super) fn registered(description: &Path, expected: &str, executable: &Path) -> bool {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let Ok(file) = std::fs::File::options()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(description)
    else {
        return false;
    };
    if !file
        .metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() == expected.len() as u64)
    {
        return false;
    }
    let mut bytes = Vec::with_capacity(expected.len() + 1);
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes == expected.as_bytes()
        && runs_current_build(executable)
}

/// Сверяет отпечаток уже защищённой копии.
pub(super) fn runs_current_build(target: &Path) -> bool {
    let (Ok(staged), Ok(current)) = (
        target.symlink_metadata(),
        std::env::current_exe().and_then(|path| path.metadata()),
    ) else {
        return false;
    };
    staged.is_file() && same_build(&staged, &current)
}

fn same_build(staged: &std::fs::Metadata, current: &std::fs::Metadata) -> bool {
    let (Ok(staged_time), Ok(current_time)) = (staged.modified(), current.modified()) else {
        return false;
    };
    staged.len() == current.len() && staged_time == current_time
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_a_current_description_and_binary_match() {
        use crate::service::{launchd, systemd};

        let directory = tempfile::tempdir().unwrap();
        let description = directory.path().join("registration");
        let executable = std::env::current_exe().unwrap();
        for (text, helper) in [
            (launchd::PLIST, launchd::HELPER_PATH),
            (systemd::UNIT_TEXT, systemd::HELPER_PATH),
        ] {
            std::fs::write(&description, text).unwrap();
            assert!(registered(&description, text, &executable));
            assert!(!registered(
                &description,
                text,
                &directory.path().join("absent")
            ));
            for other in [
                text.replace(helper, "/opt/penguin"),
                text.replace("--service", "--invalid"),
                text.replace("--service", "--service extra"),
                text.repeat(2),
            ] {
                std::fs::write(&description, other).unwrap();
                assert!(!registered(&description, text, &executable));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn registration_cannot_be_a_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("unit");
        let link = directory.path().join("link");
        std::fs::write(&path, "text").unwrap();
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(!registered(
            &link,
            "text",
            &std::env::current_exe().unwrap()
        ));
    }

    #[test]
    fn a_failed_write_preserves_the_installed_file_and_removes_the_partial_copy() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("penguin.exe");
        std::fs::write(&target, b"old").unwrap();
        let result = publish(&target, 0o755, |_| Err(std::io::Error::other("disk full")));
        assert!(result.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_missing_file_never_matches() {
        let directory = tempfile::tempdir().unwrap();
        assert!(!runs_current_build(&directory.path().join("penguin")));
    }

    #[test]
    fn the_same_file_written_differently_still_matches() {
        let current = std::env::current_exe().unwrap();
        let parent = current.parent().unwrap();
        let name = current.file_name().unwrap();
        assert!(runs_current_build(&parent.join(".").join(name)));
    }

    #[cfg(unix)]
    #[test]
    fn a_description_replaces_a_symlink_without_modifying_its_target() {
        let directory = tempfile::tempdir().unwrap();
        let victim = directory.path().join("victim");
        let target = directory.path().join("penguin.service");
        std::fs::write(&victim, b"original").unwrap();
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        write_description(&target, "new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"original");
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn a_staged_copy_is_the_same_build_until_it_is_touched() {
        let source = std::env::current_exe().expect("own path");
        let directory = std::env::temp_dir().join(format!("penguin-stage-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");

        let copy = directory.join("penguin");
        let outcome = (|| -> PlatformResult<(bool, bool)> {
            stage_into(&source, &copy)?;
            let current = source.metadata()?;
            let same = same_build(&copy.metadata()?, &current);

            std::fs::File::options()
                .write(true)
                .open(&copy)?
                .set_modified(std::time::SystemTime::now() + Duration::from_secs(60))?;
            Ok((same, same_build(&copy.metadata()?, &current)))
        })();
        std::fs::remove_dir_all(&directory).expect("cleanup");

        let (same, after_touch) = outcome.expect("staging");
        assert!(same, "копия обязана считаться той же сборкой");
        assert!(!after_touch, "другое время правки — другая сборка");
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_copy_belongs_to_the_installer() {
        use std::os::unix::fs::MetadataExt;

        let directory = std::env::temp_dir().join(format!("penguin-owner-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let source = directory.join("source");
        std::fs::write(&source, b"penguin").expect("source");

        let copy = directory.join("penguin");
        let owner = stage_into(&source, &copy).and_then(|()| Ok(copy.metadata()?.uid()));
        std::fs::remove_dir_all(&directory).expect("cleanup");

        assert_eq!(
            owner.expect("staging"),
            nix::unistd::Uid::effective().as_raw()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_staged_copy_carries_no_quarantine_mark() {
        let directory = std::env::temp_dir().join(format!("penguin-marks-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let source = directory.join("source");
        std::fs::write(&source, b"penguin").expect("source");
        assert!(
            std::process::Command::new("/usr/bin/xattr")
                .args(["-w", "com.apple.quarantine", "0081;0;test;"])
                .arg(&source)
                .status()
                .expect("xattr")
                .success()
        );

        let copy = directory.join("penguin");
        let staged = stage_into(&source, &copy);
        let marks = std::process::Command::new("/usr/bin/xattr")
            .arg(&copy)
            .output()
            .expect("xattr");
        std::fs::remove_dir_all(&directory).expect("cleanup");

        staged.expect("staging");
        // `com.apple.provenance` ставит сама система; проверяется только карантин.
        let names = String::from_utf8_lossy(&marks.stdout);
        assert!(
            !names.lines().any(|name| name == "com.apple.quarantine"),
            "{names}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_refused_source_is_not_reported_as_missing_rights() {
        let denied = unreadable_source(
            Path::new("/Volumes/SSD/penguin"),
            &std::io::ErrorKind::PermissionDenied.into(),
        );
        assert!(!denied.needs_privileges(), "{denied}");
        assert!(denied.to_string().contains("/Applications"), "{denied}");

        let missing = unreadable_source(
            Path::new("/Volumes/SSD/penguin"),
            &std::io::ErrorKind::NotFound.into(),
        );
        assert!(!missing.to_string().contains("/Applications"), "{missing}");
    }
}
