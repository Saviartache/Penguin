//! Подпись macOS связывает исполняемый файл с Info.plist и ресурсами приложения.

use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::fs::{CWD, RenameFlags, renameat_with};

use crate::archive::extract_member;
use crate::{Target, UpdateError, UpdateResult};

#[cfg(test)]
mod tests;

pub(super) fn root(binary: &Path) -> Option<&Path> {
    let app = binary.parent()?.parent()?.parent()?;
    (binary.ends_with("Contents/MacOS/penguin") && app.extension()? == "app").then_some(app)
}

pub(super) fn install(current: &Path, archive: &[u8], target: &Target) -> UpdateResult<()> {
    if Target::current().as_ref() != Some(target) {
        return Err(UpdateError::UnsupportedTarget);
    }
    let parent = current.parent().ok_or(UpdateError::UnsupportedTarget)?;
    let stage = tempfile::Builder::new()
        .prefix(".penguin-")
        .tempdir_in(parent)
        .map_err(|error| match error.kind() {
            ErrorKind::PermissionDenied => UpdateError::NotWritable(parent.to_owned()),
            _ => UpdateError::io(parent, error),
        })?;

    // Пути и права задаёт клиент. Ссылки и посторонние файлы из ZIP не переносятся.
    for member in [
        target.member,
        "Penguin.app/Contents/Info.plist",
        "Penguin.app/Contents/Resources/penguin.icns",
        "Penguin.app/Contents/_CodeSignature/CodeResources",
    ] {
        let bytes = extract_member(target.format, archive, member)?;
        let path = stage.path().join(member);
        write_member(&path, &bytes, member == target.member)?;
    }

    let fresh = stage.path().join("Penguin.app");
    verify(&fresh)?;
    verify(current)?;
    // Обмен на одном томе атомарен. Прежняя версия уйдёт вместе с временным каталогом.
    renameat_with(CWD, current, CWD, fresh, RenameFlags::EXCHANGE)
        .map_err(|error| UpdateError::io(current, error.into()))
}

fn write_member(path: &Path, bytes: &[u8], executable: bool) -> UpdateResult<()> {
    let parent = path.parent().ok_or(UpdateError::UnsupportedTarget)?;
    fs::create_dir_all(parent).map_err(|error| UpdateError::io(parent, error))?;
    let mut file = File::create_new(path).map_err(|error| UpdateError::io(path, error))?;
    file.write_all(bytes)
        .map_err(|error| UpdateError::io(path, error))?;
    if executable {
        file.set_permissions(Permissions::from_mode(0o755))
            .map_err(|error| UpdateError::io(path, error))?;
    }
    file.sync_all()
        .map_err(|error| UpdateError::io(path, error))
}

fn verify(app: &Path) -> UpdateResult<()> {
    let status = Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--strict",
            "-R",
            r#"=identifier "Saviartache.Penguin""#,
        ])
        .arg(app)
        .stderr(Stdio::null())
        .status()
        .map_err(|error| UpdateError::io(app, error))?;
    if !status.success() {
        return Err(UpdateError::Archive("неверная подпись Penguin.app".into()));
    }
    Ok(())
}
