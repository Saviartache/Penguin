//! Проверка образа SCM и Wintun до публикации.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use penguin_core::wintun::{DLL, SIZE, verified};

use super::stage;
use crate::{PlatformError, PlatformResult};

pub(super) const IMAGES: [&str; 2] = ["penguin-a.exe", "penguin-b.exe"];

pub(super) fn executable_of(command: &str) -> Option<&str> {
    let path = command.trim().strip_suffix(" --service")?;
    let path = if let Some(quoted) = path.strip_prefix('"') {
        quoted.strip_suffix('"')?
    } else if path.contains(char::is_whitespace) {
        return None;
    } else {
        path
    };
    (!path.is_empty() && !path.contains('"')).then_some(path)
}

pub(super) fn next_image(dir: &Path, active: Option<&Path>) -> PathBuf {
    let first = dir.join(IMAGES[0]);
    if active == Some(first.as_path()) {
        dir.join(IMAGES[1])
    } else {
        first
    }
}

pub(super) fn install_driver(source: &Path, directory: &Path) -> PlatformResult<()> {
    let target = directory.join(DLL);
    if verified_driver(&target).is_ok() {
        tracing::info!("установленная копия Wintun проверена");
        return Ok(());
    }
    let bytes = verified_driver(&source.with_file_name(DLL)).map_err(|err| {
        tracing::error!(kind = ?err.kind(), "проверка Wintun не пройдена");
        PlatformError::Service(format!("требуется оригинальный Wintun 0.14.1 x64: {err}"))
    })?;
    stage::publish(&target, 0o644, |file| file.write_all(&bytes))?;
    tracing::info!("Wintun проверен и установлен");
    Ok(())
}

pub(super) fn verified_driver(path: &Path) -> std::io::Result<Vec<u8>> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() != SIZE as u64 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::with_capacity(SIZE + 1);
    std::fs::File::open(path)?
        .take(SIZE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if !verified(&bytes) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_is_taken_out_of_the_command_line() {
        assert_eq!(
            executable_of(r#""C:\Program Files\Penguin\penguin.exe" --service"#),
            Some(r"C:\Program Files\Penguin\penguin.exe")
        );
        assert_eq!(
            executable_of(r"  C:\penguin\penguin.exe --service  "),
            Some(r"C:\penguin\penguin.exe")
        );
    }

    #[test]
    fn a_bare_path_or_wrong_role_requires_repair() {
        for line in [
            r"C:\penguin.exe",
            r#""C:\penguin.exe""#,
            r"C:\Program Files\penguin.exe --service",
            r#""C:\p.exe" --config-dir bad --service"#,
            r#""C:\p.exe --service"#,
            r"C:\p.exe --service-old",
        ] {
            assert_eq!(executable_of(line), None);
        }
    }

    #[test]
    fn never_replaces_the_registered_image() {
        let directory = Path::new("PenguinVpn");
        let first = next_image(directory, None);
        let next = next_image(directory, Some(&first));
        assert_ne!(first, next);
        assert_eq!(first, next_image(directory, Some(&next)));
    }

    #[test]
    fn a_forged_dll_is_never_published() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("penguin.exe");
        std::fs::write(dir.path().join(DLL), vec![0; SIZE]).unwrap();
        let target = tempfile::tempdir().unwrap();
        assert!(install_driver(&source, target.path()).is_err());
        assert!(!target.path().join(DLL).exists());
    }
}
