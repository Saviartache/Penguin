//! Файл от окна кусками: дописываются в `part` по порядку.

use std::io::{self, Write};
use std::path::Path;

use penguin_ipc::schema::request::{GEOIP_CHUNK, MAX_UPLOAD_SIZE};

/// Дописывает кусок `what`; `true` — файл пришёл целиком.
pub(super) fn write_chunk(
    part: &Path,
    what: &str,
    offset: u64,
    total: u64,
    data: &[u8],
) -> Result<bool, String> {
    let end = offset.saturating_add(data.len() as u64);
    if data.is_empty() || total > MAX_UPLOAD_SIZE || data.len() > GEOIP_CHUNK || end > total {
        return Err(format!(
            "кусок {what} вне пределов: {offset}+{} из {total}",
            data.len()
        ));
    }

    let failed = |err: io::Error| {
        tracing::error!(error_kind = ?err.kind(), "ошибка записи загрузки");
        format!("не удалось записать кусок {what}")
    };
    let mut file = open_part(part, offset == 0).map_err(failed)?;
    let written = file.metadata().map_err(failed)?.len();
    if written != offset {
        return Err(format!(
            "кусок {what} не по порядку: ждали {written}, пришёл {offset}"
        ));
    }
    file.write_all(data).map_err(failed)?;
    if end == total {
        file.sync_all().map_err(failed)?;
        tracing::info!(bytes = total, "файл получен для проверки");
    }
    Ok(end == total)
}

fn open_part(path: &Path, first: bool) -> io::Result<std::fs::File> {
    if first
        && let Err(err) = std::fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        return Err(err);
    }
    let mut options = std::fs::OpenOptions::new();
    options.create_new(first).write(first).append(!first);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_upload_cannot_truncate_an_unrelated_hard_link() {
        let temp = tempfile::tempdir().expect("directory");
        let target = temp.path().join("original");
        let part = temp.path().join("upload.part");
        std::fs::write(&target, b"preserve").expect("original");
        std::fs::hard_link(&target, &part).expect("link");
        assert!(write_chunk(&part, "test", 0, 3, b"new").expect("upload"));
        assert_eq!(std::fs::read(target).expect("original"), b"preserve");
    }
}
