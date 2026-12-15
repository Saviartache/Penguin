//! i2pd от `penguin i2pd install`: куски дописываются в `.part`, последний
//! сверяется движком с закреплённой суммой и только тогда становится файлом службы.
//!
//! Прислать может любой, кто дотянулся до канала, но запустится лишь файл
//! выпуска из таблицы `penguin_i2pd::release`.

use std::path::{Path, PathBuf};

use penguin_engine::Engine;
use penguin_ipc::schema::Response;

/// Принимает кусок; на последнем ставит i2pd.
pub(super) fn put(engine: &Engine, home: &Path, offset: u64, total: u64, data: &[u8]) -> Response {
    let part = part_of(home);
    if let Err(err) = std::fs::create_dir_all(home) {
        tracing::error!(error_kind = ?err.kind(), "каталог i2pd недоступен");
        return Response::error("каталог i2pd недоступен", false);
    }
    match super::upload::write_chunk(&part, "i2pd", offset, total, data) {
        Ok(false) => Response::Ok,
        Ok(true) => install(engine, &part),
        Err(reason) => Response::error(reason, false),
    }
}

fn install(engine: &Engine, part: &Path) -> Response {
    if engine.install_i2pd(part).is_err() {
        tracing::error!(stage = "install", "выпуск i2pd не установлен");
        if let Err(err) = std::fs::remove_file(part)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error_kind = ?err.kind(), "временный файл i2pd не удалён");
        }
        return Response::error("не удалось проверить или установить выпуск i2pd", false);
    }
    tracing::info!("i2pd установлен");
    Response::Ok
}

fn part_of(home: &Path) -> PathBuf {
    home.join("upload.part")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_upload_is_removed_without_leaving_a_second_file() {
        let dir = tempfile::tempdir().expect("directory");
        let engine = Engine::new(penguin_config::RootConfig::default()).expect("engine");
        engine.use_i2pd(dir.path().to_owned());
        assert!(!engine.i2pd_installed());
        assert!(put(&engine, dir.path(), 0, 3, b"bad").is_error());
        assert_eq!(std::fs::read_dir(dir.path()).expect("directory").count(), 0);
    }
}
