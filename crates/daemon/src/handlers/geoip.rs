//! База GeoIP от окна: куски дописываются в `.part`, последний проверяется
//! движком и подменяет базу службы.
//!
//! Подменить базу может любой, кто дотянулся до канала, — как и правила
//! (`SetConfig`), поэтому прав это не добавляет.

use std::path::Path;

use penguin_engine::Engine;
use penguin_ipc::schema::Response;
use penguin_ipc::schema::request::MAX_UPLOAD_SIZE;

/// Путь известен только службе. При ошибке чтения окно пришлёт базу заново.
pub(super) fn matches_database(target: &Path, sha256: [u8; 32]) -> bool {
    match penguin_config::open_regular(target)
        .and_then(|mut file| penguin_platform::file_sha256(&mut file, MAX_UPLOAD_SIZE))
    {
        Ok(actual) => actual == sha256,
        Err(err) => {
            tracing::debug!(error_kind = ?err.kind(), "нужна новая копия GeoIP");
            false
        }
    }
}

/// Принимает кусок; на последнем загружает базу.
pub(super) fn put(
    engine: &Engine,
    target: &Path,
    offset: u64,
    total: u64,
    data: &[u8],
) -> Response {
    match write_chunk(target, offset, total, data) {
        Ok(false) => Response::Ok,
        Ok(true) => install(engine, target),
        Err(reason) => Response::error(reason, false),
    }
}

/// Дописывает кусок; `true` — база пришла целиком.
fn write_chunk(target: &Path, offset: u64, total: u64, data: &[u8]) -> Result<bool, String> {
    super::upload::write_chunk(&part_of(target), "базы GeoIP", offset, total, data)
}

/// Проверяет базу движком и только потом подменяет прежнюю.
fn install(engine: &Engine, target: &Path) -> Response {
    let part = part_of(target);
    let update = match engine.prepare_geoip(&part) {
        Ok(update) => update,
        Err(_) => {
            if let Err(err) = std::fs::remove_file(&part) {
                tracing::warn!(error_kind = ?err.kind(), "не удалось удалить повреждённую базу");
            }
            return Response::error("база GeoIP не прошла проверку", false);
        }
    };
    if let Err(err) = std::fs::rename(&part, target) {
        tracing::error!(error_kind = ?err.kind(), "база GeoIP не заменена");
        return Response::error("не удалось сохранить базу GeoIP", false);
    }
    update.apply();
    tracing::info!("база GeoIP обновлена");
    Response::Ok
}

fn part_of(target: &Path) -> std::path::PathBuf {
    target.with_extension("mmdb.part")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("каталог");
        let path = dir.path().join("geoip.mmdb");
        (dir, path)
    }

    #[test]
    fn only_an_identical_file_matches_without_starting_an_upload() {
        let (_dir, path) = target();
        assert!(!matches_database(&path, [0; 32]));
        std::fs::write(&path, b"abc").unwrap();
        let mut file = penguin_config::open_regular(&path).unwrap();
        let sha256 = penguin_platform::file_sha256(&mut file, 3).unwrap();
        assert!(matches_database(&path, sha256));
        std::fs::write(&path, b"abd").unwrap();
        assert!(!matches_database(&path, sha256));
        assert!(!part_of(&path).exists());
    }

    #[test]
    fn chunks_are_appended_in_order() {
        let (_dir, path) = target();
        assert_eq!(write_chunk(&path, 0, 4, b"ab"), Ok(false));
        assert_eq!(write_chunk(&path, 2, 4, b"cd"), Ok(true));
        assert_eq!(std::fs::read(part_of(&path)).expect("файл"), b"abcd");
    }

    #[test]
    fn a_chunk_out_of_order_is_refused() {
        let (_dir, path) = target();
        write_chunk(&path, 0, 6, b"ab").expect("первый");
        assert!(write_chunk(&path, 4, 6, b"ef").is_err());
    }

    #[test]
    fn offset_zero_starts_over() {
        let (_dir, path) = target();
        write_chunk(&path, 0, 4, b"ab").expect("первый");
        write_chunk(&path, 0, 2, b"xy").expect("заново");
        assert_eq!(std::fs::read(part_of(&path)).expect("файл"), b"xy");
    }

    #[test]
    fn oversized_input_is_refused() {
        let (_dir, path) = target();
        assert!(write_chunk(&path, 0, MAX_UPLOAD_SIZE + 1, b"a").is_err());
        assert!(write_chunk(&path, 0, 1, b"ab").is_err());
        assert!(write_chunk(&path, 0, 0, b"").is_err());
        assert!(write_chunk(&path, 0, 1, b"").is_err());
        assert!(write_chunk(&path, 1, 2, b"x").is_err());
        assert!(!part_of(&path).exists());
    }

    #[test]
    fn a_broken_database_keeps_the_old_one() {
        let (_dir, path) = target();
        std::fs::write(&path, b"old").expect("прежняя");
        write_chunk(&path, 0, 3, b"bad").expect("кусок");

        let engine = Engine::new(penguin_config::RootConfig::default()).expect("движок");
        assert!(install(&engine, &path).is_error());
        assert_eq!(std::fs::read(&path).expect("прежняя"), b"old");
        assert!(!part_of(&path).exists());
    }
}
