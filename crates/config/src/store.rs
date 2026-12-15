//! Атомарная запись (temp + rename), резервная копия, файловая блокировка.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::{ConfigError, ConfigResult};
use crate::paths::Paths;
use crate::schema::RootConfig;
use crate::{private, validate};

/// Файл настроек на диске.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    paths: Paths,
}

impl ConfigStore {
    /// Хранилище по указанным путям.
    pub fn new(paths: Paths) -> Self {
        Self { paths }
    }

    /// Хранилище в каталоге пользователя.
    pub fn discover() -> ConfigResult<Self> {
        Ok(Self::new(Paths::discover()?))
    }

    /// Пути, по которым работает хранилище.
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Читает настройки; нет файла — умолчания.
    pub fn load(&self) -> ConfigResult<RootConfig> {
        let path = self.paths.config_file();
        let mut file = match private::open_regular(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RootConfig::default());
            }
            Err(e) => return Err(ConfigError::io(&path, e)),
        };
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| ConfigError::io(&path, e))?;
        let config = Self::parse(&raw, &path)?;
        tracing::debug!(profiles = config.profiles.len(), "настройки прочитаны");
        Ok(config)
    }

    /// Разбирает и проверяет настройки текущей схемы.
    pub fn parse(raw: &str, path: &Path) -> ConfigResult<RootConfig> {
        let err = match toml::from_str(raw) {
            Ok(mut config) => {
                crate::migrate_dpi::upgrade(&mut config, raw)?;
                validate::validate(&config)?;
                return Ok(config);
            }
            Err(err) => err,
        };
        // Новые поля могут скрыть номер схемы при строгом разборе.
        #[derive(serde::Deserialize)]
        struct Header {
            version: u32,
        }
        if let Ok(header) = toml::from_str::<Header>(raw) {
            validate::version(header.version)?;
        }
        Err(ConfigError::Parse {
            path: path.to_path_buf(),
            message: err
                .span()
                .and_then(|span| raw.get(..span.start))
                .map_or_else(|| "ошибка TOML".to_owned(), parse_position),
        })
    }

    /// Атомарно сохраняет изменения. В `.bak` остаётся предыдущая версия.
    pub fn save(&self, config: &RootConfig) -> ConfigResult<()> {
        validate::validate(config)?;
        self.paths.ensure_dirs()?;

        let path = self.paths.config_file();
        let body = serialize(&path, config)?;
        let _lock = self.lock()?;
        match private::open_regular(&path) {
            Ok(mut file) => {
                if private::matches_private(&mut file, body.as_bytes())
                    .map_err(|e| ConfigError::io(&path, e))?
                {
                    tracing::debug!(changed = false, "настройки уже сохранены");
                    return Ok(());
                }
                let backup = backup_path(&path);
                private::backup(file, &backup).map_err(|e| ConfigError::io(backup, e))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(ConfigError::io(path, err)),
        }
        private::write_private(&path, body.as_bytes()).map_err(|e| ConfigError::io(path, e))?;
        tracing::info!(profiles = config.profiles.len(), "настройки сохранены");
        Ok(())
    }

    fn lock(&self) -> ConfigResult<std::fs::File> {
        private::lock_private(&self.paths.config_dir().join("config.lock"))
    }

    /// Создаёт проверенный файл без замены существующего.
    pub fn init_if_missing(&self, config: &RootConfig) -> ConfigResult<bool> {
        let path = self.paths.config_file();
        if path.try_exists().map_err(|e| ConfigError::io(&path, e))? {
            return Ok(false);
        }
        validate::validate(config)?;
        self.paths.ensure_dirs()?;
        let body = serialize(&path, config)?;
        private::create_private(&path, body.as_bytes()).map_err(|e| ConfigError::io(path, e))
    }
}

fn parse_position(before: &str) -> String {
    let line = before.lines().count() + usize::from(before.ends_with('\n'));
    let column = before
        .rsplit('\n')
        .next()
        .map_or(1, |s| s.chars().count() + 1);
    format!("ошибка TOML, строка {}, столбец {column}", line.max(1))
}

fn serialize(path: &Path, config: &RootConfig) -> ConfigResult<String> {
    toml::to_string_pretty(config).map_err(|_| ConfigError::Parse {
        path: path.to_owned(),
        message: "не удалось собрать TOML".to_owned(),
    })
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".bak");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::outbound::RawOutbound;
    use crate::schema::profile::Profile;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("penguin-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn sample() -> RootConfig {
        let mut config = RootConfig::default();
        config.profiles.push(Profile::new(
            "home",
            "Домашний",
            RawOutbound::new(
                "hysteria2",
                serde_json::json!({ "server": "example.com:443", "password": "secret" }),
            ),
        ));
        config
    }

    #[test]
    fn missing_file_gives_defaults() {
        let store = ConfigStore::new(Paths::rooted(temp_dir("missing")));
        let config = store.load().expect("умолчания");
        assert!(config.profiles.is_empty());
        assert_eq!(config.version, crate::schema::SCHEMA_VERSION);
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = temp_dir("roundtrip");
        let store = ConfigStore::new(Paths::rooted(&dir));
        store.save(&sample()).expect("записывается");

        let loaded = store.load().expect("читается");
        assert_eq!(loaded.profiles.len(), 1);
        let profile = &loaded.profiles[0];
        assert_eq!(profile.name, "Домашний");
        assert_eq!(profile.outbound.protocol, "hysteria2");
        assert_eq!(
            profile.outbound.field("server").and_then(|v| v.as_str()),
            Some("example.com:443")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_save_leaves_backup() {
        let dir = temp_dir("backup");
        let store = ConfigStore::new(Paths::rooted(&dir));
        store.save(&RootConfig::default()).expect("первая запись");
        store.save(&sample()).expect("вторая запись");

        assert!(backup_path(&store.paths().config_file()).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn equal_length_changes_keep_the_complete_previous_file() {
        let dir = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(dir.path()));
        let path = store.paths().config_file();
        let mut config = sample();
        store.save(&config).expect("first");
        let original = std::fs::read(&path).expect("previous");
        config.profiles[0].name = "Гостевой".to_owned();
        store.save(&config).expect("second");
        assert_eq!(path.metadata().expect("file").len(), original.len() as u64);
        assert_eq!(store.load().expect("current"), config);
        assert_eq!(std::fs::read(backup_path(&path)).expect("backup"), original);
    }

    #[test]
    fn saving_unchanged_settings_preserves_the_last_distinct_backup() {
        let dir = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(dir.path()));
        let path = store.paths().config_file();
        store.save(&RootConfig::default()).expect("original");
        let original = std::fs::read(&path).expect("original bytes");
        store.save(&RootConfig::default()).expect("no change");
        assert!(!backup_path(&path).exists());

        store.save(&sample()).expect("change");
        store.save(&sample()).expect("no change");
        assert_eq!(std::fs::read(backup_path(&path)).expect("backup"), original);
    }

    #[cfg(unix)]
    #[test]
    fn saving_unchanged_settings_still_repairs_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(dir.path()));
        let path = store.paths().config_file();
        store.save(&sample()).expect("first save");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("mode");
        store.save(&sample()).expect("repair");
        let mode = path.metadata().expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn competing_writers_and_initialization_do_not_overwrite_profiles() {
        let dir = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(dir.path()));
        store.save(&sample()).expect("original");
        let _lock = store.lock().expect("lock");
        assert!(matches!(store.save(&sample()), Err(ConfigError::Locked)));
        assert!(
            !store
                .init_if_missing(&RootConfig::default())
                .expect("existing")
        );
        assert_eq!(store.load().expect("load"), sample());
    }

    #[test]
    fn requires_current_schema_before_reading_or_writing() {
        let dir = tempfile::tempdir().expect("directory");
        let store = ConfigStore::new(Paths::rooted(dir.path()));
        let path = store.paths().config_file();
        for raw in [
            "",
            "[app]",
            "version = 1\nobsolete = true",
            "version = 4\nnew = true",
        ] {
            assert!(ConfigStore::parse(raw, &path).is_err());
        }
        store.save(&sample()).expect("current schema");
        for version in [0, 1, 2, crate::SCHEMA_VERSION + 1] {
            assert!(ConfigStore::parse(&format!("version = {version}"), &path).is_err());
            let config = RootConfig {
                version,
                ..Default::default()
            };
            assert!(store.save(&config).is_err());
            assert_eq!(store.load().expect("unchanged"), sample());
        }
        assert!(!backup_path(&path).exists());
    }

    #[test]
    fn reports_parse_errors_with_path() {
        let path = PathBuf::from("config.toml");
        let err = ConfigStore::parse("это [не toml", &path).expect_err("должно сломаться");
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn diagnostics_never_quote_secrets() {
        let err = ConfigStore::parse("password = 'secret' ?", Path::new("config.toml"))
            .expect_err("invalid TOML");
        assert!(!format!("{err:?}").contains("secret"));
        assert!(!format!("{:?}", sample()).contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn save_never_follows_existing_temporary_or_backup_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = temp_dir("links");
        let store = ConfigStore::new(Paths::rooted(&dir));
        store.save(&sample()).expect("first save");
        let unrelated = dir.join("unrelated");
        std::fs::write(&unrelated, "untouched").expect("unrelated file");
        for name in ["config.toml.tmp", "config.toml.bak"] {
            symlink(&unrelated, dir.join(name)).expect("link");
        }
        store.save(&RootConfig::default()).expect("second save");
        assert_eq!(std::fs::read(&unrelated).expect("contents"), b"untouched");
        for name in ["config.toml", "config.toml.bak"] {
            let meta = dir.join(name).metadata().expect("private file");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
