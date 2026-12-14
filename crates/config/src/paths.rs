//! Где лежат конфиг, логи и данные на каждой ОС.
//!
//! Окно и служба работают от разных учётных записей, поэтому общий файл лежит
//! в [`Paths::machine`]; пока службы нет, хватает профиля пользователя.

use std::path::{Path, PathBuf};

use crate::error::{ConfigError, ConfigResult};

const PROJECTS: &str = "Saviartache's Projects";
const PROJECT_ID: &str = "k7m3v9qx";

/// Имя основного файла настроек.
pub const CONFIG_FILE: &str = "config.toml";

/// Набор путей клиента.
#[derive(Debug, Clone)]
pub struct Paths {
    config_dir: PathBuf,
    data_dir: PathBuf,
    i2pd_dir: PathBuf,
}

impl Paths {
    /// Пути, которые видят и окно, и служба.
    ///
    /// Общий каталог, если он существует; иначе профиль пользователя.
    pub fn discover() -> ConfigResult<Self> {
        if let Some(machine) = Self::machine()
            && machine.config_dir.is_dir()
        {
            return Ok(machine);
        }
        Self::user()
    }

    fn projects_dir() -> ConfigResult<PathBuf> {
        let documents = dirs::document_dir();
        #[cfg(all(unix, not(target_os = "macos")))]
        let documents = documents.or_else(|| dirs::home_dir().map(|dir| dir.join("Documents")));
        let documents = documents
            .filter(|dir| dir.is_absolute())
            .ok_or(ConfigError::NoConfigDir)?;
        Ok(documents.join(PROJECTS))
    }

    /// Профиль в системной папке документов, включая перенаправление Windows и XDG.
    pub fn user() -> ConfigResult<Self> {
        let root = Self::projects_dir()?.join(PROJECT_ID);
        Ok(Self::new(root.join("config"), root.join("data")))
    }

    /// Общий каталог, одинаковый для всех учётных записей.
    ///
    /// `None`, если на Windows нет `ProgramData`. Писать может только служба.
    pub fn machine() -> Option<Self> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;
            let root = dirs_sys::known_folder(FOLDERID_ProgramData)?
                .join("Saviartache")
                .join("Penguin");
            Some(Self::new(root.join("config"), root.join("data")))
        }
        #[cfg(not(windows))]
        {
            Some(Self {
                config_dir: PathBuf::from("/etc/penguin"),
                data_dir: PathBuf::from("/var/lib/penguin"),
                i2pd_dir: PathBuf::from("/var/lib/penguin-i2pd"),
            })
        }
    }

    /// Пути внутри указанного каталога (переносимая сборка, тесты).
    pub fn rooted(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref();
        Self::new(root.to_path_buf(), root.join("data"))
    }

    /// Явный каталог из CLI изолирует также ключи подписок и кеши.
    pub fn user_or_rooted(root: Option<&Path>) -> ConfigResult<Self> {
        root.map_or_else(Self::user, |dir| Ok(Self::rooted(dir)))
    }

    /// i2pd — в каталоге данных.
    fn new(config_dir: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            i2pd_dir: data_dir.join("i2pd"),
            config_dir,
            data_dir,
        }
    }

    /// Каталог настроек.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Каталог данных: журнал, база GeoIP, кэш подписок.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Основной файл настроек.
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE)
    }

    /// Каталог суточных журналов.
    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// Приватные ключи и идентификаторы устройств подписки.
    pub fn subscriptions_file(&self) -> PathBuf {
        self.data_dir.join("subscriptions.json")
    }

    /// Тема общая для приложений пользователя и не зависит от каталога службы.
    pub fn theme_file() -> ConfigResult<PathBuf> {
        Ok(Self::projects_dir()?.join("Shared").join("theme.json"))
    }

    /// База GeoIP.
    pub fn geoip_file(&self) -> PathBuf {
        self.data_dir.join("geoip.mmdb")
    }

    /// Каталог i2pd: исполняемый файл, его данные и журнал.
    pub fn i2pd_dir(&self) -> PathBuf {
        self.i2pd_dir.clone()
    }

    /// Создаёт каталоги, если их нет.
    pub fn ensure_dirs(&self) -> ConfigResult<()> {
        for dir in [&self.config_dir, &self.data_dir] {
            crate::private::create_dir(dir).map_err(|e| ConfigError::io(dir, e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_files_share_a_stable_project_directory() {
        let user = Paths::user().expect("documents");
        let root = user.config_dir().parent().expect("root");
        assert!(root.ends_with("Saviartache's Projects/k7m3v9qx"));
        for file in [
            user.config_file(),
            user.subscriptions_file(),
            user.geoip_file(),
            user.i2pd_dir(),
            user.logs_dir(),
        ] {
            assert!(file.starts_with(root));
        }
    }

    #[test]
    fn window_theme_is_shared_outside_the_private_profile() {
        let user = Paths::user().expect("documents");
        let theme = Paths::theme_file().expect("documents");
        assert!(theme.ends_with("Saviartache's Projects/Shared/theme.json"));
        assert!(!theme.starts_with(user.config_dir()));
    }

    #[test]
    #[cfg(unix)]
    fn service_uses_system_paths_and_separate_i2pd_directory() {
        let paths = Paths::machine().expect("machine paths");
        assert_eq!(paths.config_dir(), Path::new("/etc/penguin"));
        assert_eq!(paths.data_dir(), Path::new("/var/lib/penguin"));
        assert!(!paths.i2pd_dir().starts_with(paths.data_dir()));
    }

    #[test]
    fn the_two_sets_are_different_places() {
        let user = Paths::user().expect("профиль пользователя известен");
        let machine = Paths::machine().expect("общий каталог известен");

        assert_ne!(user.config_dir(), machine.config_dir());
        assert_ne!(user.data_dir(), machine.data_dir());
    }

    #[test]
    fn discovery_picks_one_of_the_two() {
        let found = Paths::discover().expect("пути определяются");
        let user = Paths::user().expect("профиль пользователя известен");
        let machine = Paths::machine().expect("общий каталог известен");

        assert!(
            found.config_dir() == user.config_dir() || found.config_dir() == machine.config_dir(),
            "выбран каталог, которого нет ни в одном наборе: {}",
            found.config_dir().display()
        );
    }

    #[test]
    fn discovery_prefers_the_shared_directory_once_it_exists() {
        let machine = Paths::machine().expect("общий каталог известен");
        let found = Paths::discover().expect("пути определяются");

        if machine.config_dir().is_dir() {
            assert_eq!(found.config_dir(), machine.config_dir());
        } else {
            let user = Paths::user().expect("профиль пользователя известен");
            assert_eq!(found.config_dir(), user.config_dir());
        }
    }

    #[test]
    fn a_rooted_set_keeps_everything_together() {
        let paths = Paths::rooted("C:/penguin-portable");

        assert!(paths.config_file().starts_with("C:/penguin-portable"));
        assert!(paths.logs_dir().starts_with("C:/penguin-portable"));
        assert!(paths.geoip_file().starts_with("C:/penguin-portable"));
    }

    #[test]
    fn the_config_file_is_named_the_same_everywhere() {
        for paths in [
            Paths::user().expect("профиль"),
            Paths::machine().expect("общий"),
            Paths::rooted("C:/penguin-portable"),
        ] {
            assert_eq!(
                paths
                    .config_file()
                    .file_name()
                    .and_then(|name| name.to_str()),
                Some(CONFIG_FILE)
            );
        }
    }
}
