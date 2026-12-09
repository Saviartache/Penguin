//! Ошибки конфигурации с указанием места в файле.

use std::path::PathBuf;

use thiserror::Error;

/// Результат работы с конфигурацией.
pub type ConfigResult<T> = Result<T, ConfigError>;

/// Что пошло не так с файлом настроек.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Файл не читается или не пишется.
    #[error("файл {path}: {source}")]
    Io {
        /// Путь к файлу.
        path: PathBuf,
        /// Исходная ошибка.
        #[source]
        source: std::io::Error,
    },

    /// Файл не разбирается (сообщение `toml` со строкой и столбцом).
    #[error("{path}: {message}")]
    Parse {
        /// Путь к файлу.
        path: PathBuf,
        /// Что именно не разобралось, со строкой и столбцом.
        message: String,
    },

    /// Файл разобрался, но настройки противоречивы.
    #[error("{field}: {message}")]
    Invalid {
        /// Поле, к которому относится претензия.
        field: String,
        /// В чём претензия.
        message: String,
    },

    /// Версия файла не совпадает с текущей схемой.
    #[error("неподдерживаемая схема настроек {found}, требуется {supported}")]
    UnsupportedVersion {
        /// Версия в файле.
        found: u32,
        /// Версия, которую понимает эта сборка.
        supported: u32,
    },

    /// Не удалось определить каталог настроек.
    #[error("не удалось определить каталог настроек пользователя")]
    NoConfigDir,

    /// Файл занят другим экземпляром клиента.
    #[error("файл настроек занят другим экземпляром клиента")]
    Locked,
}

impl ConfigError {
    /// Этап для журнала без путей и пользовательских значений.
    pub fn stage(&self) -> &'static str {
        match self {
            Self::Parse { .. } => "config.parse",
            Self::Invalid { .. } => "config.validate",
            Self::UnsupportedVersion { .. } => "config.version",
            Self::Locked => "config.lock",
            Self::NoConfigDir => "config.directory",
            Self::Io { .. } => "config.io",
        }
    }

    /// Ошибка ввода-вывода с путём.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Ошибка проверки.
    pub fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.into(),
            message: message.into(),
        }
    }
}
