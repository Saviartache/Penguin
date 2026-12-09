//! Единая настройка журналов и смена уровня после чтения конфигурации.

use std::path::Path;
use std::sync::{Mutex, OnceLock};

use penguin_config::logs::DailyLog;
use penguin_config::schema::app::LogLevel;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::debug_fn;
use tracing_subscriber::fmt::writer::{MakeWriter, MakeWriterExt};

mod fields;

/// Смена уровня уже заведённого журнала: он создаётся раньше, чем читаются настройки.
static RELOAD: OnceLock<Box<dyn Fn(EnvFilter) + Send + Sync>> = OnceLock::new();

/// Пишет в отдельный журнал роли. В терминал по умолчанию идут только проблемы.
pub fn init(directory: Option<&Path>, prefix: &str, console: bool, verbose: bool) {
    let file = directory.and_then(|dir| open_log(dir, prefix));
    let stderr = std::io::stderr
        .with_filter(move |meta| console && (verbose || *meta.level() <= tracing::Level::WARN));
    match file {
        Some(log) => install(Mutex::new(log).and(stderr), verbose),
        None => install(std::io::stderr, verbose),
    }
}

/// Меняет уровень журнала на работающей службе, если он не задан руками.
pub fn set_level(level: LogLevel) {
    if let Some(reload) = RELOAD.get() {
        reload(level_filter(level.as_str()));
    }
}

fn open_log(directory: &Path, prefix: &str) -> Option<DailyLog> {
    match DailyLog::open(directory, prefix) {
        Ok(log) => Some(log),
        Err(err) => {
            eprintln!("не удалось открыть файл журнала: {err}");
            None
        }
    }
}

fn install<W>(writer: W, verbose: bool)
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let (filter, pinned) = filter(verbose, EnvFilter::try_from_default_env().ok());
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_line_number(true)
        .fmt_fields(debug_fn(fields::safe))
        .with_writer(writer.with_filter(|meta| meta.target().starts_with("penguin")))
        .with_filter_reloading();
    let handle = builder.reload_handle();

    if builder.try_init().is_ok() && !pinned {
        let _ = RELOAD.set(Box::new(move |filter| {
            if let Err(err) = handle.reload(filter) {
                eprintln!("уровень журнала не изменён: {err}");
            }
        }));
    }
}

/// `RUST_LOG` сильнее флага: тому, кто его выставил, виднее.
fn filter(verbose: bool, env: Option<EnvFilter>) -> (EnvFilter, bool) {
    match env {
        Some(filter) => (filter, true),
        None if verbose => (level_filter("debug"), true),
        None => (level_filter("info"), false),
    }
}

fn level_filter(level: &str) -> EnvFilter {
    EnvFilter::new(format!("penguin={level},warn"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_defaults_to_info() {
        let (default, pinned) = filter(false, None);
        assert!(default.to_string().contains("info") && !pinned);
        let (verbose, pinned) = filter(true, None);
        assert!(verbose.to_string().contains("debug") && pinned);
        let (explicit, pinned) = filter(true, Some(EnvFilter::new("warn")));
        assert_eq!(explicit.to_string(), "warn");
        assert!(pinned);
    }

    #[test]
    fn missing_directory_does_not_stop_the_daemon() {
        // Родитель — обычный файл: каталог завести нельзя.
        let file = std::env::temp_dir().join(format!("penguin-{}-file", std::process::id()));
        std::fs::write(&file, b"x").expect("файл пишется");
        let directory = file.join("logs");

        init(Some(&directory), "penguin.log", false, false);
        assert!(open_log(&directory, "penguin.log").is_none());
        std::fs::remove_file(&file).expect("файл убирается");
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_directory_does_not_stop_the_daemon() {
        use std::os::unix::fs::PermissionsExt;

        // Общий каталог службы без прав записи: каталог есть, писать некуда.
        let directory = std::env::temp_dir().join(format!("penguin-{}-ro", std::process::id()));
        std::fs::create_dir_all(&directory).expect("каталог заводится");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o555))
            .expect("права ставятся");

        let unwritable = std::fs::File::create(directory.join("проба")).is_err();
        let log = open_log(&directory, "penguin.log");
        // Под `root` права ничего не запрещают; главное — не упасть.
        if unwritable {
            assert!(log.is_none(), "журнала быть не может, а падать нельзя");
        }

        drop(log);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))
            .expect("права возвращаются");
        std::fs::remove_dir_all(&directory).expect("каталог убирается");
    }
}
