//! Файл журнала с суточной ротацией и уборкой старых частей.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Сколько дневных частей журнала хранить.
pub const KEEP_FILES: usize = 3;
const PART_LIMIT: u64 = 1024 * 1024;

/// Журнал `<prefix>.ГГГГ-ММ-ДД` (UTC): новый файл на каждые сутки.
///
/// Запись идёт сразу в файл, без буфера: при падении теряется не больше одной строки.
#[derive(Debug)]
pub struct DailyLog {
    directory: PathBuf,
    prefix: String,
    day: u64,
    file: File,
    written: u64,
}

impl DailyLog {
    /// Открывает файл за сегодня и убирает старые части.
    pub fn open(directory: &Path, prefix: &str) -> io::Result<Self> {
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.')
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        crate::private::create_dir(directory)?;
        let day = today();
        let file = open_day(&day_path(directory, prefix, day))?;
        let written = file.metadata()?.len();
        prune(directory, prefix, KEEP_FILES);
        Ok(Self {
            directory: directory.to_path_buf(),
            prefix: prefix.to_owned(),
            day,
            file,
            written,
        })
    }

    /// При переполнении сохраняем одну предыдущую часть за сутки.
    fn roll(&mut self, incoming: u64) -> io::Result<()> {
        let day = today();
        let available = PART_LIMIT - incoming;
        if day == self.day && self.written <= available {
            return Ok(());
        }
        let path = day_path(&self.directory, &self.prefix, day);
        let mut file = open_day(&path)?;
        let mut written = file.metadata()?.len();
        if written > available {
            std::fs::rename(&path, path.with_added_extension("previous"))?;
            file = open_day(&path)?;
            written = file.metadata()?.len();
        }
        self.written = written;
        self.file = file;
        if day != self.day {
            prune(&self.directory, &self.prefix, KEEP_FILES);
        }
        self.day = day;
        Ok(())
    }
}

impl Write for DailyLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = &buf[..buf.len().min(PART_LIMIT as usize)];
        self.roll(chunk.len() as u64)?;
        let n = self.file.write(chunk)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Номер суток от начала эпохи.
fn today() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() / 86_400)
}

fn day_path(directory: &Path, prefix: &str, day: u64) -> PathBuf {
    let (year, month, date) = civil_from_days(day);
    directory.join(format!("{prefix}.{year:04}-{month:02}-{date:02}"))
}

fn open_day(path: &Path) -> io::Result<File> {
    let file = crate::private::private_options()
        .create(true)
        .append(true)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if metadata.mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// Дата по числу суток с 1970-01-01 (алгоритм Хиннанта).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let date = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, date)
}

/// Убирает старые части журнала, оставляя `keep` самых свежих.
///
/// Сортировка по имени (`penguin.log.2026-09-01`); файл без даты не трогается.
pub fn prune(directory: &Path, prefix: &str, keep: usize) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };

    let mut parts: Vec<PathBuf> = entries
        .flatten()
        .filter(|item| {
            item.file_name()
                .to_str()
                .is_some_and(|name| is_part(name, prefix))
        })
        .filter(|item| item.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "previous") {
                path.with_extension("")
            } else {
                path
            }
        })
        .collect();

    if parts.len() <= keep {
        return;
    }

    parts.sort_unstable();
    parts.dedup();
    let doomed = parts.len().saturating_sub(keep);
    for path in parts.into_iter().take(doomed) {
        for file in [path.with_added_extension("previous"), path] {
            if let Err(err) = std::fs::remove_file(file)
                && err.kind() != io::ErrorKind::NotFound
            {
                eprintln!("не удалось удалить старую часть журнала: {}", err.kind());
            }
        }
    }
}

fn is_part(name: &str, prefix: &str) -> bool {
    let Some(date) = name.strip_prefix(prefix).and_then(|s| s.strip_prefix('.')) else {
        return false;
    };
    let date = date.strip_suffix(".previous").unwrap_or(date);
    if date.len() != 10 || !date.is_ascii() {
        return false;
    }
    let Some((year, rest)) = date.split_once('-') else {
        return false;
    };
    let Some((month, day)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && month.len() == 2
        && day.len() == 2
        && [year, month, day]
            .iter()
            .all(|s| s.bytes().all(|b| b.is_ascii_digit()))
        && year >= "1970"
        && ("01"..="12").contains(&month)
        && ("01"..="31").contains(&day)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "penguin.log";

    /// Каталог с частями журнала за перечисленные дни.
    fn log_dir(tag: &str, days: &[&str]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("penguin-log-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("каталог создаётся");

        for day in days {
            std::fs::write(dir.join(format!("{PREFIX}.{day}")), b"x")
                .expect("часть журнала пишется");
        }
        dir
    }

    #[test]
    fn civil_dates_match_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_742), (2026, 10, 16));
        assert_eq!(civil_from_days(19_722), (2023, 12, 31));
    }

    #[test]
    fn daily_log_appends_to_a_dated_file() {
        let dir = log_dir("daily", &[]);
        let mut log = DailyLog::open(&dir, PREFIX).expect("журнал открывается");
        log.write_all(b"one\n").expect("пишется");
        drop(log);
        let mut log = DailyLog::open(&dir, PREFIX).expect("журнал открывается");
        log.write_all(b"two\n").expect("пишется");

        let (year, month, date) = civil_from_days(today());
        let path = dir.join(format!("{PREFIX}.{year:04}-{month:02}-{date:02}"));
        assert_eq!(std::fs::read(path).expect("файл есть"), b"one\ntwo\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daily_log_prunes_old_parts_on_open() {
        let days: Vec<String> = (1..=10).map(|day| format!("2020-01-{day:02}")).collect();
        let names: Vec<&str> = days.iter().map(String::as_str).collect();
        let dir = log_dir("daily-prune", &names);
        let _log = DailyLog::open(&dir, PREFIX).expect("журнал открывается");
        assert_eq!(
            std::fs::read_dir(&dir).expect("каталог читается").count(),
            KEEP_FILES
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_log_keeps_one_previous_part_and_continues_after_restart() {
        let dir = tempfile::tempdir().expect("directory");
        let path = day_path(dir.path(), PREFIX, today());
        File::create(&path)
            .expect("log")
            .set_len(PART_LIMIT)
            .expect("size");
        let mut log = DailyLog::open(dir.path(), PREFIX).expect("open");
        log.write_all(b"new").expect("rotate");
        drop(log);
        let previous = path.with_added_extension("previous");
        assert_eq!(previous.metadata().expect("previous").len(), PART_LIMIT);
        assert_eq!(std::fs::read(&path).expect("active"), b"new");
        prune(dir.path(), PREFIX, 0);
        assert!(!path.exists() && !previous.exists());
    }

    #[test]
    fn rotates_before_a_record_crosses_the_limit() {
        let dir = tempfile::tempdir().expect("directory");
        let path = day_path(dir.path(), PREFIX, today());
        File::create(&path)
            .expect("log")
            .set_len(PART_LIMIT - 1)
            .expect("size");
        let mut log = DailyLog::open(dir.path(), PREFIX).expect("open");
        log.write_all(b"event\n").expect("rotate");
        assert_eq!(path.metadata().expect("active").len(), 6);
        assert_eq!(std::fs::read(&path).expect("active"), b"event\n");
        let previous = path.with_added_extension("previous");
        assert_eq!(previous.metadata().expect("previous").len(), PART_LIMIT - 1);
    }

    #[test]
    fn oversized_writes_never_grow_either_part_beyond_the_limit() {
        let dir = tempfile::tempdir().expect("directory");
        let path = day_path(dir.path(), PREFIX, today());
        let mut log = DailyLog::open(dir.path(), PREFIX).expect("open");
        log.write_all(&vec![b'x'; PART_LIMIT as usize + 1])
            .expect("write");
        assert_eq!(path.metadata().expect("active").len(), 1);
        let previous = path.with_added_extension("previous");
        assert_eq!(previous.metadata().expect("previous").len(), PART_LIMIT);
    }

    #[test]
    fn keeps_a_reasonable_number_of_files() {
        const { assert!(KEEP_FILES >= 3 && KEEP_FILES <= 30) };
    }

    #[test]
    fn pruning_keeps_the_newest_parts() {
        let dir = log_dir(
            "newest",
            &["2026-08-28", "2026-08-29", "2026-08-30", "2026-08-31"],
        );
        prune(&dir, PREFIX, 2);

        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .expect("каталог читается")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();

        assert_eq!(
            left,
            [
                format!("{PREFIX}.2026-08-30"),
                format!("{PREFIX}.2026-08-31")
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_leaves_todays_file_alone() {
        let dir = log_dir("today", &[]);
        std::fs::write(dir.join(PREFIX), b"x").expect("файл пишется");

        prune(&dir, PREFIX, 0);
        assert!(dir.join(PREFIX).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_touches_only_its_own_prefix() {
        let dir = log_dir("prefix", &["2026-08-28", "2026-08-29", "2026-08-30"]);
        std::fs::write(dir.join("gui.log.2026-08-28"), b"x").expect("файл пишется");

        prune(&dir, PREFIX, 1);

        assert!(
            dir.join("gui.log.2026-08-28").exists(),
            "задет чужой журнал"
        );
        assert!(dir.join(format!("{PREFIX}.2026-08-30")).exists());
        assert!(!dir.join(format!("{PREFIX}.2026-08-28")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_a_short_history_changes_nothing() {
        let dir = log_dir("short", &["2026-08-30", "2026-08-31"]);
        prune(&dir, PREFIX, KEEP_FILES);

        assert_eq!(
            std::fs::read_dir(&dir).expect("каталог читается").count(),
            2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pruning_a_missing_directory_is_not_an_error() {
        prune(Path::new("нет такого каталога"), PREFIX, 1);
    }

    #[test]
    fn pruning_does_not_remove_similarly_named_files() {
        let dir = log_dir(
            "unrelated",
            &["2026-01-01", "bak", "2026-01-01.copy", "0000-99-99"],
        );
        prune(&dir, PREFIX, 0);
        assert_eq!(std::fs::read_dir(&dir).expect("directory").count(), 3);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
