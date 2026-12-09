//! Отпечаток сборки по метаданным, сохранённым при установке службы.

use std::time::{SystemTime, UNIX_EPOCH};

/// Отпечаток исполняемого файла; пустая строка — узнать не удалось.
pub fn stamp() -> String {
    let Ok(metadata) = std::env::current_exe().and_then(|path| path.metadata()) else {
        return String::new();
    };
    metadata
        .modified()
        .map(|modified| fingerprint(modified, metadata.len()))
        .unwrap_or_default()
}

fn fingerprint(modified: SystemTime, size: u64) -> String {
    match modified.duration_since(UNIX_EPOCH) {
        Ok(time) => format!("{}.{size}", time.as_nanos()),
        Err(before) => format!("-{}.{size}", before.duration().as_nanos()),
    }
}

/// Разошлись ли отпечатки настолько, что службу пора перезапустить; пустой отпечаток — не улика.
pub fn is_stale(running: &str, current: &str) -> bool {
    if running.is_empty() || current.is_empty() {
        return false;
    }
    running != current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_running_build_knows_itself() {
        assert!(!stamp().is_empty());
    }

    #[test]
    fn a_rebuild_within_one_second_or_a_different_size_changes_the_stamp() {
        let time = UNIX_EPOCH + std::time::Duration::from_secs(17);
        let first = fingerprint(time, 123);
        assert_ne!(first, fingerprint(time, 124));
        assert_ne!(
            first,
            fingerprint(time + std::time::Duration::from_nanos(100), 123)
        );
        assert_ne!(first, "17");
    }

    #[test]
    fn dates_before_the_epoch_do_not_collapse_to_an_unknown_stamp() {
        let offset = std::time::Duration::from_millis(100);
        let before = fingerprint(UNIX_EPOCH - offset, 42);
        assert!(!before.is_empty());
        assert_ne!(before, fingerprint(UNIX_EPOCH + offset, 42));
    }

    #[test]
    fn different_stamps_mean_a_stale_service() {
        assert!(is_stale("1700000000", "1700000900"));
    }

    #[test]
    fn the_same_stamp_is_left_alone() {
        assert!(!is_stale("1700000000", "1700000000"));
    }

    #[test]
    fn silence_is_not_evidence() {
        assert!(!is_stale("", "1700000000"));
        assert!(!is_stale("1700000000", ""));
        assert!(!is_stale("", ""));
    }
}
