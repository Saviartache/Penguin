//! Тема кита и её сохранение между запусками.
//!
//! Хранится в отдельном файле и читается до связи с демоном: окно открывается в
//! последней теме на этой машине, даже если демона нет.

use std::io::{ErrorKind, Read};
use std::path::PathBuf;

use uikit::ThemeType;

/// Читает сохранённую тему; любая неудача даёт умолчание, падать из-за темы нельзя.
pub fn load() -> ThemeType {
    let Some(path) = theme_path() else {
        return ThemeType::default();
    };
    let mut raw = String::new();
    if let Err(err) =
        std::fs::File::open(path).and_then(|file| file.take(64).read_to_string(&mut raw))
    {
        if err.kind() != ErrorKind::NotFound {
            tracing::warn!(kind = ?err.kind(), "тема окна не прочитана");
        }
        return ThemeType::default();
    }
    ThemeType::from_setting(&raw).unwrap_or_default()
}

/// Сохраняет тему.
pub fn save(theme: ThemeType) -> bool {
    let Some(path) = theme_path() else {
        return false;
    };

    match penguin_config::write_private(&path, theme.as_json().as_bytes()) {
        Ok(()) => {
            tracing::debug!("тема окна записана");
            true
        }
        Err(err) => {
            tracing::warn!(kind = ?err.kind(), "тема окна не записана");
            false
        }
    }
}

fn theme_path() -> Option<PathBuf> {
    match penguin_config::Paths::theme_file() {
        Ok(path) => Some(path),
        Err(_) => {
            tracing::warn!("каталог темы окна недоступен");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_name(name: &str) -> ThemeType {
        ThemeType::from_setting(name).unwrap_or_default()
    }

    #[test]
    fn every_theme_round_trips() {
        for &theme in ThemeType::ALL {
            let json = serde_json::to_string(&theme).expect("theme");
            assert_eq!(theme.as_json(), json);
            assert_eq!(from_name(json.trim_matches('"')), theme);
            assert_eq!(
                from_name(theme.as_json()),
                theme,
                "тема {theme:?} не восстановилась"
            );
        }
    }

    #[test]
    fn unknown_name_falls_back_to_default() {
        assert_eq!(from_name("радужная"), ThemeType::default());
        assert_eq!(from_name(""), ThemeType::default());
    }

    #[test]
    fn legacy_names_are_still_readable() {
        assert_eq!(from_name("dark"), ThemeType::Dark);
        assert_eq!(from_name("light-blue"), ThemeType::LightBlue);
        assert_eq!(from_name("light-purple"), ThemeType::LightPurple);
    }

    #[test]
    fn loading_never_panics() {
        let _ = load();
    }
}
