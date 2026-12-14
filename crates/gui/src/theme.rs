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
    from_name(raw.trim())
}

/// Сохраняет тему.
pub fn save(theme: ThemeType) -> bool {
    let Some(path) = theme_path() else {
        return false;
    };

    match penguin_config::write_private(&path, theme_json(theme).as_bytes()) {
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

/// Имена в общем файле соответствуют JSON-представлению `ThemeType` в UI-ките.
fn theme_json(theme: ThemeType) -> &'static str {
    match theme {
        ThemeType::LightBlue => "\"LightBlue\"",
        ThemeType::LightGreen => "\"LightGreen\"",
        ThemeType::LightOrange => "\"LightOrange\"",
        ThemeType::LightPurple => "\"LightPurple\"",
        ThemeType::Dark => "\"Dark\"",
    }
}

/// Тема по имени; незнакомое (файл новой версии) — умолчание.
fn from_name(name: &str) -> ThemeType {
    match name.trim_matches('"') {
        "LightBlue" | "light-blue" => ThemeType::LightBlue,
        "LightGreen" | "light-green" => ThemeType::LightGreen,
        "LightOrange" | "light-orange" => ThemeType::LightOrange,
        "LightPurple" | "light-purple" => ThemeType::LightPurple,
        "Dark" | "dark" => ThemeType::Dark,
        _ => ThemeType::default(),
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

    #[test]
    fn every_theme_round_trips() {
        for theme in ThemeType::all().iter().copied() {
            let json = serde_json::to_string(&theme).expect("theme");
            assert_eq!(theme_json(theme), json);
            assert_eq!(from_name(json.trim_matches('"')), theme);
            assert_eq!(
                from_name(theme_json(theme)),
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
