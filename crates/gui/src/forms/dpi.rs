//! Наборы точек разреза для первой посылки.

use std::fmt;

/// Проверенные наборы из меню. Пустой список использует `midsld`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitPreset(&'static [&'static str]);

impl SplitPreset {
    /// Простые настройки и комбинации из профилей Flowseal.
    pub const ALL: [Self; 12] = [
        Self(&[]),
        Self(&["1"]),
        Self(&["host+1"]),
        Self(&["1", "midsld"]),
        Self(&["2"]),
        Self(&["1", "sld", "sld+3", "endhost-1"]),
        Self(&["1", "sld+1", "midsld+1"]),
        Self(&["2", "sld+2", "midsld+2", "endhost-3"]),
        Self(&["1", "sld+2", "midsld+2", "endhost-3"]),
        Self(&["sld", "sld+3", "endhost-1"]),
        Self(&["1", "midsld-1", "endhost-1"]),
        Self(&["1", "sld+2", "midsld-1"]),
    ];

    /// Ручной набор из файла не подменяем умолчанием при показе.
    pub fn selected(positions: &[String]) -> Option<Self> {
        if positions == ["midsld"] {
            return Some(Self::ALL[0]);
        }
        Self::ALL.into_iter().find(|preset| positions == preset.0)
    }

    /// Точки в формате настроек.
    pub fn positions(self) -> Vec<String> {
        self.0.iter().map(|s| (*s).to_owned()).collect()
    }
}

impl fmt::Display for SplitPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels = crate::i18n::s().dpi_positions;
        match self.0 {
            [] => f.write_str(labels[0]),
            ["1"] => f.write_str(labels[1]),
            ["host+1"] => f.write_str(labels[2]),
            ["1", "midsld"] => f.write_str(labels[3]),
            positions => f.write_str(&positions.join(", ")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_round_trips_and_fits_the_menu() {
        let mut names = std::collections::HashSet::new();
        for preset in SplitPreset::ALL {
            let settings = penguin_core::dpi::DpiSettings {
                enabled: true,
                split_pos: preset.positions(),
                ..Default::default()
            };
            settings.validate().expect("корректный набор");
            assert_eq!(SplitPreset::selected(&settings.split_pos), Some(preset));
            let label = preset.to_string();
            assert!(label.chars().count() <= 38);
            assert!(names.insert(label));
        }
        assert_eq!(
            SplitPreset::selected(&["midsld".into()]),
            Some(SplitPreset::ALL[0])
        );
        assert_eq!(SplitPreset::selected(&["endhost-2".into()]), None);
    }
}
