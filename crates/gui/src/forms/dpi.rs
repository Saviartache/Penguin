//! Наборы точек разреза в порядке переключения.

use super::step::Step;

// Пустой набор использует midsld. Сложные наборы показываем в той же записи,
// что и в настройках, без сборки строк при каждой перерисовке.
const PRESETS: [&str; 12] = [
    "",
    "1",
    "host+1",
    "1,midsld",
    "2",
    "1,sld,sld+3,endhost-1",
    "1,sld+1,midsld+1",
    "2,sld+2,midsld+2,endhost-3",
    "1,sld+2,midsld+2,endhost-3",
    "sld,sld+3,endhost-1",
    "1,midsld-1,endhost-1",
    "1,sld+2,midsld-1",
];

/// Первые четыре варианта имеют короткие названия на языке окна.
pub(crate) fn split_labels() -> [&'static str; PRESETS.len()] {
    let mut labels = PRESETS;
    let names = crate::i18n::s().dpi_positions;
    labels[..names.len()].copy_from_slice(&names);
    labels
}

/// Ручной набор из файла не подменяем умолчанием при показе.
pub(crate) fn split_index(positions: &[String]) -> Option<usize> {
    if positions == ["midsld"] {
        return Some(0);
    }
    PRESETS.iter().position(|preset| {
        preset
            .split_terminator(',')
            .eq(positions.iter().map(String::as_str))
    })
}

/// Переключает набор в указанном направлении.
pub(crate) fn cycle_split(positions: &[String], step: Step) -> Vec<String> {
    let index = step.index(split_index(positions), PRESETS.len());
    PRESETS[index]
        .split_terminator(',')
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_round_trips_and_fits_the_row() {
        let mut names = std::collections::HashSet::new();
        let mut settings = penguin_core::dpi::DpiSettings::default();
        for (index, label) in split_labels().into_iter().enumerate() {
            settings.validate().expect("корректный набор");
            assert_eq!(split_index(&settings.split_pos), Some(index));
            assert!(label.chars().count() <= 26);
            assert!(names.insert(label));
            let next = cycle_split(&settings.split_pos, Step::Next);
            assert_eq!(cycle_split(&next, Step::Previous), settings.split_pos);
            settings.split_pos = next;
        }
        assert!(settings.split_pos.is_empty());
        assert_eq!(split_index(&["midsld".into()]), Some(0));
        assert_eq!(split_index(&["endhost-2".into()]), None);
        assert_eq!(cycle_split(&["midsld".into()], Step::Next), ["1"]);
        assert_eq!(
            cycle_split(&["endhost-2".into()], Step::Previous),
            cycle_split(&[], Step::Previous)
        );
    }
}
