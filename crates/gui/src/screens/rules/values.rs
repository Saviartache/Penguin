//! Раздел адресов или портов в окне группы: поле и список значений.
//!
//! Поле делает два дела: пока его набирают, оно ищет по списку (в группе бывают
//! сотни доменов), а Enter добавляет набранное. Понятое раскладывается по
//! разделам само — порт, вписанный среди адресов, уходит в порты; непонятое
//! остаётся в поле, чтобы его поправили.

use uikit::layout::gap;
use uikit::widgets::{Button, Choice, ChoiceList, TextInput, form};
use uikit::{Element, Sizable};

use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;
use crate::forms::punycode::to_unicode;
use crate::forms::rule::{Draft, HostKind, Section, host_kind};

/// Собирает раздел; `height` — высота списка, общая с разделом приложений.
pub fn view<'a>(
    state: &'a State,
    draft: &'a Draft,
    section: Section,
    height: f32,
) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let entry = &state.split_tunnel.entry;

    let hint = match section {
        Section::Ports => strings.ports_hint,
        Section::Apps | Section::Hosts => strings.hosts_hint,
    };
    let input = TextInput::new(hint, entry)
        .on_input(|value| Message::SplitTunnel(SplitTunnelMessage::DraftEntryChanged(value)));
    let submit = (!entry.trim().is_empty()).then_some(Message::SplitTunnel(
        SplitTunnelMessage::DraftEntrySubmitted,
    ));
    let field = form::submit(input, Button::secondary(strings.add), submit);

    let values = draft.values(section);
    let reason = if values.is_empty() {
        strings.values_empty
    } else {
        strings.values_not_found
    };
    let rows = matching(values, entry).into_iter().map(|value| {
        let (shown, kind) = describe(value);
        let remove = SplitTunnelMessage::DraftValueRemoved(value.clone());
        Choice::removable(shown, kind, Message::SplitTunnel(remove))
    });
    ChoiceList::new(rows)
        .empty_message(reason)
        .spacing(gap::XS)
        .h(height)
        .filtered(field)
}

fn describe(value: &str) -> (String, Option<&'static str>) {
    // Пометка вида (`=`, `*…*`, `.`) — для ввода; в списке вид сказан словами,
    // а имя `xn--…` — кириллицей, как его вписали.
    let strings = crate::i18n::s();
    match host_kind(value) {
        Some((HostKind::Exact, name)) => (to_unicode(name), Some(strings.host_exact)),
        Some((HostKind::Keyword, word)) => (word.to_owned(), Some(strings.host_keyword)),
        Some((HostKind::Zone, zone)) => (format!(".{}", to_unicode(zone)), Some(strings.host_zone)),
        Some((HostKind::Country, code)) => (code.to_owned(), Some(strings.host_country)),
        Some((HostKind::Suffix, name)) => (to_unicode(name), None),
        _ => (value.to_owned(), None),
    }
}

/// Значения, в которых встречается набранное; пустое поле — все.
pub fn matching<'a>(values: &'a [String], entry: &str) -> Vec<&'a String> {
    let query = entry.trim().to_lowercase();
    values
        .iter()
        .filter(|value| query.is_empty() || value.to_lowercase().contains(&query))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_field_searches_the_list() {
        let values = vec![
            "google.com".to_owned(),
            "youtube.com".to_owned(),
            "10.0.0.0/8".to_owned(),
        ];
        assert_eq!(matching(&values, "").len(), 3);
        assert_eq!(matching(&values, " GOO "), [&values[0]]);
        assert!(matching(&values, "bing").is_empty());
    }

    #[test]
    fn renders_empty_full_and_filtered() {
        let mut state = State::default();
        let mut draft = Draft::default();
        let _ = view(&state, &draft, Section::Hosts, 140.0);

        draft.add("google.com 10.0.0.0/8 443");
        let _ = view(&state, &draft, Section::Hosts, 140.0);
        let _ = view(&state, &draft, Section::Ports, 140.0);

        state.split_tunnel.entry = "nothing".to_owned();
        let _ = view(&state, &draft, Section::Hosts, 140.0);
    }
}
