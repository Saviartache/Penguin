//! Обход DPI — те же строки-переключатели, что у языка и DNS.

use iced::Element;
use penguin_core::dpi::{DpiStrategy, HttpCase};

use super::{choice, section, switch};
use crate::app::message::{Message, SettingsMessage};
use crate::app::state::State;
use crate::forms::dpi::{split_index, split_labels};

pub(super) fn view(state: &State) -> Element<'_, Message> {
    section(state, crate::i18n::s().dpi, rows(state))
}

fn rows(state: &State) -> Vec<Element<'_, Message>> {
    let strings = crate::i18n::s();
    let dpi = &state.config.network.dpi;
    let mut rows = vec![switch(
        state,
        strings.dpi_enabled,
        dpi.enabled,
        SettingsMessage::DpiEnabled,
    )];
    if !dpi.enabled {
        return rows;
    }

    let labels = split_labels();
    let split = split_index(&dpi.split_pos).map_or(strings.dpi_custom, |i| labels[i]);
    rows.push(switch(
        state,
        strings.dpi_direct_only,
        dpi.direct_only,
        SettingsMessage::DpiDirectOnly,
    ));
    rows.push(choice(
        state,
        strings.dpi_strategy,
        strategy_label(dpi.strategy),
        &strings.dpi_strategies,
        SettingsMessage::NextDpiStrategy,
    ));
    rows.push(choice(
        state,
        strings.dpi_split,
        split,
        &labels,
        SettingsMessage::NextDpiSplit,
    ));
    rows.push(choice(
        state,
        strings.dpi_delay,
        &dpi.delay_ms.to_string(),
        &["0", "100"],
        SettingsMessage::NextDpiDelay,
    ));
    if dpi.strategy == DpiStrategy::Disorder {
        rows.push(choice(
            state,
            strings.dpi_ttl,
            &dpi.ttl.to_string(),
            &["1", "255"],
            SettingsMessage::NextDpiTtl,
        ));
    }
    rows.push(choice(
        state,
        strings.dpi_http_case,
        case_label(dpi.http_case),
        &strings.dpi_http_cases,
        SettingsMessage::NextDpiHttpCase,
    ));
    rows
}

fn strategy_label(strategy: DpiStrategy) -> &'static str {
    let labels = crate::i18n::s().dpi_strategies;
    match strategy {
        DpiStrategy::Multisplit => labels[0],
        DpiStrategy::Disorder => labels[1],
        DpiStrategy::TlsRecord => labels[2],
    }
}

fn case_label(case: HttpCase) -> &'static str {
    let labels = crate::i18n::s().dpi_http_cases;
    match case {
        HttpCase::Preserve => labels[0],
        HttpCase::Header => labels[1],
        HttpCase::Domain => labels[2],
        HttpCase::Both => labels[3],
    }
}

#[cfg(test)]
mod tests {
    use iced::Length;
    use penguin_core::state::TunnelState;

    use super::*;

    #[test]
    fn only_full_width_controls_are_shown_and_only_disorder_has_ttl() {
        let mut state = State::default();
        assert_eq!(rows(&state).len(), 1);
        state.config.network.dpi.enabled = true;
        state.config.network.dpi.split_pos = vec!["sni+2".into()];
        for (strategy, count) in [
            (DpiStrategy::Multisplit, 6),
            (DpiStrategy::Disorder, 7),
            (DpiStrategy::TlsRecord, 6),
        ] {
            state.config.network.dpi.strategy = strategy;
            let controls = rows(&state);
            assert_eq!(controls.len(), count);
            for control in controls {
                assert_eq!(control.as_widget().size().width, Length::Fill);
            }
        }
        state.connection.tunnel = TunnelState::Connected {
            profile: "vpn".into(),
            uptime_secs: 1,
        };
        assert_eq!(rows(&state).len(), 6);
        assert_eq!(state.config.network.dpi.split_pos, ["sni+2"]);
    }
}
