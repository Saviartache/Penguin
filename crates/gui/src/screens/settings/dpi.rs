//! Настройки обхода DPI и совместимость с текущим подключением.

use iced::Element;
use penguin_core::dpi::{DpiStrategy, HttpCase};
use uikit::tokens::type_scale;
use uikit::widgets::Select;

use super::{section, switch};
use crate::app::message::{Message, SettingsMessage};
use crate::app::state::State;
use crate::forms::dpi::SplitPreset;
use crate::ui;

pub(super) fn view(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    let settings = &state.config.network.dpi;
    let mut rows = vec![switch(
        state,
        strings.dpi_enabled,
        settings.enabled,
        SettingsMessage::DpiEnabled,
    )];
    if settings.enabled {
        rows.push(switch(
            state,
            strings.dpi_direct_only,
            settings.direct_only,
            SettingsMessage::DpiDirectOnly,
        ));
        rows.push(strategy(settings.strategy));
        rows.push(split(&settings.split_pos));
        rows.push(ui::form_row(
            strings.dpi_delay,
            Select::new(0..=100, Some(settings.delay_ms), |ms| {
                Message::Settings(SettingsMessage::DpiDelay(ms))
            }),
        ));
        if settings.strategy == DpiStrategy::Disorder {
            rows.push(ui::form_row(
                strings.dpi_ttl,
                Select::new(1..=u8::MAX, Some(settings.ttl), |ttl| {
                    Message::Settings(SettingsMessage::DpiTtl(ttl))
                }),
            ));
        }
        rows.push(http_case(settings.http_case));
        rows.push(ui::muted(
            &state.palette,
            strings.dpi_http_warning,
            type_scale::MICRO,
        ));
    }
    rows.push(ui::muted(&state.palette, hint(state), type_scale::MICRO));
    section(state, strings.dpi, rows)
}

#[derive(Clone, Copy, PartialEq)]
struct Strategy(DpiStrategy);

impl std::fmt::Display for Strategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let labels = crate::i18n::s().dpi_strategies;
        f.write_str(match self.0 {
            DpiStrategy::Multisplit => labels[0],
            DpiStrategy::Disorder => labels[1],
            DpiStrategy::TlsRecord => labels[2],
        })
    }
}

fn strategy(current: DpiStrategy) -> Element<'static, Message> {
    use DpiStrategy::{Disorder, Multisplit, TlsRecord};
    let options = [Multisplit, Disorder, TlsRecord].map(Strategy);
    let select = Select::new(options, Some(Strategy(current)), |Strategy(value)| {
        Message::Settings(SettingsMessage::DpiStrategy(value))
    });
    ui::form_row(crate::i18n::s().dpi_strategy, select)
}

fn split(positions: &[String]) -> Element<'static, Message> {
    let strings = crate::i18n::s();
    let selected = SplitPreset::selected(positions);
    let select = Select::new(SplitPreset::ALL, selected, |preset| {
        Message::Settings(SettingsMessage::DpiSplit(preset))
    })
    .placeholder(strings.dpi_custom);
    ui::form_row(strings.dpi_split, select)
}

#[derive(Clone, Copy, PartialEq)]
struct Case(HttpCase);

impl std::fmt::Display for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let labels = crate::i18n::s().dpi_http_cases;
        f.write_str(match self.0 {
            HttpCase::Preserve => labels[0],
            HttpCase::Header => labels[1],
            HttpCase::Domain => labels[2],
            HttpCase::Both => labels[3],
        })
    }
}

fn http_case(current: HttpCase) -> Element<'static, Message> {
    use HttpCase::{Both, Domain, Header, Preserve};
    let options = [Preserve, Header, Domain, Both].map(Case);
    let select = Select::new(options, Some(Case(current)), |Case(value)| {
        Message::Settings(SettingsMessage::DpiHttpCase(value))
    });
    ui::form_row(crate::i18n::s().dpi_http_case, select)
}

fn hint(state: &State) -> &'static str {
    let strings = crate::i18n::s();
    let dpi = &state.config.network.dpi;
    let profile = match state.connection.tunnel.profile() {
        Some(id) => state.config.profile(id),
        None => state.config.active(),
    };
    match profile {
        None => strings.dpi_no_profile,
        Some(profile) if dpi.enabled && !profile.dpi_support().allows(dpi) => strings.dpi_paused,
        Some(_) => strings.dpi_hint,
    }
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::outbound::RawOutbound;
    use penguin_config::schema::profile::Profile;
    use penguin_core::state::TunnelState;
    use serde_json::json;

    use super::*;

    #[test]
    fn the_live_profile_takes_precedence_until_the_switch_completes() {
        let mut state = State::default();
        let strings = crate::i18n::s();
        assert_eq!(hint(&state), strings.dpi_no_profile);
        state.config.profiles = vec![
            Profile::new("local", "Local", RawOutbound::new("direct", json!({}))),
            Profile::new("vpn", "VPN", RawOutbound::new("wireguard", json!({}))),
        ];
        state.config.network.dpi.enabled = true;
        state.config.network.dpi.strategy = DpiStrategy::Disorder;
        assert_eq!(hint(&state), strings.dpi_hint);
        let _ = view(&state);
        state.connection.tunnel = TunnelState::Connected {
            profile: "vpn".into(),
            uptime_secs: 1,
        };
        assert_eq!(hint(&state), strings.dpi_paused);
        let _ = view(&state);
        state.connection.tunnel = TunnelState::Disconnected;
        assert_eq!(hint(&state), strings.dpi_hint);
        assert!(state.config.network.dpi.enabled);
    }
}
