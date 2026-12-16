//! Маршрут для трафика без совпадений, справа от вкладок.

use penguin_config::schema::routing::TunnelMode;
use uikit::layout::gap;
use uikit::tokens::ink;
use uikit::widget::{container, row, text};
use uikit::widgets::Select;
use uikit::widgets::terminal::{BUTTON_HEIGHT, GLYPH};
use uikit::{Alignment, Element, Length};

use crate::app::Screen;
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;

#[derive(Clone, Copy, PartialEq)]
struct Route(TunnelMode);

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(crate::i18n::mode_label(self.0))
    }
}

/// Выбор относится ко всему списку, поэтому в редакторе и проверке его нет.
pub fn view(state: &State) -> Option<Element<'_, Message>> {
    if state.screen != Screen::SplitTunnel
        || state.split_tunnel.editor.is_some()
        || state.split_tunnel.probe_open
        || state.servers.subscription_dialog_on(state.screen)
    {
        return None;
    }

    let label = text(crate::i18n::s().global_mode)
        .size(GLYPH)
        .color(ink::level(&state.palette, ink::SECONDARY));
    let route = Select::new(
        TunnelMode::ALL.map(Route),
        Some(Route(state.config.routing.mode)),
        |Route(mode)| Message::SplitTunnel(SplitTunnelMessage::ModeSelected(mode)),
    )
    .width(Length::Shrink)
    .height(BUTTON_HEIGHT)
    .menu_gap(gap::XS)
    .text_size(GLYPH);

    Some(
        row![container(label).align_right(Length::Fill), route]
            .spacing(gap::SM)
            .align_y(Alignment::Center)
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forms::rule::Draft;

    #[test]
    fn only_the_rules_list_has_a_route_selector() {
        let mut state = State::default();
        for screen in Screen::ALL {
            state.screen = screen;
            assert_eq!(view(&state).is_some(), screen == Screen::SplitTunnel);
        }

        state.screen = Screen::SplitTunnel;
        state.split_tunnel.probe_open = true;
        assert!(view(&state).is_none());
        state.split_tunnel.probe_open = false;
        state.split_tunnel.editor = Some(Draft::default());
        assert!(view(&state).is_none());
    }

    #[test]
    fn renders_in_every_mode() {
        let mut state = State {
            screen: Screen::SplitTunnel,
            ..State::default()
        };
        for mode in TunnelMode::ALL {
            state.config.routing.mode = mode;
            assert!(view(&state).is_some());
        }
    }
}
