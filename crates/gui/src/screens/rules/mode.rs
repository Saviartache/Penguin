//! Маршрут для трафика без совпадений, справа от вкладок.

use penguin_config::schema::routing::TunnelMode;
use uikit::Element;
use uikit::widgets::{Select, terminal};

use crate::app::Screen;
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;

/// Выбор относится ко всему списку, поэтому в редакторе и проверке его нет.
pub fn view(state: &State) -> Option<Element<'_, Message>> {
    if state.screen != Screen::SplitTunnel
        || state.split_tunnel.editor.is_some()
        || state.split_tunnel.probe_open
        || state.servers.subscription_dialog_on(state.screen)
    {
        return None;
    }

    let route = Select::keyed(
        TunnelMode::ALL.map(|mode| (mode, crate::i18n::mode_label(mode))),
        Some(state.config.routing.mode),
        |mode| Message::SplitTunnel(SplitTunnelMessage::ModeSelected(mode)),
    );
    Some(terminal::selector(crate::i18n::s().global_mode, route))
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
