//! Добавление отдельного профиля WireGuard вручную или из файла `.conf`.

use uikit::Element;
use uikit::widget::Space;
use uikit::widgets::Modal;

use crate::app::message::{Message, ServersMessage};
use crate::app::state::State;

/// Ширина окна — как у формы и выбора протокола.
const WIDTH: f32 = 620.0;

/// Собирает окно выбора способа.
pub fn view(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    let mut modal = Modal::new(Space::new())
        .title(strings.wireguard_add)
        .max_width(WIDTH)
        .frame_action(
            strings.wireguard_manual,
            Message::Servers(ServersMessage::WireguardManual),
        )
        .on_close(Message::Servers(ServersMessage::WireguardClosed))
        .on_backdrop(Message::Servers(ServersMessage::WireguardClosed));
    if !state.servers.importing_conf {
        modal = modal.frame_action(
            strings.wireguard_from_conf,
            Message::Servers(ServersMessage::WireguardFromConf),
        );
    }
    modal.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_method_chooser() {
        let mut state = State::default();
        state.servers.wireguard = true;
        let _ = view(&state);
        state.servers.importing_conf = true;
        let _ = view(&state);
    }
}
