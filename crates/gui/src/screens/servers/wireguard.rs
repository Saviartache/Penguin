//! Как добавить WireGuard: вручную, из файла `.conf` или подпиской Amnezia.
//!
//! Второй шаг после выбора «WireGuard» в [`super::picker`]. Ручной ввод ведёт в
//! обычную форму; `.conf` — единичный экспорт из Amnezia; подписка — ключ
//! `vpn://…`, по которому серверы тянутся со шлюза.

use iced::Element;
use iced::widget::Space;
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
    if !state.servers.subscription_busy {
        modal = modal
            .frame_action(
                strings.wireguard_from_conf,
                Message::Servers(ServersMessage::WireguardFromConf),
            )
            .frame_action(
                strings.subscription,
                Message::Servers(ServersMessage::SubscriptionOpen(None)),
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
        state.servers.subscription_busy = true;
        let _ = view(&state);
    }
}
