//! Как добавить WireGuard: вручную, из файла `.conf` или подпиской Amnezia.
//!
//! Второй шаг после выбора «WireGuard» в [`super::picker`]. Ручной ввод ведёт в
//! обычную форму; `.conf` — единичный экспорт из Amnezia; подписка — ключ
//! `vpn://…`, по которому серверы тянутся со шлюза.

use iced::Element;
use uikit::layout::{Flex, Sizable, Size, gap, px};
use uikit::widgets::{ButtonVariant, Modal};

use crate::app::message::{Message, ServersMessage};
use crate::app::state::State;
use crate::screens::table::BUTTON_HEIGHT;
use crate::ui;

/// Ширина окна — как у формы и выбора протокола.
const WIDTH: f32 = 620.0;

/// Собирает окно выбора способа.
pub fn view(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    let busy = state.servers.subscription_busy;

    let manual = ui::button(ButtonVariant::Secondary, strings.wireguard_manual)
        .h(px(BUTTON_HEIGHT))
        .on_press(Message::Servers(ServersMessage::WireguardManual));

    let mut from_conf =
        ui::button(ButtonVariant::Secondary, strings.wireguard_from_conf).h(px(BUTTON_HEIGHT));
    if !busy {
        from_conf = from_conf.on_press(Message::Servers(ServersMessage::WireguardFromConf));
    }

    let mut subscription =
        ui::button(ButtonVariant::Secondary, strings.subscription).h(px(BUTTON_HEIGHT));
    if !busy {
        subscription =
            subscription.on_press(Message::Servers(ServersMessage::SubscriptionOpen(None)));
    }
    let body = Flex::row()
        .w(Size::FILL)
        .push(manual)
        .push(from_conf)
        .push(subscription)
        .gap(gap::SM)
        .build();

    Modal::new(body)
        .title(strings.wireguard_add)
        .max_width(WIDTH)
        .on_close(Message::Servers(ServersMessage::WireguardClosed))
        .on_backdrop(Message::Servers(ServersMessage::WireguardClosed))
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_method_chooser() {
        let mut state = State::default();
        state.servers.wireguard = true;
        let _ = view(&state);
    }
}
