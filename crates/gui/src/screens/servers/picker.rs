//! Выбор протокола — первый шаг «Добавить сервер».
//!
//! Поля формы и есть протокол, поэтому сначала вопрос «чем подключаться».
//! Протоколов много, выбирают глазами: разделы по транспорту, в каждом — сетка.
//! WireGuard ведёт не в форму, а в окно выбора способа ([`super::wireguard`]).

use uikit::Element;
use uikit::layout::{Flex, Sizable, Size, gap};
use uikit::widgets::{Modal, controls as ui};

use crate::app::message::{Message, ServersMessage};
use crate::forms::protocol::{self, Group};

/// Ширина окна — как у формы, без прыжка размера.
const WIDTH: f32 = 620.0;

/// Высота прокручиваемой части: фиксированная, растянутое схлопнулось бы в ноль.
const HEIGHT: f32 = 380.0;

/// Колонок в разделе: самая длинная подпись ещё влезает.
const COLUMNS: usize = 3;

/// Собирает окно выбора протокола.
pub fn view() -> Element<'static, Message> {
    let list = Flex::col()
        .w(Size::FILL)
        .extend(protocol::GROUPS.iter().map(section))
        .gap(gap::MD)
        .build();

    // Ряда ответов нет: выбор и есть ответ.
    Modal::new(ui::scroll_box(list, HEIGHT))
        .title(crate::i18n::s().choose_protocol)
        .max_width(WIDTH)
        .on_dismiss(Message::Servers(ServersMessage::PickerClosed))
        .into()
}

fn section(group: &'static Group) -> Element<'static, Message> {
    let choices = group.protocols.iter().map(|spec| {
        let action = Message::Servers(ServersMessage::ProtocolChosen(spec.id));
        (spec.label, action)
    });
    ui::choice_grid((group.title)(crate::i18n::s()), COLUMNS, choices)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_every_protocol_in_the_catalog() {
        let _ = view();
        assert!(protocol::ALL.len() >= 4);
    }

    #[test]
    fn every_row_is_named() {
        for spec in protocol::ALL {
            assert!(!spec.label.trim().is_empty(), "`{}` без подписи", spec.id);
        }
    }

    #[test]
    fn the_list_fits_the_smallest_window() {
        const { assert!(HEIGHT < crate::app::EXPANDED.height) };
    }
}
