//! Модальное окно обновления: найденная версия и установка по Enter.
//!
//! Узкое, чтобы помещаться и в компактное окно: показывается поверх любого вида.

use uikit::Element;
use uikit::tokens::type_scale;
use uikit::widget::text;
use uikit::widgets::Modal;

use crate::app::message::{Message, UpdateMessage};
use crate::app::state::{State, UpdateStatus};
use crate::screens::settings::version_line;

/// Ширина окна — по компактному виду.
const WIDTH: f32 = 320.0;

/// Предлагает установку только пока доступна новая версия.
pub fn view(state: &State) -> Option<Element<'_, Message>> {
    let status = &state.updates.status;
    if !state.updates.dialog || !matches!(status, UpdateStatus::Available(_)) {
        return None;
    }
    let content = text(version_line(status)).size(type_scale::BODY);

    let modal = Modal::new(content)
        .title(crate::i18n::s().update_title)
        .max_width(WIDTH)
        .on_enter(Message::Update(UpdateMessage::Install))
        .on_close(Message::Update(UpdateMessage::Dismissed))
        .on_backdrop(Message::Update(UpdateMessage::Dismissed));

    Some(modal.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dialog_is_only_for_an_open_offer() {
        let mut state = State::default();
        state.updates.status = UpdateStatus::Available(penguin_update::Available {
            version: "9.9.9".into(),
            page_url: String::new(),
            archive_name: String::new(),
            archive_url: String::new(),
            sums_url: String::new(),
        });
        assert!(view(&state).is_none());
        state.updates.dialog = true;
        assert!(view(&state).is_some());
        for status in [
            UpdateStatus::Idle,
            UpdateStatus::Checking,
            UpdateStatus::Installing,
            UpdateStatus::Restarting,
        ] {
            state.updates.status = status;
            assert!(view(&state).is_none());
        }
    }
}
