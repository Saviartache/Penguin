//! Настройки и подтверждение удаления подписки из обеих таблиц.

use iced::widget::{container, scrollable, text};
use iced::{Element, Length};
use uikit::layout::{Flex, gap};
use uikit::scrollbar;
use uikit::tokens::type_scale;
use uikit::widgets::Modal;
use uikit::widgets::modal::Tone;

use super::subscription_form;
use crate::app::message::{Message, ServersMessage as Action};
use crate::app::state::State;
use crate::forms::subscription::Draft;
use crate::screens::table::group;
use crate::ui;

pub(in crate::screens) fn dialog(state: &State) -> Option<Element<'_, Message>> {
    if !state.servers.subscription_dialog_on(state.screen) {
        return None;
    }
    if let Some(id) = &state.servers.confirm_subscription {
        return Some(confirm(state, id));
    }
    state
        .servers
        .subscription_editor
        .as_ref()
        .map(|draft| editor(state, draft))
}

fn editor<'a>(state: &'a State, draft: &'a Draft) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let new = draft.id.is_none();
    let title = if new {
        strings.subscription_add
    } else {
        strings.subscription_settings
    };
    let close = Message::Servers(Action::SubscriptionClose);
    if state.servers.subscription_busy || draft.submit_on_connect {
        return Modal::new(subscription_form::source(draft, true))
            .title(title)
            .max_width(740.0)
            .frame_action(strings.cancel, close.clone())
            .on_close(close)
            .into();
    }
    let form = container(subscription_form::form(state, draft))
        .padding(scrollbar::safe(0.0))
        .width(Length::Fill);
    let scroll = scrollable(form)
        .direction(scrollbar::vertical())
        .style(scrollbar::style())
        .width(Length::Fill)
        .height(Length::Shrink);
    Modal::new(container(scroll).max_height(350))
        .title(title)
        .max_width(740.0)
        .on_close(close.clone())
        .on_enter(Message::Servers(Action::SubscriptionSubmit))
        .on_backdrop(close)
        .into()
}

fn confirm<'a>(state: &'a State, id: &str) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let cancel = Message::Servers(Action::SubscriptionConfirm(None));
    let body = Flex::col()
        .push_auto(text(group::title(state, id).to_owned()).size(type_scale::LEAD))
        .push_auto(ui::muted(
            &state.palette,
            strings.subscription_confirm,
            type_scale::BODY,
        ))
        .gap(gap::SM);
    let mut modal = Modal::new(body.build())
        .title(strings.remove)
        .tone(Tone::Danger);
    if state.connection.online && !state.servers.subscription_busy {
        modal = modal.on_enter(Message::Servers(Action::SubscriptionRemove(id.into())));
    }
    modal.on_close(cancel.clone()).on_backdrop(cancel).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sources_render_in_the_same_editor() {
        let mut state = State::default();
        state.connection.online = true;
        for id in [None, Some("amnezia-1"), Some("https-2")] {
            state.servers.subscription_editor =
                Some(Draft::new(id.map(str::to_owned), Default::default()));
            for busy in [false, true] {
                state.servers.subscription_busy = busy;
                let _ = super::super::view(&state);
            }
        }
        state.servers.subscription_busy = false;
        state.servers.confirm_subscription = Some("https-2".into());
        let _ = super::super::view(&state);
    }
}
