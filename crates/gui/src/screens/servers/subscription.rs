//! Управление группой прямо в списке серверов.

use iced::widget::{button, container, scrollable, text};
use iced::{Alignment, Element, Length};
use uikit::layout::{Flex, Sizable, Size, gap};
use uikit::scrollbar;
use uikit::tokens::type_scale;
use uikit::widgets::Modal;
use uikit::widgets::modal::Tone;

use super::{groups, subscription_form};
use crate::app::message::{Message, ServersMessage as Action};
use crate::app::state::{State, SubscriptionEditor};
use crate::screens::table::{self, ROW_PADDING};
use crate::ui;

pub(super) fn header<'a>(state: &'a State, id: &str, count: usize) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let provider = if state
        .config
        .subscriptions
        .get(id)
        .is_some_and(|s| s.xray_json)
    {
        "VLESS | TCP | Reality | JSON"
    } else if id.starts_with("https-") {
        "VLESS | TCP | Reality"
    } else {
        "Amnezia"
    };
    let name = table::clip(groups::title(state, id), 24);
    let mut caption = format!("{name} · {provider} · {count}");
    let toggle = groups::can_collapse(state, id);
    if toggle {
        let sign = if groups::collapsed(state, id) {
            '+'
        } else {
            '-'
        };
        caption = format!("[{sign}] {caption}");
    }

    let mut title = button(table::glyphs(caption, state.palette.primary))
        .width(Length::Fill)
        .padding(ROW_PADDING)
        .style(uikit::button::ghost);
    if toggle {
        title = title.on_press(Message::Servers(Action::SubscriptionToggle(id.into())));
    }
    let mut line = Flex::row()
        .w(Size::FILL)
        .push(title)
        .gap(gap::NONE)
        .align(Alignment::Center);
    if !state.servers.subscription_busy && state.connection.online {
        for (label, action) in [
            (
                strings.subscription_refresh,
                Action::SubscriptionUpdate(id.into()),
            ),
            (strings.edit, Action::SubscriptionOpen(Some(id.into()))),
            (strings.remove, Action::SubscriptionConfirm(Some(id.into()))),
        ] {
            line = line.push_auto(table::action(label, 88.0, Message::Servers(action)));
        }
    }
    line.build()
}

pub(super) fn status(state: &State) -> Option<Element<'_, Message>> {
    let servers = &state.servers;
    if servers.subscription_busy {
        return Some(ui::muted(
            &state.palette,
            crate::i18n::s().subscription_busy,
            type_scale::BODY,
        ));
    }
    if let Some(reason) = &servers.subscription_error {
        return Some(
            text(reason)
                .size(type_scale::BODY)
                .color(state.palette.danger)
                .into(),
        );
    }
    servers
        .subscription_notice
        .as_ref()
        .map(|message| ui::muted(&state.palette, message, type_scale::BODY))
}

pub(super) fn editor<'a>(state: &'a State, draft: &'a SubscriptionEditor) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let new = draft.id.is_none();
    let title = if new {
        strings.subscription_add
    } else {
        strings.subscription_settings
    };
    let close = Message::Servers(Action::SubscriptionClose);
    let mut content = Flex::col().gap(gap::MD);
    if !state.servers.subscription_busy {
        let form = container(subscription_form::form(state, draft))
            .padding(scrollbar::safe(0.0))
            .width(Length::Fill);
        let scroll = scrollable(form)
            .direction(scrollbar::vertical())
            .style(scrollbar::style())
            .width(Length::Fill)
            .height(Length::Shrink);
        content = content.push_auto(container(scroll).max_height(350));
    }
    if !state.connection.online {
        content = content.push_auto(ui::muted(
            &state.palette,
            strings.daemon_offline,
            type_scale::BODY,
        ));
    } else if let Some(message) = status(state) {
        content = content.push_auto(message);
    }
    let mut modal = Modal::new(content.build()).title(title).max_width(740.0);
    if !state.servers.subscription_busy {
        if state.connection.online && (!new || !state.servers.subscription_key.trim().is_empty()) {
            modal = modal.action(strings.save, Message::Servers(Action::SubscriptionSubmit));
        }
        modal = modal.on_backdrop(close.clone());
    }
    modal
        .action(strings.cancel, close.clone())
        .on_close(close)
        .into()
}

pub(super) fn confirm<'a>(state: &'a State, id: &str) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let cancel = Message::Servers(Action::SubscriptionConfirm(None));
    let mut body = Flex::col()
        .push_auto(text(groups::title(state, id).to_owned()).size(type_scale::LEAD))
        .push_auto(ui::muted(
            &state.palette,
            strings.subscription_confirm,
            type_scale::BODY,
        ))
        .gap(gap::SM);
    if !state.connection.online {
        body = body.push_auto(ui::muted(
            &state.palette,
            strings.daemon_offline,
            type_scale::BODY,
        ));
    }
    let mut modal = Modal::new(body.build())
        .title(strings.remove)
        .tone(Tone::Danger);
    if state.connection.online && !state.servers.subscription_busy {
        modal = modal.action(
            strings.remove,
            Message::Servers(Action::SubscriptionRemove(id.into())),
        );
    }
    modal
        .action(strings.cancel, cancel.clone())
        .on_close(cancel.clone())
        .on_backdrop(cancel)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sources_render_in_the_same_editor() {
        let mut state = State::default();
        state.connection.online = true;
        for id in [None, Some("amnezia-1"), Some("https-2")] {
            state.servers.subscription_editor = Some(SubscriptionEditor {
                id: id.map(str::to_owned),
                settings: Default::default(),
            });
            let _ = super::super::view(&state);
        }
        state.servers.subscription_busy = true;
        let _ = super::super::view(&state);
        state.servers.subscription_busy = false;
        state.servers.subscription_error = Some("failed".into());
        assert!(status(&state).is_some());
        state.servers.confirm_subscription = Some("https-2".into());
        let _ = super::super::view(&state);
    }
}
