//! Общий заголовок группы в списках серверов и правил.

use iced::widget::{button, container};
use iced::{Alignment, Element, Length};
use uikit::layout::{Flex, Sizable, Size, gap};

use super::{ROW_PADDING, action, clip, glyphs};
use crate::app::State;
use crate::app::message::{Message, ServersMessage as Action};
use crate::app::subscription_list::SubscriptionList;

pub(in crate::screens) fn title<'a>(state: &'a State, id: &'a str) -> &'a str {
    state
        .config
        .subscriptions
        .get(id)
        .map(|s| s.title.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(id)
}

pub(in crate::screens) fn heading<'a>(
    state: &State,
    name: &str,
    count: usize,
    fold: Option<(bool, Message)>,
) -> Flex<'a, Message> {
    let (sign, event) = match fold {
        Some((true, event)) => ("[+] ", Some(event)),
        Some((false, event)) => ("[-] ", Some(event)),
        None => ("", None),
    };
    let caption = format!("{sign}{name} · {count}");
    let label = container(glyphs(caption, state.palette.primary))
        .width(Length::Fill)
        .clip(true);
    let title = button(label)
        .width(Length::Fill)
        .padding(ROW_PADDING)
        .style(uikit::button::ghost)
        .on_press_maybe(event);
    Flex::row()
        .w(Size::FILL)
        .push(title)
        .gap(gap::NONE)
        .align(Alignment::Center)
}

pub(in crate::screens) fn header<'a>(
    state: &'a State,
    list: SubscriptionList,
    id: &str,
    detail: &str,
    count: usize,
) -> Element<'a, Message> {
    let fold = list.fold(state, id).map(|collapsed| {
        let event = Message::Servers(Action::SubscriptionToggle(list, id.into()));
        (collapsed, event)
    });
    let name = format!("{} · {detail}", clip(title(state, id), 24));
    let mut line = heading(state, &name, count, fold);
    if state.can_edit_subscription() {
        let t = crate::i18n::s();
        for (label, event) in [
            (
                t.subscription_refresh,
                Action::SubscriptionUpdate(id.into()),
            ),
            (t.edit, Action::SubscriptionOpen(Some(id.into()))),
            (t.remove, Action::SubscriptionConfirm(Some(id.into()))),
        ] {
            line = line.push_auto(action(label, 88.0, Message::Servers(event)));
        }
    }
    line.build()
}
