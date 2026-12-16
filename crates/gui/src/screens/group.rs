//! Общий заголовок группы в списках серверов и правил.

use uikit::Element;
use uikit::widgets::terminal::{grid, group};

use crate::app::State;
use crate::app::message::{Message, ServersMessage as Action};
use crate::app::subscription_list::SubscriptionList;

pub(super) fn title<'a>(state: &'a State, id: &'a str) -> &'a str {
    state
        .config
        .subscriptions
        .get(id)
        .map(|s| s.title.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(id)
}

pub(super) fn header<'a>(
    state: &'a State,
    list: SubscriptionList,
    id: &'a str,
    detail: &'a str,
    count: usize,
) -> Element<'a, Message> {
    let fold = list.fold(state, id).map(|collapsed| {
        let event = Message::Servers(Action::SubscriptionToggle(list, id.into()));
        (collapsed, event)
    });
    let mut line = group::heading(state.palette.primary, title(state, id), detail, count, fold);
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
            line = line.push(grid::command(label, Some(Message::Servers(event))));
        }
    }
    group::band(line)
}
