//! Изменение настроек и удаление группы.

use iced::Task;

use super::{App, Change, Message, commands, exists, failed, persist, start};
use crate::app::state::SubscriptionEditor;

pub(in crate::app::update) fn open(app: &mut App, id: Option<String>) -> Task<Message> {
    let state = app.state_mut();
    if state.servers.subscription_busy || id.as_ref().is_some_and(|id| !exists(state, id)) {
        return Task::none();
    }
    let settings = id
        .as_ref()
        .and_then(|id| state.config.subscriptions.get(id))
        .cloned()
        .unwrap_or_default();
    let servers = &mut state.servers;
    servers.picker = false;
    servers.wireguard = false;
    servers.subscription_error = None;
    servers.subscription_notice = None;
    servers.subscription_key.clear();
    servers.subscription_editor = Some(SubscriptionEditor { id, settings });
    Task::none()
}

pub(in crate::app::update) fn close(app: &mut App) -> Task<Message> {
    let servers = &mut app.state_mut().servers;
    if servers.subscription_editor.take().is_some() {
        servers.sync.running = None;
        servers.subscription_busy = false;
        servers.subscription_key.clear();
        servers.subscription_error = None;
    }
    Task::none()
}

pub(in crate::app::update) fn submit(app: &mut App) -> Task<Message> {
    if app.state().servers.subscription_busy || !commands::can_save(app) {
        return Task::none();
    }
    let state = app.state_mut();
    let Some(draft) = &state.servers.subscription_editor else {
        return Task::none();
    };
    let mut settings = draft.settings.clone();
    settings.title = settings.title.trim().to_owned();
    if !settings.valid() {
        return failed(app, crate::i18n::s().subscription_invalid.into());
    }
    let Some(id) = draft.id.clone() else {
        let key = state.servers.subscription_key.trim().to_owned();
        return start(app, None, key, settings);
    };
    if !exists(state, &id) {
        return failed(app, crate::i18n::s().subscription_failed.into());
    }
    if !settings.allow_collapse {
        state.servers.collapsed.remove(&id);
    }
    state.config.set_subscription(id, settings);
    let _ = close(app);
    commands::save(app)
}

pub(in crate::app::update) fn remove(app: &mut App, id: String) -> Task<Message> {
    if app.state().servers.subscription_busy || !commands::can_save(app) {
        return Task::none();
    }
    let state = app.state_mut();
    if state.servers.confirm_subscription.take().as_ref() != Some(&id) || !exists(state, &id) {
        return Task::none();
    }
    let mut next = state.config.clone();
    next.remove_subscription(&id);
    if !persist::applicable(state, &next) {
        return failed(app, crate::i18n::s().subscription_in_use.into());
    }
    state.config = next;
    state.servers.subscription_busy = true;
    state.servers.subscription_error = None;
    state.servers.sync.pending = Some(Change::Remove(id));
    commands::save(app)
}
