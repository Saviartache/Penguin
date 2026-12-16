//! Изменение настроек и удаление группы.

use penguin_ipc::schema::LogLevel;
use uikit::Task;

use super::{App, Change, Message, Refresh, commands, exists, failed, persist, start};
use crate::forms::subscription::{Draft, Source};

pub(in crate::app::update) fn open(app: &mut App, id: Option<String>) -> Task<Message> {
    let state = app.state_mut();
    if state.servers.subscription_locked() || id.as_ref().is_some_and(|id| !exists(state, id)) {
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
    servers.subscription_screen = state.screen;
    servers.subscription_editor = Some(Draft::new(id, settings));
    Task::none()
}

pub(in crate::app::update) fn close(app: &mut App) -> Task<Message> {
    let servers = &mut app.state_mut().servers;
    if servers.subscription_editor.take().is_some() {
        servers.sync.running = None;
        servers.subscription_busy = false;
    }
    Task::none()
}

pub(in crate::app::update) fn submit(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    if state.servers.subscription_busy || state.connection.stopping {
        return Task::none();
    }
    let Some(draft) = &mut state.servers.subscription_editor else {
        return Task::none();
    };
    if draft.submit_on_connect {
        return Task::none();
    }
    if draft.id.is_none() && draft.key().trim().is_empty() {
        state.connection.push_log(
            LogLevel::Error,
            crate::i18n::s().subscription_required.into(),
        );
        return Task::none();
    }
    let mut settings = draft.settings.clone();
    settings.title = settings.title.trim().to_owned();
    let https = draft.source() == Source::Https;
    if !https {
        settings.user_agent = None;
        settings.use_routing = false;
    }
    if !settings.use_routing {
        settings.routing = None;
    }
    if !settings.valid() {
        return failed(app, crate::i18n::s().subscription_invalid.into());
    }
    if !state.connection.online {
        draft.submit_on_connect = true;
        return super::super::service::retry(app);
    }
    let Some(id) = draft.id.clone() else {
        let key = draft.key().trim().to_owned();
        return start(app, None, key, settings, Refresh::Regular);
    };
    if !exists(state, &id) {
        return failed(app, crate::i18n::s().subscription_failed.into());
    }
    if !settings.allow_collapse {
        state.servers.collapsed.remove(&id);
    }
    if !settings.allow_collapse || !settings.use_routing {
        state.split_tunnel.collapsed.remove(&id);
    }
    let previous = state.config.subscriptions.get(&id);
    let enable_rules = settings.use_routing && !previous.is_some_and(|s| s.use_routing);
    let change_agent = https && settings.user_agent != previous.and_then(|s| s.user_agent);
    if enable_rules || change_agent {
        return start(app, Some(id), String::new(), settings, Refresh::Regular);
    }
    state.config.set_subscription(id, settings);
    let _ = close(app);
    commands::save(app)
}

/// Ждём снимок IPC. Ошибки подключения во время запуска службы промежуточные.
pub(in crate::app::update) fn service_result(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    let Some(draft) = &mut state.servers.subscription_editor else {
        return Task::none();
    };
    if state.connection.starting || !draft.submit_on_connect {
        return Task::none();
    }
    draft.submit_on_connect = false;
    if state.connection.online {
        return submit(app);
    }
    Task::none()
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
    state.servers.sync.pending = Some(Change::Remove(id));
    commands::save(app)
}
