//! Одна загрузка за раз. Результат применяется только к существующей группе.

mod actions;
mod automatic;
mod editor;
mod identity;
mod persist;
#[cfg(test)]
mod tests;

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use penguin_config::schema::{SubscriptionBatch, SubscriptionSettings};
use penguin_ipc::schema::LogLevel;
use uikit::Task;

use super::{commands, connection, profiles};
use crate::app::message::{Message, ServersMessage};
use crate::app::schedule::{Change, Refresh};
use crate::app::{App, State};

pub(super) use actions::startup;
pub(super) use automatic::{stalled, tick};
pub(super) use editor::{close, open, remove, service_result, submit};
pub(super) use persist::{forgotten, saved};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn exists(state: &State, id: &str) -> bool {
    state.config.subscriptions.contains_key(id)
        || state
            .config
            .profiles
            .iter()
            .any(|p| p.subscription.as_deref() == Some(id))
}

pub(super) fn update(app: &mut App, id: String) -> Task<Message> {
    update_with(app, id, Refresh::Regular)
}

fn update_with(app: &mut App, id: String, refresh: Refresh) -> Task<Message> {
    let state = app.state();
    if !exists(state, &id) {
        return Task::none();
    }
    let settings = state
        .config
        .subscriptions
        .get(&id)
        .cloned()
        .unwrap_or_default();
    start(app, Some(id), String::new(), settings, refresh)
}

fn start(
    app: &mut App,
    id: Option<String>,
    key: String,
    settings: SubscriptionSettings,
    refresh: Refresh,
) -> Task<Message> {
    if app.state().servers.subscription_busy || !commands::can_save(app) {
        return Task::none();
    }
    let state = app.state_mut();
    let servers = &mut state.servers;
    servers.subscription_busy = true;
    let sync = &mut servers.sync;
    if let Some(id) = &id {
        sync.begin(id, refresh, Instant::now());
    }
    let recovery = matches!(refresh, Refresh::Recovery { .. })
        && id.as_deref().is_some_and(|id| id.starts_with("https-"));
    sync.target = id.clone();
    sync.serial = sync.serial.wrapping_add(1);
    let serial = sync.serial;
    let (task, handle) = Task::perform(
        crate::subscription::refresh(id, key, settings, &state.config.dns, recovery),
        move |result| Message::Servers(ServersMessage::SubscriptionRefreshed(serial, result)),
    )
    .abortable();
    sync.running = Some(handle.abort_on_drop());
    task
}

pub(super) fn refreshed(
    app: &mut App,
    serial: u64,
    result: Result<Box<SubscriptionBatch>, String>,
) -> Task<Message> {
    let state = app.state_mut();
    let sync = &mut state.servers.sync;
    if serial != sync.serial || sync.running.take().is_none() {
        return Task::none();
    }
    let target = sync.target.take();
    if let Some(id) = &target {
        sync.finished(id, Instant::now());
    }
    let strings = crate::i18n::s();
    let mut batch = match result {
        Err(reason) => return failed(app, format!("{}: {reason}", strings.subscription_failed)),
        Ok(batch) => *batch,
    };
    if !state.connection.online
        || target
            .as_ref()
            .is_some_and(|id| id != &batch.id || !exists(state, id))
        || batch.profiles.is_empty()
        || batch
            .profiles
            .iter()
            .any(|p| p.subscription.as_ref() != Some(&batch.id))
    {
        return failed(app, strings.subscription_failed.into());
    }
    let count = batch.profiles.len();
    identity::retain_tunnel_profile(state, &mut batch);
    let mut next = state.config.clone();
    next.merge_subscription(batch.profiles, batch.partial);
    next.refresh_subscription_settings(batch.id.clone(), batch.settings);
    if !persist::applicable(state, &next) {
        return failed(app, strings.subscription_in_use.into());
    }
    let rotated = state
        .connection
        .tunnel
        .profile()
        .and_then(|id| state.config.profile(id).zip(next.profile(id)))
        .is_some_and(|(old, new)| {
            old.subscription.as_ref() == Some(&batch.id) && old.outbound != new.outbound
        });
    state.servers.subscription_editor = None;
    state.servers.sync.pending = Some(Change::Refresh {
        id: batch.id,
        count,
        rotated,
    });
    state.config = next;
    commands::save(app)
}

fn failed(app: &mut App, reason: String) -> Task<Message> {
    let state = app.state_mut();
    state.servers.subscription_busy = false;
    state.connection.push_log(LogLevel::Error, reason);
    actions::advance(app)
}
