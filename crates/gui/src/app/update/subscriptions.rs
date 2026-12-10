//! Одна загрузка за раз. Результат применяется только к существующей группе.

mod actions;
mod editor;
mod persist;
#[cfg(test)]
mod tests;

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use iced::Task;
use penguin_config::schema::{SubscriptionBatch, SubscriptionSettings};
use penguin_ipc::schema::LogLevel;

use super::{commands, connection, profiles};
use crate::app::message::{Message, ServersMessage};
use crate::app::schedule::Change;
use crate::app::{App, State};

pub(super) use actions::startup;
pub(super) use editor::{close, open, remove, service_result, submit};
pub(super) use persist::{forgotten, saved};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn tick(app: &mut App) -> Task<Message> {
    let state = app.state();
    let servers = &state.servers;
    if !state.connection.online
        || state.connection.stopping
        || state.connection.reload.is_some()
        || state.writing.is_some()
        || servers.subscription_locked()
        || servers.importing_conf
        || servers.editor.is_some()
    {
        return Task::none();
    }
    let Some(id) = servers.sync.next(&state.config, now(), Instant::now()) else {
        return Task::none();
    };
    update(app, id)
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
    start(app, Some(id), String::new(), settings)
}

fn start(
    app: &mut App,
    id: Option<String>,
    key: String,
    settings: SubscriptionSettings,
) -> Task<Message> {
    if app.state().servers.subscription_busy || !commands::can_save(app) {
        return Task::none();
    }
    let state = app.state_mut();
    let servers = &mut state.servers;
    servers.subscription_busy = true;
    let sync = &mut servers.sync;
    if let Some(id) = &id {
        sync.attempted.insert(id.clone(), Instant::now());
    }
    sync.target = id.clone();
    sync.serial = sync.serial.wrapping_add(1);
    let serial = sync.serial;
    let (task, handle) = Task::perform(
        crate::subscription::refresh(id, key, settings, &state.config.dns),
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
        sync.opening.remove(id);
        sync.attempted.insert(id.clone(), Instant::now());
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
    retain_tunnel_profile(state, &mut batch);
    let mut next = state.config.clone();
    next.merge_subscription(batch.profiles, batch.partial);
    next.refresh_subscription_settings(batch.id.clone(), batch.settings);
    if !persist::applicable(state, &next) {
        return failed(app, strings.subscription_in_use.into());
    }
    state.servers.subscription_editor = None;
    state.servers.sync.pending = Some(Change::Refresh {
        id: batch.id,
        count,
    });
    state.config = next;
    commands::save(app)
}

// Если поставщик убрал работающий сервер, он выпадет из группы при первой
// полной синхронизации после отключения. Остальные серверы обновляем сразу.
fn retain_tunnel_profile(state: &State, batch: &mut SubscriptionBatch) {
    if !batch.partial
        && let Some(id) = state.connection.tunnel.profile()
        && let Some(profile) = state.config.profile(id)
        && profile.subscription.as_ref() == Some(&batch.id)
        && !batch.profiles.iter().any(|p| p.id == *id)
    {
        batch.profiles.push(profile.clone());
    }
}

fn failed(app: &mut App, reason: String) -> Task<Message> {
    let state = app.state_mut();
    state.servers.subscription_busy = false;
    state.connection.push_log(LogLevel::Error, reason);
    actions::advance(app)
}
