//! Расписание подписок и внеочередная проверка неработающего тоннеля.

use std::time::Instant;

use penguin_config::schema::SubscriptionSettings;
use penguin_core::id::ProfileId;
use penguin_core::state::TunnelState;
use uikit::Task;

use super::{App, Message, Refresh, State, now, update_with};

fn available(state: &State) -> bool {
    state.can_edit_subscription()
        && !state.connection.starting
        && state.connection.reload.is_none()
        && state.writing.is_none()
        && !state.servers.importing_conf
        && state.servers.editor.is_none()
}

fn connected(state: &State) -> Option<(&ProfileId, &str, &SubscriptionSettings)> {
    let TunnelState::Connected { profile, .. } = &state.connection.tunnel else {
        return None;
    };
    let id = state.config.profile(profile)?.subscription.as_deref()?;
    let policy = state.config.subscriptions.get(id)?;
    policy.auto_update.then_some((profile, id, policy))
}

pub(in crate::app::update) fn tick(app: &mut App) -> Task<Message> {
    let state = app.state();
    if !available(state) {
        return Task::none();
    }
    let schedule = &state.servers.sync;
    let now = now();
    let clock = Instant::now();
    if let Some((_, id, policy)) = connected(state)
        && let Some(refresh) = schedule.active_due(id, policy, now, clock)
    {
        return update_with(app, id.to_owned(), refresh);
    }
    let Some(id) = schedule.next(&state.config, now, clock) else {
        return Task::none();
    };
    super::update(app, id)
}

pub(in crate::app::update) fn stalled(app: &mut App, profile: &ProfileId) -> Task<Message> {
    let state = app.state();
    if available(state)
        && !state.connection.internet_offline
        && let Some((connected, id, _)) = connected(state)
        && connected == profile
        && state.servers.sync.can_recover(id, Instant::now())
    {
        return update_with(app, id.to_owned(), Refresh::Recovery { now: now() });
    }
    Task::none()
}
