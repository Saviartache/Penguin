//! Действия при первом снимке службы. Если обновление нужно, ждём его записи.

use penguin_core::state::TunnelState;
use uikit::Task;

use super::{App, Message, commands, connection, now, profiles, tick};

pub(in crate::app::update) fn startup(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    if state.servers.sync.started {
        return Task::none();
    }
    let sync = &mut state.servers.sync;
    sync.start(&state.config, now());
    if sync.connect.is_none() && state.config.app.autoconnect {
        sync.connect = state
            .config
            .active()
            .and_then(|profile| profile.subscription.as_ref())
            .filter(|id| sync.opening.contains(*id))
            .cloned();
    }
    if sync.connect.is_some() {
        state.connection.autoconnected = true;
    }
    if state.connection.tunnel.is_active() || state.connection.locks_profile() {
        sync.connect = None;
    }
    advance(app)
}

pub(super) fn advance(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    if !state.connection.online || state.connection.stopping {
        return Task::none();
    }
    let sync = &mut state.servers.sync;
    let mut launch = false;
    if !sync.ping.is_empty() {
        for profile in &state.config.profiles {
            if let Some(id) = &profile.subscription
                && sync.ping.contains(id)
                && !sync.opening.contains(id)
            {
                launch |= state.servers.probe.push(profile.id.to_string());
            }
        }
        sync.ping.retain(|id| sync.opening.contains(id));
    }
    let probe = if launch {
        profiles::probe_current(&state.servers.probe)
    } else {
        Task::none()
    };
    Task::batch([probe, connect_ready(app), tick(app)])
}

fn connect_ready(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    let sync = &mut state.servers.sync;
    let Some(id) = sync.connect.as_ref() else {
        return Task::none();
    };
    if sync.opening.contains(id) {
        return Task::none();
    }
    let group = sync.connect.take();
    if !matches!(state.connection.tunnel, TunnelState::Disconnected) {
        return Task::none();
    }
    if state
        .config
        .active()
        .is_some_and(|p| p.subscription == group)
    {
        return connection::connect(app);
    }
    let Some(profile) = state
        .config
        .profiles
        .iter()
        .find(|p| p.subscription == group)
    else {
        return Task::none();
    };
    let id = profile.id.clone();
    state.config.active_profile = Some(id.clone());
    if group
        .as_deref()
        .is_some_and(|id| id.starts_with("amnezia-"))
    {
        return Task::batch([commands::save(app), connection::connect(app)]);
    }
    state.connection.set_tunnel(TunnelState::Connecting {
        profile: id.clone(),
    });
    commands::save_profile(app, Some(id))
}
