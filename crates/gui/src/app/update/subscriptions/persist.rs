//! Последствия подтверждённой записи группы. Ключ удаляется только после профилей.

use std::collections::HashSet;

use iced::Task;
use penguin_config::RootConfig;
use penguin_config::schema::rule::RuleAction;

use super::{App, Change, LogLevel, Message, ServersMessage, State, actions, failed};
use crate::app::update::{release, service};

pub(super) fn applicable(state: &State, next: &RootConfig) -> bool {
    if state
        .connection
        .tunnel
        .profile()
        .is_some_and(|id| next.profile(id).is_none())
        || penguin_config::validate::validate(next).is_err()
    {
        return false;
    }
    // У службы могли остаться ссылки, уже снятые в несохранённом черновике.
    !state.dirty
        || state
            .saved
            .routing
            .rules
            .iter()
            .all(|rule| match &rule.action {
                RuleAction::Tunnel { profile: Some(id) } => {
                    next.profiles.iter().any(|p| p.id.as_str() == id)
                }
                _ => true,
            })
}

pub(in crate::app::update) fn saved(app: &mut App, ok: bool) -> Task<Message> {
    let state = app.state_mut();
    let servers = &mut state.servers;
    let Some(change) = servers.sync.pending.take() else {
        return Task::none();
    };
    servers.subscription_busy = false;
    if !ok {
        return Task::none();
    }
    let ids: HashSet<_> = state
        .config
        .profiles
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    servers
        .latencies
        .retain(|(id, _)| ids.contains(id.as_str()));
    if servers.probe.current().is_some_and(|id| !ids.contains(id)) {
        servers.probe.cancel();
    }
    match change {
        Change::Refresh { id, count } => {
            let message = format!("{}: {count}", crate::i18n::s().subscription_updated);
            state.connection.push_log(LogLevel::Info, message);
            let notify = state
                .config
                .subscriptions
                .get(&id)
                .is_some_and(|s| s.notify);
            let toast = if notify {
                Task::future(notify_updated()).discard()
            } else {
                Task::none()
            };
            Task::batch([toast, actions::advance(app)])
        }
        Change::Remove(id) => {
            servers.collapsed.remove(&id);
            state.split_tunnel.collapsed.remove(&id);
            servers.sync.attempted.remove(&id);
            servers.sync.opening.remove(&id);
            servers.sync.ping.remove(&id);
            servers.subscription_busy = true;
            servers.sync.forgetting = true;
            Task::perform(crate::subscription::forget(id), |result| {
                Message::Servers(ServersMessage::SubscriptionForgotten(result))
            })
        }
    }
}

pub(in crate::app::update) fn forgotten(
    app: &mut App,
    result: Result<(), String>,
) -> Task<Message> {
    let state = app.state_mut();
    state.servers.subscription_busy = false;
    state.servers.sync.forgetting = false;
    if let Err(reason) = result {
        return Task::batch([failed(app, reason), finish_if_stopping(app)]);
    }
    let message = crate::i18n::s().subscription_removed.to_owned();
    state.connection.push_log(LogLevel::Info, message);
    finish_if_stopping(app)
}

fn finish_if_stopping(app: &mut App) -> Task<Message> {
    if let Some(executable) = app.state_mut().updates.restart_after_save.take() {
        return release::restart_after_save(app, executable);
    }
    if app.state().connection.stopping {
        service::finish_close(app)
    } else {
        Task::none()
    }
}

async fn notify_updated() {
    let text = crate::i18n::s().subscription_notified;
    let result =
        tokio::task::spawn_blocking(move || penguin_platform::notify_subscription_updated(text))
            .await;
    if !matches!(result, Ok(Ok(()))) {
        tracing::warn!(
            stage = "notify",
            code = "unavailable",
            "системное уведомление недоступно"
        );
    }
}
