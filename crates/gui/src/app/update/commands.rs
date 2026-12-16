//! Запросы к службе и сохранение настроек.

use penguin_core::id::ProfileId;
use penguin_ipc::schema::{Request, Response};
use uikit::Task;

use super::{profiles, rules};
use crate::app::message::{IpcMessage, Message};
use crate::app::state::PendingSave;
use crate::app::{App, State};

/// Сохраняет профиль и настройки без неподтверждённых правил.
pub fn save(app: &mut App) -> Task<Message> {
    save_profile(app, None)
}

/// До первого снимка локальные значения по умолчанию нельзя писать поверх настроек службы.
pub(super) fn can_save(app: &mut App) -> bool {
    let connection = &mut app.state_mut().connection;
    if connection.online {
        return true;
    }
    tracing::warn!(
        starting = connection.starting,
        "запись без связи со службой отклонена"
    );
    connection.push_log(
        penguin_ipc::schema::LogLevel::Error,
        crate::i18n::s().daemon_offline.to_owned(),
    );
    false
}

/// При смене профиля подключение должно дождаться успешной записи.
pub(super) fn save_profile(app: &mut App, connect: Option<ProfileId>) -> Task<Message> {
    if !can_save(app) {
        return Task::none();
    }
    let state = app.state_mut();
    let routing = std::mem::take(&mut state.saved.routing);
    state.saved = state.config.clone();
    state.saved.routing = routing;
    Task::batch([
        enqueue(state, connect, false),
        profiles::locate_countries(app),
        profiles::send_i2pd(app),
    ])
}

fn enqueue(state: &mut State, connect: Option<ProfileId>, rules: bool) -> Task<Message> {
    if let Some(pending) = &mut state.writing {
        pending.again = true;
        pending.rules |= rules;
        if connect.is_some() {
            pending.connect = connect;
        }
        tracing::debug!("изменения объединены со следующей записью");
        return Task::none();
    }
    state.writing = Some(PendingSave {
        connect,
        rules,
        again: false,
    });
    write(state)
}

fn write(state: &State) -> Task<Message> {
    let request = Request::SetConfig {
        config: Box::new(state.saved.clone()),
    };
    Task::perform(crate::ipc::client::send_or_error(request), |result| {
        Message::Ipc(IpcMessage::Saved(match result {
            Response::Ok => Ok(()),
            Response::Error { message, .. } => Err(message),
            _ => Err("служба не подтвердила запись настроек".to_owned()),
        }))
    })
}

pub(super) fn saved(app: &mut App, result: Result<(), String>) -> Task<Message> {
    let state = app.state_mut();
    let Some(mut pending) = state.writing.take() else {
        return Task::none();
    };
    if let Err(reason) = &result {
        tracing::error!(queued = pending.again, "настройки не сохранены");
        state
            .connection
            .push_log(penguin_ipc::schema::LogLevel::Error, reason.clone());
    }
    if pending.again {
        pending.again = false;
        state.writing = Some(pending);
        return write(state);
    }
    let subscription = super::subscriptions::saved(app, result.is_ok());
    let state = app.state_mut();
    if !state.servers.sync.forgetting
        && let Some(executable) = state.updates.restart_after_save.take()
    {
        return super::release::restart_after_save(app, executable);
    }
    if state.connection.stopping {
        return Task::batch([subscription, super::service::finish_close(app)]);
    }
    if result.is_err() {
        state.dirty |= pending.rules;
        if state.connection.tunnel.is_active() {
            state.connection.reload = None;
        }
        if pending.connect.is_some() && !state.connection.tunnel.is_active() {
            state
                .connection
                .set_tunnel(penguin_core::state::TunnelState::Disconnected);
        }
        return request(app, Request::GetConfig);
    }
    if let Some(profile) = pending.connect
        && state.connection.online
        && state
            .config
            .active()
            .is_some_and(|active| active.id == profile)
    {
        return Task::batch([
            subscription,
            request(
                app,
                Request::Connect {
                    profile: Some(profile),
                },
            ),
        ]);
    }
    subscription
}

/// Сохраняет весь документ, включая правила.
pub fn save_rules(app: &mut App) -> Task<Message> {
    if !can_save(app) {
        app.state_mut().dirty = true;
        return Task::none();
    }
    let state = app.state_mut();
    state.saved = state.config.clone();
    state.dirty = false;
    Task::batch([enqueue(state, None, true), rules::send_geoip(app)])
}

/// Отправляет запрос; ошибка связи становится ответом об ошибке.
pub fn request(app: &mut App, request: Request) -> Task<Message> {
    app.state_mut().connection.pending_requests += 1;
    let probe_serial = app.state().split_tunnel.probe_serial;
    let profile = match &request {
        Request::Connect { profile } => profile.clone(),
        _ => None,
    };
    Task::perform(
        crate::ipc::client::send_or_error(request),
        move |response| {
            Message::Ipc(match (&profile, response) {
                (Some(id), Response::Error { message, .. }) => {
                    IpcMessage::ConnectFailed(id.clone(), message)
                }
                (_, Response::Explanation(result)) => {
                    IpcMessage::RuleExplanation(probe_serial, result)
                }
                (_, other) => IpcMessage::Response(Box::new(other)),
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn before_snapshot_defaults_cannot_overwrite_service_config() {
        let (mut app, _) = App::new(uikit::ThemeType::Dark, false);
        app.state_mut().config.app.autoconnect = true;
        assert_eq!(save(&mut app).units(), 0);
        assert_eq!(save_rules(&mut app).units(), 0);
        assert!(app.state().writing.is_none());
        assert!(!app.state().saved.app.autoconnect);
        assert!(app.state().dirty);
    }

    #[test]
    fn rapid_edits_are_serialized_and_coalesced() {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        assert_eq!(enqueue(state, None, false).units(), 1);
        for enabled in [true, false, true] {
            app.state_mut().config.app.autoconnect = enabled;
            assert_eq!(save(&mut app).units(), 0);
        }
        assert!(app.state().saved.app.autoconnect);
        assert_eq!(saved(&mut app, Ok(())).units(), 1);
        assert!(app.state().writing.is_some());
        assert_eq!(saved(&mut app, Ok(())).units(), 0);
        assert!(app.state().writing.is_none());
    }

    #[test]
    fn a_rejected_save_restores_the_rules_draft_and_cancels_connect() {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        let profile = ProfileId::new("nl");
        state
            .connection
            .set_tunnel(penguin_core::state::TunnelState::Connecting {
                profile: profile.clone(),
            });
        let _ = enqueue(state, Some(profile), true);
        let task = saved(&mut app, Err("invalid".to_owned()));
        assert_eq!(
            task.units(),
            1,
            "после отказа запрашивается состояние службы"
        );
        assert!(app.state().dirty);
        assert!(app.state().writing.is_none());
        assert!(!app.state().connection.tunnel.is_busy());
        assert_eq!(
            app.state().connection.log.back().expect("error").message,
            "invalid"
        );
    }
}
