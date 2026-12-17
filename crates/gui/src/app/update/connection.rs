//! Подключение, отключение, смена профиля.

use penguin_config::schema::rule::RuleConfig;
use penguin_core::id::ProfileId;
use penguin_core::state::TunnelState;
use penguin_ipc::schema::{Event, LogLevel, Request, Response};
use uikit::Task;

use crate::app::App;
use crate::app::message::{HomeMessage, IpcMessage, Message};
use crate::app::update::profiles::probe_current;
use crate::app::update::request;
use crate::forms::flow::Flow;
use crate::screens::compact::ProfileMenu;

/// Разбирает всё, что пришло от демона.
pub fn handle(app: &mut App, message: IpcMessage) -> Task<Message> {
    if matches!(
        message,
        IpcMessage::Response(_) | IpcMessage::ConnectFailed(..) | IpcMessage::RuleExplanation(..)
    ) {
        let pending = &mut app.state_mut().connection.pending_requests;
        *pending = pending.saturating_sub(1);
    }
    match message {
        IpcMessage::Saved(result) => super::commands::saved(app, result),
        IpcMessage::ConnectFailed(profile, reason) => {
            let connection = &mut app.state_mut().connection;
            if connection.reload.is_none()
                && matches!(&connection.tunnel, TunnelState::Connecting { profile: id } if *id == profile)
            {
                connection.set_tunnel(TunnelState::Disconnected);
            }
            connection.push_log(LogLevel::Error, reason);
            Task::none()
        }
        IpcMessage::Connected { status, config } => {
            if app.state().connection.stopping {
                return Task::none();
            }
            tracing::info!("подписка IPC и начальное состояние получены");
            app.state_mut().connection.starting = false;
            let status = handle_response(app, Response::Status(status));
            let config = handle_response(app, Response::Config(config));
            let submission = super::subscriptions::service_result(app);
            let startup = super::subscriptions::startup(app);
            let autoconnect = if take_autoconnect(app.state_mut()) {
                tracing::info!("автоподключение при запуске");
                connect(app)
            } else {
                Task::none()
            };
            Task::batch([
                status,
                config,
                submission,
                startup,
                autoconnect,
                super::release::startup_check(app),
            ])
        }
        IpcMessage::Response(response) => handle_response(app, *response),
        IpcMessage::RuleExplanation(serial, result) => {
            if app.state().split_tunnel.probe_serial != serial {
                return Task::none();
            }
            handle_response(app, Response::Explanation(result))
        }
        IpcMessage::ProbeResponse(serial, response) => queued_probe(app, serial, *response),
        IpcMessage::Event(event) => handle_event(app, *event),
        IpcMessage::Disconnected(reason) => {
            let state = app.state_mut();
            let connection = &mut state.connection;
            if connection.online || connection.error.is_none() {
                tracing::warn!(was_online = connection.online, "нет подписки IPC");
                connection.push_log(LogLevel::Warning, reason.clone());
                state.servers.probe.cancel();
                if let Some(pending) = &mut state.writing {
                    pending.connect = None;
                }
                connection.mark_offline(reason);
            }
            super::subscriptions::service_result(app)
        }
    }
}

fn queued_probe(app: &mut App, serial: u64, response: Response) -> Task<Message> {
    let queue = &mut app.state_mut().servers.probe;
    if !queue.is_running() || queue.serial() != serial {
        return Task::none();
    }
    match &response {
        Response::Probes { results } if results.iter().any(|row| queue.answered(&row.profile)) => {}
        Response::Error { .. } => queue.cancel(),
        _ => {
            queue.cancel();
            return handle_response(app, Response::error(crate::i18n::s().no_answer, false));
        }
    }
    let next = probe_current(queue);
    Task::batch([handle_response(app, response), next])
}

fn handle_response(app: &mut App, response: Response) -> Task<Message> {
    let state = app.state_mut();

    match response {
        Response::Ok | Response::Pong { .. } | Response::UploadStatus { .. } => {}
        Response::Status(status) => {
            let was = state.connection.tunnel.clone();
            state.connection.apply_status(&status);
            return on_connect(app, &was, &status.state);
        }
        Response::Config(_) if state.writing.is_some() => {}
        Response::Config(mut config) => {
            config.routing.rules.sort_by_key(RuleConfig::order_key);
            let language = config.app.language;
            let pending = state.dirty && state.config.routing != config.routing;
            if pending {
                state.saved = *config;
                let draft = std::mem::take(&mut state.config.routing);
                state.config = state.saved.clone();
                state.config.routing = draft;
            } else {
                state.config = *config;
                state.saved = state.config.clone();
                state.dirty = false;
            }
            if crate::i18n::set_language(language) {
                app.rebuild_tray();
            }
            app.sync_dock();
            return Task::batch([
                crate::app::update::profiles::locate_countries(app),
                crate::app::update::rules::send_geoip(app),
                crate::app::update::profiles::send_i2pd(app),
            ]);
        }
        Response::Explanation(explanation) => {
            state.split_tunnel.probe_result = Some(*explanation);
        }
        Response::Processes { apps } => state.split_tunnel.running_apps = apps,
        Response::Probes { results } => {
            for row in results {
                if row.rtt_millis.is_none() || row.error.is_some() {
                    let strings = crate::i18n::s();
                    let reason = row.error.as_deref().unwrap_or(strings.no_answer);
                    state
                        .connection
                        .push_log(LogLevel::Error, format!("{}: {reason}", strings.latency));
                }
                merge_latency(&mut state.servers.latencies, row.profile, row.rtt_millis);
            }
        }
        // В журнал, не в модальное окно: половина ошибок приходит фоном.
        Response::Error { message, .. } => state.connection.push_log(LogLevel::Error, message),
    }
    Task::none()
}

/// Подключаться ли; отмечает автоподключение сработавшим, чтобы второй ответ
/// с настройками не поднимал тоннель заново.
fn take_autoconnect(state: &mut crate::app::state::State) -> bool {
    if state.connection.autoconnected || !state.config.app.autoconnect {
        return false;
    }
    state.connection.autoconnected = true;
    // Поднятый тоннель — не повод подключаться заново.
    matches!(state.connection.tunnel, TunnelState::Disconnected)
}

fn handle_event(app: &mut App, event: Event) -> Task<Message> {
    let connection = &mut app.state_mut().connection;

    match event {
        Event::State { state: tunnel } => {
            let was = connection.tunnel.clone();
            connection.set_tunnel(tunnel.clone());
            connection.online = true;
            return on_connect(app, &was, &tunnel);
        }
        Event::SubscriptionStalled { profile } => {
            return super::subscriptions::stalled(app, &profile);
        }
        Event::Connectivity { offline } => {
            if connection.online && connection.internet_offline != offline {
                connection.internet_offline = offline;
                let strings = crate::i18n::s();
                if offline {
                    connection.push_log(LogLevel::Warning, strings.internet_offline.into());
                } else {
                    connection.push_log(LogLevel::Info, strings.internet_restored.into());
                }
            }
        }
        Event::Throughput {
            rate,
            total,
            connections,
        } => {
            if connection.tunnel.is_active() {
                connection.apply_throughput(rate, total, connections);
            }
        }
        Event::Log { level, message } => connection.push_log(level, message),
        Event::Progress { message } => connection.push_log(LogLevel::Info, message),
        Event::Decision {
            target,
            process,
            process_path,
            decision,
            rule,
        } => connection.push_flow(Flow {
            target,
            process,
            process_path,
            decision,
            rule,
        }),
        Event::RulesReloaded { .. } if app.state().writing.is_none() => {
            return request(app, Request::GetConfig);
        }
        Event::RulesReloaded { .. } => {}
    }
    Task::none()
}

/// Тоннель только что поднялся: задержка до его сервера и страны, которые не
/// узнались раньше (при запуске окна сети могло не быть).
fn on_connect(app: &mut App, was: &TunnelState, now: &TunnelState) -> Task<Message> {
    let Some(profile) = just_connected(was, now) else {
        return Task::none();
    };
    Task::batch([
        request(
            app,
            Request::Probe {
                profile: Some(profile.clone()),
            },
        ),
        crate::app::update::profiles::locate_countries(app),
    ])
}

fn just_connected<'a>(was: &TunnelState, now: &'a TunnelState) -> Option<&'a ProfileId> {
    let TunnelState::Connected { profile, .. } = now else {
        return None;
    };
    (!was.is_active() || was.profile() != Some(profile)).then_some(profile)
}

/// Проверка одного профиля не стирает задержки остальных.
fn merge_latency(latencies: &mut Vec<(String, Option<u32>)>, profile: String, rtt: Option<u32>) {
    match latencies.iter_mut().find(|(id, _)| *id == profile) {
        Some(row) => row.1 = rtt,
        None => latencies.push((profile, rtt)),
    }
}

/// Разбирает главный экран.
pub fn handle_home(app: &mut App, message: HomeMessage) -> Task<Message> {
    match message {
        HomeMessage::ToggleConnection => toggle_connection(app),
        HomeMessage::ServiceChecked(outcome) => super::service::checked(app, outcome),
        HomeMessage::ReloadedForConnect(result) => reloaded_for_connect(app, result),
        HomeMessage::ProfileMenu(open) => {
            if open && app.state().connection.locks_profile() {
                return Task::none();
            }
            let state = app.state();
            let top = open.then(|| {
                let profiles = &state.config.profiles;
                let active = state
                    .selected_profile()
                    .and_then(|active| profiles.iter().position(|profile| profile.id == active.id));
                ProfileMenu::opened_at(active, profiles.len())
            });
            app.state_mut().profile_menu = top;
            Task::none()
        }
        HomeMessage::ProfileScrolled(rows) => {
            let len = app.state().config.profiles.len();
            let state = app.state_mut();
            state.profile_menu = state
                .profile_menu
                .map(|top| ProfileMenu::scrolled(top, rows, len));
            Task::none()
        }
        HomeMessage::ProfileChosen(at) => {
            let Some(profile) = app.state().config.profiles.get(at) else {
                app.state_mut().profile_menu = None;
                return Task::none();
            };
            super::profiles::select(app, profile.id.clone())
        }
    }
}

fn toggle_connection(app: &mut App) -> Task<Message> {
    {
        let state = app.state_mut();
        state.servers.sync.connect = None;
        let connection = &mut state.connection;
        if connection.is_busy_with_service() {
            return Task::none();
        }
        // Службы нет — кнопка означает «Запустить службу».
        if !connection.online {
            return super::service::retry(app);
        }
        if let Some(pending) = &mut state.writing {
            if pending.connect.take().is_some() && !connection.tunnel.is_active() {
                connection.set_tunnel(TunnelState::Disconnected);
                return Task::none();
            }
            if !connection.tunnel.is_active()
                && !connection.tunnel.is_busy()
                && let Some(profile) = state.config.active().filter(|p| !reload_needed(p))
            {
                pending.connect = Some(profile.id.clone());
                connection.set_tunnel(TunnelState::Connecting {
                    profile: profile.id.clone(),
                });
                return Task::none();
            }
        }
        // При смене локации отменяем обновление и отключаем ещё работающий тоннель.
        if connection.reload.take().is_some() && !connection.tunnel.is_active() {
            tracing::info!("обновление перед подключением отменено");
            connection.set_tunnel(TunnelState::Disconnected);
            return Task::none();
        }
        if connection.tunnel.is_active() || connection.tunnel.is_busy() {
            return request(app, Request::Disconnect);
        }
    }
    connect(app)
}

/// Подключение: у профиля из подписки сперва обновляем конфиг (как Reload API
/// у Amnezia), иначе он протухает — сервер отбраковывает давно не виденное
/// устройство. Обновление делает отдельный процесс (`AGENTS.md` §1.8).
pub(super) fn connect(app: &mut App) -> Task<Message> {
    // Управляемый профиль: обновить перед подключением только его локацию.
    let managed = app.state().config.active().and_then(|profile| {
        if !reload_needed(profile) {
            return None;
        }
        let sub = profile.subscription.clone()?;
        // Идентификатор профиля — `<подписка>-<страна>`; страна — хвост.
        let country = profile
            .id
            .as_str()
            .strip_prefix(&format!("{sub}-"))
            .map(str::to_owned);
        Some((profile.id.clone(), sub, country))
    });

    let state = app.state_mut();
    state.profile_menu = None;
    match managed {
        Some((profile, id, country)) => {
            if !state.connection.tunnel.is_active() {
                state.connection.set_tunnel(TunnelState::Connecting {
                    profile: profile.clone(),
                });
            }
            let (task, handle) = Task::perform(
                crate::subscription::refresh_subscription(id, country),
                |result| Message::Home(HomeMessage::ReloadedForConnect(result)),
            )
            .abortable();
            state.connection.reload = Some((profile, handle.abort_on_drop()));
            task
        }
        None => request(app, Request::Connect { profile: None }),
    }
}

pub(super) fn reload_needed(profile: &penguin_config::schema::profile::Profile) -> bool {
    profile
        .subscription
        .as_ref()
        .is_some_and(|id| id.starts_with("amnezia-"))
}

/// Конфиг подписки обновлён перед подключением — или не достучались до шлюза.
///
/// Неудача не отменяет подключение: поднимаемся на сохранённом конфиге, иначе
/// без сети не подключиться вовсе.
fn reloaded_for_connect(
    app: &mut App,
    result: Result<Vec<penguin_config::schema::profile::Profile>, String>,
) -> Task<Message> {
    let state = app.state_mut();
    let Some((active, _)) = state.connection.reload.take() else {
        return Task::none();
    };
    let Some(selected) = state
        .config
        .active()
        .filter(|p| p.id == active && p.is_managed())
    else {
        if !state.connection.tunnel.is_active() {
            state.connection.set_tunnel(TunnelState::Disconnected);
        }
        return Task::none();
    };
    match result {
        Ok(profiles) => {
            // Обновление одной страны не удаляет остальные локации подписки.
            if profiles
                .iter()
                .any(|p| p.id == active && p.subscription == selected.subscription)
            {
                state.config.merge_subscription(profiles, true);
                tracing::info!("выбранная локация подписки обновлена");
                return super::commands::save_profile(app, Some(active));
            }
            tracing::warn!("в ответе шлюза нет выбранной локации");
        }
        Err(reason) => {
            tracing::warn!("шлюз недоступен, подключение с сохранёнными настройками");
            state.connection.push_log(
                LogLevel::Error,
                format!("{}: {reason}", crate::i18n::s().subscription_failed),
            );
        }
    }
    if let Some(pending) = &mut state.writing {
        pending.connect = Some(active);
        return Task::none();
    }
    request(
        app,
        Request::Connect {
            profile: Some(active),
        },
    )
}

#[cfg(test)]
mod tests {
    use penguin_core::state::TunnelState;
    use penguin_ipc::schema::{LogLevel, StatusReport};

    use super::*;
    use crate::app::message::{ServersMessage, ServiceOutcome};

    fn app() -> App {
        let (app, _task) = App::new(uikit::ThemeType::Dark, false);
        app
    }

    #[test]
    fn a_successful_ensure_does_not_launch_more_commands() {
        let mut app = app();
        let task = handle_home(&mut app, HomeMessage::ServiceChecked(ServiceOutcome::Ready));
        assert_eq!(task.units(), 0);
        assert!(!app.state().connection.starting);
    }

    fn managed(id: &str, sub: &str) -> penguin_config::schema::profile::Profile {
        use penguin_config::schema::outbound::RawOutbound;
        let mut profile = penguin_config::schema::profile::Profile::new(
            id,
            id,
            RawOutbound::new("wireguard", serde_json::json!({})),
        );
        profile.subscription = Some(sub.to_owned());
        profile
    }

    #[test]
    fn a_successful_reload_merges_the_fresh_config() {
        let mut app = online_with_managed();
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);

        let fresh = managed("a-nl", "amnezia-1");
        let _ = reloaded_for_connect(&mut app, Ok(vec![fresh]));

        // Старый управляемый заменён свежим, профиль не раздвоился.
        let count = app
            .state()
            .config
            .profiles
            .iter()
            .filter(|p| p.id.as_str() == "a-nl")
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn refreshing_the_active_country_preserves_the_rest() {
        let mut app = online_with_managed();
        app.state_mut()
            .config
            .profiles
            .push(managed("a-de", "amnezia-1"));
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        let mut fresh = managed("a-nl", "amnezia-1");
        fresh.name = "fresh".to_owned();
        let _ = reloaded_for_connect(&mut app, Ok(vec![fresh]));
        let profiles = &app.state().config.profiles;
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "fresh");
        assert_eq!(profiles[1].id.as_str(), "a-de");
        let pending = app.state().writing.as_ref().expect("ожидание записи");
        assert_eq!(pending.connect.as_ref(), Some(&ProfileId::new("a-nl")));
        assert_eq!(handle(&mut app, IpcMessage::Saved(Ok(()))).units(), 1);
        assert!(app.state().writing.is_none());
    }

    #[test]
    fn a_lost_service_cancels_an_inflight_refresh() {
        let mut app = online_with_managed();
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        let _ = handle(&mut app, IpcMessage::Disconnected("offline".to_owned()));
        assert!(app.state().connection.reload.is_none());
        assert!(!app.state().connection.locks_profile());
    }

    #[test]
    fn a_failed_reload_still_connects_and_logs_why() {
        let mut app = online_with_managed();
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        let before = app.state().connection.log.len();

        let task = reloaded_for_connect(&mut app, Err("шлюз недоступен".to_owned()));

        assert!(task.units() > 0);
        assert_eq!(app.state().connection.log.len(), before + 1);
    }

    #[test]
    fn fallback_waits_for_the_save_and_a_rejection_unlocks_the_profile() {
        let mut app = online_with_managed();
        let _ = super::super::commands::save(&mut app);
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        assert_eq!(
            reloaded_for_connect(&mut app, Err("offline".into())).units(),
            0
        );
        assert_eq!(handle(&mut app, IpcMessage::Saved(Ok(()))).units(), 1);
        assert!(app.state().connection.locks_profile());
        let reject = IpcMessage::ConnectFailed(ProfileId::new("a-nl"), "отказ".into());
        let _ = handle(&mut app, reject);
        assert!(!app.state().connection.locks_profile());
    }

    fn online_with_managed() -> App {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        state.config.profiles.push(managed("a-nl", "amnezia-1"));
        state.config.active_profile = Some(ProfileId::new("a-nl"));
        app
    }

    #[test]
    fn a_reload_before_connecting_shows_as_connecting_and_can_be_cancelled() {
        let mut app = online_with_managed();

        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        let connection = &app.state().connection;
        assert!(connection.reload.is_some());
        assert!(matches!(connection.tunnel, TunnelState::Connecting { .. }));

        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        let connection = &app.state().connection;
        assert!(connection.reload.is_none());
        assert_eq!(connection.tunnel, TunnelState::Disconnected);

        // Запоздалый ответ шлюза не возвращает подключение.
        let _ = reloaded_for_connect(&mut app, Ok(vec![managed("a-nl", "amnezia-1")]));
        assert!(app.state().connection.reload.is_none());
        assert_eq!(app.state().connection.tunnel, TunnelState::Disconnected);
    }

    #[test]
    fn switching_profiles_from_servers_refreshes_amnezia_before_reconnecting() {
        let mut app = online_with_managed();
        let state = app.state_mut();
        state.config.profiles.push(managed("a-de", "amnezia-1"));
        state.connection.set_tunnel(TunnelState::Connected {
            profile: "a-nl".into(),
            uptime_secs: 5,
        });
        let _ = app.update(Message::Servers(ServersMessage::Select("a-de".into())));
        assert!(app.state().connection.reload.is_some());
        assert_eq!(app.state().selected_profile().unwrap().id.as_str(), "a-nl");
        assert_eq!(handle(&mut app, IpcMessage::Saved(Ok(()))).units(), 0);

        let mut fresh = managed("a-de", "amnezia-1");
        fresh.name = "fresh".into();
        let _ = reloaded_for_connect(&mut app, Ok(vec![fresh]));
        assert_eq!(app.state().saved.active().unwrap().name, "fresh");
        assert_eq!(
            app.state().writing.as_ref().unwrap().connect,
            Some("a-de".into())
        );
        assert_eq!(handle(&mut app, IpcMessage::Saved(Ok(()))).units(), 1);
    }

    #[test]
    fn switching_profiles_cannot_resume_after_cancellation_or_a_rejected_save() {
        for cancel in [false, true] {
            let mut app = online_with_managed();
            let state = app.state_mut();
            state.config.profiles.push(managed("a-de", "amnezia-1"));
            state.connection.set_tunnel(TunnelState::Connected {
                profile: "a-nl".into(),
                uptime_secs: 5,
            });
            let _ = handle_home(&mut app, HomeMessage::ProfileChosen(1));
            assert!(app.state().connection.reload.is_some());
            if cancel {
                assert_eq!(
                    handle_home(&mut app, HomeMessage::ToggleConnection).units(),
                    1
                );
                assert_eq!(handle(&mut app, IpcMessage::Saved(Ok(()))).units(), 0);
            } else {
                let _ = handle(&mut app, IpcMessage::Saved(Err("invalid".into())));
            }
            assert!(app.state().connection.reload.is_none());
            let late = Ok(vec![managed("a-de", "amnezia-1")]);
            assert_eq!(reloaded_for_connect(&mut app, late).units(), 0);
            assert!(app.state().writing.is_none());
            assert_eq!(app.state().selected_profile().unwrap().id.as_str(), "a-nl");
        }
    }

    #[test]
    fn switching_profiles_is_locked_only_during_transitions() {
        let mut app = online_with_managed();
        app.state_mut()
            .config
            .profiles
            .push(managed("b", "https-2"));
        for tunnel in [
            TunnelState::Connecting {
                profile: "a-nl".into(),
            },
            TunnelState::Reconnecting {
                profile: "a-nl".into(),
                attempt: 1,
                reason: "offline".into(),
            },
            TunnelState::Disconnecting,
        ] {
            app.state_mut().connection.set_tunnel(tunnel);
            let _ = handle_home(&mut app, HomeMessage::ProfileMenu(true));
            assert!(app.state().profile_menu.is_none());
            let _ = app.update(Message::Servers(ServersMessage::Select("b".into())));
            assert!(app.state().writing.is_none());
            assert_eq!(app.state().config.active_profile, Some("a-nl".into()));
        }
        app.state_mut()
            .connection
            .set_tunnel(TunnelState::Disconnected);
        let _ = handle_home(&mut app, HomeMessage::ProfileMenu(true));
        assert!(app.state().profile_menu.is_some());
    }

    #[test]
    fn a_lost_service_is_explained_not_re_elevated() {
        let mut app = online_with_managed();
        for _ in 0..3 {
            let task = handle(&mut app, IpcMessage::Disconnected("offline".to_owned()));
            assert_eq!(task.units(), 0);
            assert!(!app.state().connection.starting);
        }
        assert_eq!(app.state().connection.log.len(), 1);
        assert_eq!(app.state().connection.error.as_deref(), Some("offline"));
    }

    #[test]
    fn config_response_clears_the_dirty_flag() {
        let mut app = app();
        app.state_mut().dirty = true;

        let _ = handle_response(&mut app, Response::Config(Box::default()));
        assert!(!app.state().dirty);
    }

    #[test]
    fn config_response_shows_effective_order_and_preserves_ties() {
        let mut app = app();
        let mut config = penguin_config::RootConfig::default();
        config.routing.rules = serde_json::from_value(serde_json::json!([
            {"id":"last", "priority":4, "when":{"dest_port":[80]}, "action":"direct"},
            {"id":"b", "priority":-2, "when":{"dest_port":[80]}, "action":"direct"},
            {"id":"p", "pinned":true, "priority":10, "when":{"dest_port":[80]}, "action":"block"},
            {"id":"a", "priority":-2, "when":{"dest_port":[80]}, "action":"block"}
        ]))
        .unwrap();
        let _ = handle_response(&mut app, Response::Config(Box::new(config)));
        let state = app.state();
        let ids: Vec<_> = state
            .config
            .routing
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids, ["p", "b", "a", "last"]);
        assert_eq!(state.saved.routing, state.config.routing);
        assert!(!state.dirty);
    }

    #[test]
    fn reconnecting_preserves_unsaved_rules_only() {
        use penguin_config::schema::routing::TunnelMode;

        let mut app = app();
        app.state_mut().config.routing.mode = TunnelMode::Direct;
        app.state_mut().dirty = true;
        let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
        let state = app.state();
        assert!(state.dirty);
        assert_eq!(state.config.routing.mode, TunnelMode::Direct);
        assert_eq!(state.saved.routing.mode, TunnelMode::default());
        assert!(state.config.app.autoconnect);
    }

    #[test]
    fn error_goes_to_the_log_not_a_modal() {
        let mut app = app();
        let _ = handle_response(&mut app, Response::error("сеть пропала", false));

        let line = app.state().connection.log.back().expect("строка есть");
        assert_eq!(line.level, LogLevel::Error);
        assert!(line.message.contains("сеть"));
    }

    #[test]
    fn losing_the_daemon_marks_us_offline() {
        let mut app = app();
        let _ = handle(
            &mut app,
            IpcMessage::Disconnected("служба остановлена".to_owned()),
        );

        assert!(!app.state().connection.online);
        assert_eq!(app.state().connection.tunnel, TunnelState::Disconnected);
    }

    fn snapshot(state: TunnelState) -> IpcMessage {
        let mut config = penguin_config::RootConfig::default();
        config.app.autoconnect = true;
        IpcMessage::Connected {
            status: Box::new(StatusReport {
                state,
                traffic: Default::default(),
                rate: Default::default(),
                connections: 3,
                rules: 0,
                mode: "tunnel".to_owned(),
                rtt: None,
            }),
            config: Box::new(config),
        }
    }

    fn offline_subscription() -> App {
        let mut app = app();
        app.state_mut().connection.starting = false;
        let _ = app.update(Message::Servers(ServersMessage::SubscriptionOpen(None)));
        let _ = app.update(Message::Servers(ServersMessage::SubscriptionKeyChanged(
            "https://example.org/sub".into(),
        )));
        let submit = Message::Servers(ServersMessage::SubscriptionSubmit);
        assert_eq!(app.update(submit.clone()).units(), 1);
        assert_eq!(app.update(submit).units(), 0);
        assert!(app.state().connection.starting);
        assert!(app.state().servers.sync.running.is_none());
        assert!(app.state().writing.is_none());
        app
    }

    #[test]
    fn subscription_waits_for_the_service_snapshot_and_starts_once() {
        let mut app = offline_subscription();
        let _ = handle(&mut app, IpcMessage::Disconnected("retry".into()));
        let _ = handle_home(&mut app, HomeMessage::ServiceChecked(ServiceOutcome::Ready));
        assert!(app.state().servers.sync.running.is_none());
        let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
        assert!(app.state().servers.sync.running.is_some());
        let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
        assert_eq!(app.state().servers.sync.serial, 1);
    }

    #[test]
    fn subscription_reuses_startup_and_trusts_the_snapshot_over_a_late_failure() {
        let mut app = app();
        let _ = app.update(Message::Servers(ServersMessage::SubscriptionOpen(None)));
        let _ = app.update(Message::Servers(ServersMessage::SubscriptionKeyChanged(
            "vpn://example".into(),
        )));
        let submit = Message::Servers(ServersMessage::SubscriptionSubmit);
        assert_eq!(app.update(submit).units(), 0);
        let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
        let _ = handle_home(
            &mut app,
            HomeMessage::ServiceChecked(ServiceOutcome::Refused),
        );
        assert!(app.state().connection.online);
        assert!(app.state().servers.sync.running.is_some());
    }

    #[test]
    fn cancelled_or_edited_subscription_does_not_run_on_reconnect() {
        for action in [
            ServersMessage::SubscriptionClose,
            ServersMessage::SubscriptionKeyChanged("vpn://other".into()),
            ServersMessage::SubscriptionKeyChanged("https://example.org/other".into()),
            ServersMessage::SubscriptionChanged(Box::default()),
        ] {
            let mut app = offline_subscription();
            let _ = app.update(Message::Servers(action));
            let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
            assert!(app.state().servers.sync.running.is_none());
        }
    }

    #[test]
    fn service_failure_keeps_the_subscription_editable_and_requires_a_retry() {
        for outcome in [
            ServiceOutcome::Refused,
            ServiceOutcome::Failed("offline".into()),
            ServiceOutcome::Ready,
        ] {
            let mut app = offline_subscription();
            let ready = outcome == ServiceOutcome::Ready;
            let _ = handle_home(&mut app, HomeMessage::ServiceChecked(outcome));
            if ready {
                let _ = handle(&mut app, IpcMessage::Disconnected("offline".into()));
            }
            let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
            assert!(app.state().servers.sync.running.is_none());
            let _ = app.update(Message::Servers(ServersMessage::SubscriptionSubmit));
            assert!(app.state().servers.sync.running.is_some());
        }
    }

    #[test]
    fn initial_state_applies_status_before_autoconnect() {
        let mut app = app();
        app.state_mut().connection.mark_offline("была ошибка");

        let _ = handle(
            &mut app,
            snapshot(TunnelState::Connected {
                profile: ProfileId::new("active"),
                uptime_secs: 5,
            }),
        );
        assert!(app.state().connection.online);
        assert!(app.state().connection.error.is_none());
        assert!(app.state().connection.tunnel.is_active());
        assert!(app.state().config.app.autoconnect);
        assert!(app.state().connection.autoconnected);
        assert_eq!(app.state().connection.connections, 3);
    }

    #[test]
    fn throughput_updates_the_graph_without_starting_a_probe() {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        state.connection.set_tunnel(TunnelState::Connected {
            profile: "home".into(),
            uptime_secs: 5,
        });
        let rate = penguin_core::stats::Throughput {
            down_bps: 1024,
            up_bps: 512,
        };
        let event = Event::Throughput {
            rate,
            total: Default::default(),
            connections: 3,
        };
        assert_eq!(handle_event(&mut app, event).units(), 0);
        assert_eq!(app.state().connection.graph.back(), Some(&rate));
        assert_eq!(app.state().connection.connections, 3);
    }

    #[test]
    fn status_response_updates_the_tunnel() {
        let mut app = app();
        let _ = handle_response(
            &mut app,
            Response::Status(Box::new(StatusReport {
                state: TunnelState::Connected {
                    profile: penguin_core::id::ProfileId::new("home"),
                    uptime_secs: 5,
                },
                traffic: Default::default(),
                rate: Default::default(),
                connections: 3,
                rules: 0,
                mode: "tunnel".to_owned(),
                rtt: None,
            })),
        );

        assert!(app.state().connection.tunnel.is_active());
        assert_eq!(app.state().connection.connections, 3);
    }

    #[test]
    fn a_fresh_window_says_it_is_starting_not_that_nobody_answers() {
        let app = app();
        assert!(app.state().connection.starting);
        assert!(!app.state().connection.online);
    }

    #[test]
    fn checking_the_service_ends_the_waiting() {
        for outcome in [
            ServiceOutcome::Ready,
            ServiceOutcome::Refused,
            ServiceOutcome::Failed("нет polkit".to_owned()),
        ] {
            let mut app = app();
            let _ = handle_home(&mut app, HomeMessage::ServiceChecked(outcome.clone()));
            assert!(!app.state().connection.starting, "исход {outcome:?}");
        }
    }

    #[test]
    fn a_refused_prompt_is_explained() {
        let mut app = app();
        let _ = handle_home(
            &mut app,
            HomeMessage::ServiceChecked(ServiceOutcome::Refused),
        );

        let line = app.state().connection.log.back().expect("строка есть");
        assert_eq!(line.level, LogLevel::Error);
        assert_eq!(line.message, crate::i18n::s().service_needs_rights);
    }

    #[test]
    fn a_real_failure_says_what_happened() {
        let mut app = app();
        let _ = handle_home(
            &mut app,
            HomeMessage::ServiceChecked(ServiceOutcome::Failed("не найден pkexec".to_owned())),
        );

        let line = app.state().connection.log.back().expect("строка есть");
        assert_eq!(line.message, "не найден pkexec");
    }

    #[test]
    fn the_service_is_not_polled_while_we_are_busy_with_it() {
        let mut connection = crate::app::state::Connection {
            starting: true,
            ..Default::default()
        };
        assert!(connection.is_busy_with_service());

        connection.starting = false;
        connection.stopping = true;
        assert!(connection.is_busy_with_service());

        connection.stopping = false;
        assert!(!connection.is_busy_with_service());
    }

    #[test]
    fn repeated_connect_does_not_start_another_elevation() {
        let mut app = app();
        let before = app.state().connection.log.len();
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        assert!(app.state().connection.starting);
        assert_eq!(app.state().connection.log.len(), before);
        app.state_mut().connection.starting = false;
        app.state_mut().connection.stopping = true;
        let _ = handle_home(&mut app, HomeMessage::ToggleConnection);
        assert!(!app.state().connection.starting);
        assert_eq!(app.state().connection.log.len(), before);
    }

    #[test]
    fn autoconnect_fires_once_and_only_when_asked() {
        let mut state = crate::app::state::State::default();
        assert!(!state.config.app.autoconnect);
        assert!(!take_autoconnect(&mut state), "выключенное не подключается");

        state.config.app.autoconnect = true;
        assert!(take_autoconnect(&mut state));
        assert!(!take_autoconnect(&mut state), "второй раз за запуск — нет");
    }

    #[test]
    fn autoconnect_leaves_a_raised_tunnel_alone() {
        let mut state = crate::app::state::State::default();
        state.config.app.autoconnect = true;
        state.connection.set_tunnel(TunnelState::Connected {
            profile: penguin_core::id::ProfileId::new("home"),
            uptime_secs: 1,
        });

        assert!(!take_autoconnect(&mut state));
        assert!(state.connection.autoconnected, "попытка уже израсходована");
    }

    #[test]
    fn a_working_service_is_not_complained_about() {
        let mut app = app();
        let _ = handle_home(&mut app, HomeMessage::ServiceChecked(ServiceOutcome::Ready));
        assert!(app.state().connection.log.is_empty());
    }

    #[test]
    fn connecting_clears_the_starting_flag() {
        let mut app = app();
        let _ = handle(&mut app, snapshot(TunnelState::Disconnected));
        assert!(!app.state().connection.starting);
    }

    #[test]
    fn probe_answer_fills_the_row_and_moves_on() {
        let mut app = app();
        app.state_mut()
            .servers
            .probe
            .start(["a".to_owned(), "b".to_owned()]);

        let response = Response::Probes {
            results: vec![penguin_ipc::schema::ProbeResult {
                profile: "a".to_owned(),
                rtt_millis: Some(5),
                error: None,
            }],
        };
        let _ = handle_response(&mut app, response.clone());
        assert_eq!(app.state().servers.probe.current(), Some("a"));
        let serial = app.state().servers.probe.serial();
        let _ = queued_probe(&mut app, serial, response);
        assert_eq!(
            app.state().servers.latencies,
            vec![("a".to_owned(), Some(5))]
        );
        assert_eq!(app.state().servers.probe.current(), Some("b"));
    }

    #[test]
    fn a_foreign_error_does_not_stop_the_run() {
        let mut app = app();
        app.state_mut().servers.probe.start(["a".to_owned()]);

        let _ = handle_response(&mut app, Response::error("правило не сохранилось", false));
        assert_eq!(app.state().servers.probe.current(), Some("a"));
    }

    #[test]
    fn a_failed_measurement_reaches_the_log_and_finishes_the_queue() {
        let mut app = App::online_for_test();
        app.state_mut().servers.probe.start(["a".into()]);
        let serial = app.state().servers.probe.serial();
        let response = Response::Probes {
            results: vec![penguin_ipc::schema::ProbeResult {
                profile: "a".into(),
                rtt_millis: None,
                error: Some("timeout".into()),
            }],
        };
        let _ = queued_probe(&mut app, serial, response);
        assert!(!app.state().busy());
        let line = &app.state().connection.log[0];
        assert_eq!(line.level, LogLevel::Error);
        assert!(line.message.contains("timeout"));
    }

    #[test]
    fn only_the_moment_of_connecting_is_probed() {
        let home = ProfileId::new("home");
        let connected = TunnelState::Connected {
            profile: home.clone(),
            uptime_secs: 0,
        };
        let connecting = TunnelState::Connecting {
            profile: home.clone(),
        };

        assert_eq!(just_connected(&connecting, &connected), Some(&home));
        assert_eq!(just_connected(&connected, &connected), None);
        assert_eq!(
            just_connected(&TunnelState::Disconnected, &connecting),
            None
        );
    }

    #[test]
    fn probing_one_profile_keeps_the_others() {
        let mut latencies = vec![("home".to_owned(), Some(42)), ("work".to_owned(), None)];
        merge_latency(&mut latencies, "work".to_owned(), Some(7));
        merge_latency(&mut latencies, "new".to_owned(), Some(1));
        assert_eq!(
            latencies,
            vec![
                ("home".to_owned(), Some(42)),
                ("work".to_owned(), Some(7)),
                ("new".to_owned(), Some(1)),
            ]
        );
    }
}
