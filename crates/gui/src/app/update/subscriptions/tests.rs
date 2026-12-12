use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_core::state::TunnelState;

use super::*;
use crate::app::subscription_list::SubscriptionList;

fn profile(id: &str, group: &str) -> Profile {
    let mut profile = Profile::new(id, id, RawOutbound::new("vless", serde_json::json!({})));
    profile.subscription = Some(group.to_owned());
    profile
}

fn app() -> App {
    let mut app = App::online_for_test();
    let config = &mut app.state_mut().config;
    config.profiles = vec![profile("de", "https-a"), profile("nl", "https-b")];
    for group in ["https-a", "https-b"] {
        config.set_subscription(
            group.into(),
            SubscriptionSettings {
                auto_update: false,
                ..Default::default()
            },
        );
    }
    app
}

#[test]
fn subscription_dialog_stays_on_the_tab_that_opened_it() {
    use crate::app::Screen;
    use crate::screens::rules;

    let mut app = app();
    app.state_mut().screen = Screen::SplitTunnel;
    let _ = open(&mut app, Some("https-a".into()));
    assert!(rules::mode::view(app.state()).is_none());
    app.state_mut().screen = Screen::Servers;
    assert!(!app.state().servers.subscription_dialog_on(Screen::Servers));
    let _ = open(&mut app, Some("https-b".into()));
    let draft = app.state().servers.subscription_editor.as_ref().unwrap();
    assert_eq!(draft.id.as_deref(), Some("https-a"));
    app.state_mut().screen = Screen::SplitTunnel;
    let _ = close(&mut app);
    assert!(rules::mode::view(app.state()).is_some());
    let _ = profiles::handle(
        &mut app,
        ServersMessage::SubscriptionConfirm(Some("https-a".into())),
    );
    assert!(rules::mode::view(app.state()).is_none());
    app.state_mut().screen = Screen::Servers;
    assert!(!app.state().servers.subscription_dialog_on(Screen::Servers));
    let _ = open(&mut app, None);
    assert!(app.state().servers.subscription_editor.is_none());
}

#[test]
fn filtering_keeps_the_original_group_fold_state() {
    let mut app = app();
    let id = "https-a";
    let servers = SubscriptionList::Servers;
    let rules = SubscriptionList::Rules;
    let toggle = |app: &mut App, list| {
        let _ = profiles::handle(app, ServersMessage::SubscriptionToggle(list, id.into()));
    };
    app.state_mut().servers.search = "de".into();
    toggle(&mut app, servers);
    assert!(app.state().servers.collapsed.is_empty());
    toggle(&mut app, rules);
    assert_eq!(rules.fold(app.state(), id), Some(true));
    app.state_mut().split_tunnel.search = "ru".into();
    assert_eq!(rules.fold(app.state(), id), None);
    toggle(&mut app, rules);
    app.state_mut().split_tunnel.search.clear();
    app.state_mut().servers.search.clear();
    assert_eq!(rules.fold(app.state(), id), Some(true));
    assert_eq!(servers.fold(app.state(), id), Some(false));
    toggle(&mut app, rules);
    assert_eq!(rules.fold(app.state(), id), Some(false));
    assert!(app.state().writing.is_none());
}

#[test]
fn disallowing_collapse_reopens_both_tables() {
    let mut app = app();
    let id = "https-a";
    app.state_mut().servers.collapsed.insert(id.into());
    app.state_mut().split_tunnel.collapsed.insert(id.into());
    let _ = open(&mut app, Some(id.into()));
    let draft = app
        .state_mut()
        .servers
        .subscription_editor
        .as_mut()
        .unwrap();
    draft.settings.allow_collapse = false;
    let _ = submit(&mut app);
    for list in [SubscriptionList::Servers, SubscriptionList::Rules] {
        assert_eq!(list.fold(app.state(), id), None);
        let _ = profiles::handle(
            &mut app,
            ServersMessage::SubscriptionToggle(list, id.into()),
        );
    }
    assert!(app.state().servers.collapsed.is_empty());
    assert!(app.state().split_tunnel.collapsed.is_empty());
}

#[test]
fn user_agent_changes_only_after_a_successful_refresh_of_its_group() {
    use penguin_config::schema::SubscriptionUserAgent as Agent;

    let mut app = app();
    let id = "https-a";
    let _ = open(&mut app, Some(id.into()));
    let draft = app
        .state_mut()
        .servers
        .subscription_editor
        .as_mut()
        .unwrap();
    draft.settings.user_agent = Some(Agent::SafariIos);
    let _ = submit(&mut app);
    assert!(app.state().servers.subscription_busy);
    assert!(app.state().writing.is_none());
    let _ = refreshed(&mut app, 1, Err("offline".into()));
    assert_eq!(app.state().config.subscriptions[id].user_agent, None);
    assert!(app.state().config.profile(&"de".into()).is_some());

    let _ = submit(&mut app);
    let mut batch = full_batch(id, true);
    batch.settings.user_agent = Some(Agent::SafariIos);
    let _ = refreshed(&mut app, 2, Ok(Box::new(batch)));
    let _ = commands::saved(&mut app, Ok(()));
    assert_eq!(
        app.state().saved.subscriptions[id].user_agent,
        Some(Agent::SafariIos)
    );
    assert_eq!(app.state().saved.subscriptions["https-b"].user_agent, None);
    let _ = open(&mut app, Some(id.into()));
    let _ = submit(&mut app);
    assert!(!app.state().servers.subscription_busy);
}

#[test]
fn enabling_provider_routing_in_an_existing_group_fetches_before_saving() {
    let mut app = app();
    let _ = open(&mut app, Some("https-a".into()));
    let state = app.state_mut();
    let draft = state.servers.subscription_editor.as_mut().expect("group");
    draft.settings.use_routing = true;
    let _ = submit(&mut app);
    assert!(app.state().servers.subscription_busy);
    assert!(app.state().writing.is_none());
    assert!(!app.state().config.subscriptions["https-a"].use_routing);
    let _ = refreshed(&mut app, 1, Err("offline".into()));
    assert!(!app.state().config.subscriptions["https-a"].use_routing);
    assert!(app.state().servers.subscription_editor.is_some());
}

#[test]
fn disabling_provider_routing_needs_no_download() {
    let mut app = app();
    let config = &mut app.state_mut().config;
    let settings = config.subscriptions.get_mut("https-a").unwrap();
    settings.use_routing = true;
    settings.routing = Some(Default::default());
    let _ = open(&mut app, Some("https-a".into()));
    let state = app.state_mut();
    let draft = state.servers.subscription_editor.as_mut().expect("group");
    draft.settings.use_routing = false;
    let _ = submit(&mut app);
    let state = app.state();
    assert!(state.writing.is_some());
    assert!(!state.servers.subscription_busy);
    assert!(!state.config.subscriptions["https-a"].use_routing);
    assert!(state.config.subscriptions["https-a"].routing.is_none());
}

#[test]
fn global_autoconnect_waits_for_the_opening_refresh_and_uses_cache_on_error() {
    let mut app = app();
    let config = &mut app.state_mut().config;
    config.app.autoconnect = true;
    let settings = config.subscriptions.get_mut("https-a").expect("group");
    settings.update_on_open = true;
    settings.ping_on_open = true;
    assert_eq!(startup(&mut app).units(), 1);
    assert!(app.state().connection.autoconnected);
    assert!(app.state().servers.probe.current().is_none());
    assert_eq!(startup(&mut app).units(), 0);
    assert_eq!(refreshed(&mut app, 1, Err("offline".into())).units(), 2);
    assert_eq!(app.state().servers.probe.current(), Some("de"));
    assert!(app.state().connection.reload.is_none());
    assert_eq!(app.state().config.profiles.len(), 2);
}

fn full_batch(id: &str, keep_active: bool) -> SubscriptionBatch {
    let mut profiles = vec![profile("fr", id)];
    if keep_active {
        let mut active = profile("de", id);
        active.name = "updated".into();
        profiles.push(active);
    }
    SubscriptionBatch {
        id: id.into(),
        partial: false,
        profiles,
        settings: SubscriptionSettings {
            updated_at: now(),
            ..Default::default()
        },
    }
}

fn connected() -> App {
    let mut app = app();
    let state = app.state_mut();
    state.config.active_profile = Some("nl".into());
    state.connection.set_tunnel(TunnelState::Connected {
        profile: "de".into(),
        uptime_secs: 300,
    });
    for settings in state.config.subscriptions.values_mut() {
        settings.auto_update = true;
        settings.updated_at = now() - 3500;
    }
    app
}

#[test]
fn early_refresh_is_only_for_the_connected_auto_updating_group() {
    let mut app = connected();
    let tunnel = app.state().connection.tunnel.clone();
    app.state_mut()
        .connection
        .set_tunnel(TunnelState::Disconnected);
    assert_eq!(tick(&mut app).units(), 0);
    app.state_mut().connection.set_tunnel(tunnel);
    let settings = &mut app.state_mut().config.subscriptions;
    settings.get_mut("https-a").unwrap().auto_update = false;
    assert_eq!(tick(&mut app).units(), 0);
    let settings = &mut app.state_mut().config.subscriptions;
    settings.get_mut("https-a").unwrap().auto_update = true;
    assert_eq!(tick(&mut app).units(), 1);
    assert_eq!(app.state().servers.sync.target.as_deref(), Some("https-a"));
    assert_eq!(tick(&mut app).units(), 0);
}

#[test]
fn only_a_confirmed_change_of_the_running_outbound_cancels_the_hourly_check() {
    let id = "https-a";
    for (rotated, accepted) in [(true, true), (true, false), (false, true)] {
        let mut app = connected();
        let deadline = app.state().config.subscriptions[id].updated_at + 3600;
        assert_eq!(tick(&mut app).units(), 1);
        let mut batch = full_batch(id, true);
        if rotated {
            batch.profiles[1].outbound.params = serde_json::json!({"server": "vpn.example:443"});
        }
        let _ = refreshed(&mut app, 1, Ok(Box::new(batch)));
        assert!(app.state().writing.is_some());
        let _ = commands::saved(&mut app, accepted.then_some(()).ok_or("error".into()));
        let state = app.state();
        let due = state.servers.sync.active_due(
            id,
            &state.config.subscriptions[id],
            deadline,
            Instant::now(),
        );
        assert_eq!(due.is_none(), rotated && accepted);
    }
}

#[test]
fn stalled_events_require_the_same_live_auto_updated_profile_and_ignore_duplicates() {
    use penguin_ipc::schema::Event;

    use crate::app::message::IpcMessage;

    let mut app = connected();
    let stalled = |app: &mut App, id: &str| {
        let event = Event::SubscriptionStalled { profile: id.into() };
        app.update(Message::Ipc(IpcMessage::Event(Box::new(event))))
            .units()
    };
    let config = &mut app.state_mut().config;
    config.subscriptions.get_mut("https-a").unwrap().updated_at = now();
    config.subscriptions.get_mut("https-b").unwrap().updated_at = now();
    assert_eq!(stalled(&mut app, "nl"), 0);
    app.state_mut().connection.internet_offline = true;
    assert_eq!(stalled(&mut app, "de"), 0);
    app.state_mut().connection.internet_offline = false;
    let _ = open(&mut app, None);
    assert_eq!(stalled(&mut app, "de"), 0);
    let _ = close(&mut app);
    let settings = &mut app.state_mut().config.subscriptions;
    settings.get_mut("https-a").unwrap().auto_update = false;
    assert_eq!(stalled(&mut app, "de"), 0);
    let settings = &mut app.state_mut().config.subscriptions;
    settings.get_mut("https-a").unwrap().auto_update = true;
    assert_eq!(stalled(&mut app, "de"), 1);
    assert_eq!(app.state().servers.sync.target.as_deref(), Some("https-a"));
    assert_eq!(stalled(&mut app, "de"), 0);
    let _ = refreshed(&mut app, 1, Err("offline".into()));
    assert_eq!(stalled(&mut app, "de"), 0);
}

#[test]
fn a_refresh_keeps_the_local_rule_order() {
    let mut app = app();
    let id = "https-a";
    let settings = app.state_mut().config.subscriptions.get_mut(id).unwrap();
    settings.use_routing = true;
    settings.rules_before_manual = true;
    let _ = update(&mut app, id.into());
    let mut batch = full_batch(id, true);
    batch.settings.use_routing = true;
    let _ = refreshed(&mut app, 1, Ok(Box::new(batch)));
    assert!(app.state().saved.subscriptions[id].rules_before_manual);
}

#[test]
fn a_renamed_https_server_keeps_its_id_when_the_endpoint_later_rotates() {
    let mut app = connected();
    let id = "https-a";
    let old = &mut app.state_mut().config.profiles[0];
    old.country = Some("DE".into());
    old.outbound.params = serde_json::json!({"server": "de.example:443"});
    for (serial, address) in [(1, "de.example:443"), (2, "fresh.example:443")] {
        let mut batch = full_batch(id, false);
        let mut renamed = profile("renamed", id);
        renamed.country = Some("DE".into());
        renamed.outbound.params = serde_json::json!({"server": address});
        batch.profiles.push(renamed);
        let _ = update(&mut app, id.into());
        let _ = refreshed(&mut app, serial, Ok(Box::new(batch)));
        assert!(app.state().writing.is_some());
        let _ = commands::saved(&mut app, Ok(()));
        let config = &app.state().saved;
        let running = config.profile(&"de".into()).unwrap();
        assert_eq!(running.name, "renamed");
        assert_eq!(running.outbound.params["server"], address);
        assert!(config.profile(&"renamed".into()).is_none());
        assert_eq!(config.active().unwrap().id.as_str(), "nl");
    }
}

#[test]
fn scheduled_refresh_saves_new_servers_without_interrupting_the_tunnel() {
    for keep_active in [true, false] {
        let mut app = app();
        let id = "https-a";
        let tunnel = TunnelState::Connected {
            profile: "de".into(),
            uptime_secs: 300,
        };
        let state = app.state_mut();
        state.connection.set_tunnel(tunnel.clone());
        state.config.profiles.push(profile("old", id));
        state.config.subscriptions.get_mut(id).unwrap().auto_update = true;
        let batch = full_batch(id, keep_active);
        let tick = || Message::Servers(ServersMessage::SubscriptionTick);
        assert_eq!(app.update(tick()).units(), 1);
        assert_eq!(app.state().servers.sync.target.as_deref(), Some(id));
        assert_eq!(app.update(tick()).units(), 0);
        let _ = refreshed(&mut app, 1, Ok(Box::new(batch.clone())));
        assert!(app.state().writing.is_some());
        assert_eq!(commands::saved(&mut app, Ok(())).units(), 0);
        let state = app.state();
        assert_eq!(state.connection.tunnel, tunnel);
        assert_eq!(state.connection.pending_requests, 0);
        assert_eq!(state.saved.subscriptions[id], batch.settings);
        let active = state.saved.active().unwrap();
        assert_eq!(active.id.as_str(), "de");
        assert_eq!(active.name, if keep_active { "updated" } else { "de" });
        assert!(state.saved.profile(&"fr".into()).is_some());
        assert!(state.saved.profile(&"old".into()).is_none());
        assert!(state.saved.profile(&"nl".into()).is_some());

        app.state_mut()
            .connection
            .set_tunnel(TunnelState::Disconnected);
        let _ = update(&mut app, id.into());
        let _ = refreshed(&mut app, 2, Ok(Box::new(batch)));
        assert!(app.state().writing.is_some());
        assert_eq!(
            app.state().saved.profile(&"de".into()).is_some(),
            keep_active
        );
    }
}

#[test]
fn a_refresh_is_logged_once_after_confirmation_without_a_dismiss_timer() {
    let mut app = app();
    let id = String::from("https-a");
    let batch = SubscriptionBatch {
        settings: app.state().config.subscriptions[&id].clone(),
        profiles: vec![profile("de", &id)],
        partial: false,
        id: id.clone(),
    };
    let _ = update(&mut app, id);
    let _ = refreshed(&mut app, 1, Ok(Box::new(batch)));
    assert!(app.state().servers.subscription_busy);
    assert!(app.state().connection.log.is_empty());
    assert_eq!(commands::saved(&mut app, Ok(())).units(), 0);
    assert!(!app.state().servers.subscription_busy);
    let log = &app.state().connection.log;
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].level, LogLevel::Info);
    assert_eq!(
        log[0].message,
        format!("{}: 1", crate::i18n::s().subscription_updated)
    );
}

#[test]
fn removal_waits_for_service_confirmation_before_forgetting_the_key() {
    for accepted in [true, false] {
        let mut app = app();
        let id = String::from("https-a");
        app.state_mut().split_tunnel.collapsed.insert(id.clone());
        app.state_mut().servers.collapsed.insert(id.clone());
        assert_eq!(remove(&mut app, id.clone()).units(), 0);
        app.state_mut().servers.confirm_subscription = Some(id.clone());
        let _ = remove(&mut app, id.clone());
        assert!(!app.state().servers.sync.forgetting);
        assert!(!exists(app.state(), &id));
        assert!(exists(app.state(), "https-b"));
        let result = if accepted {
            Ok(())
        } else {
            Err("error".into())
        };
        let _ = commands::saved(&mut app, result);
        assert_eq!(app.state().servers.sync.forgetting, accepted);
        assert_eq!(app.state().split_tunnel.collapsed.contains(&id), !accepted);
        assert_eq!(app.state().servers.collapsed.contains(&id), !accepted);
        if accepted {
            assert!(app.state().connection.log.is_empty());
            assert_eq!(forgotten(&mut app, Ok(())).units(), 0);
        }
        let log = &app.state().connection.log;
        assert_eq!(log.len(), 1);
        if accepted {
            assert_eq!(log[0].level, LogLevel::Info);
            assert_eq!(log[0].message, crate::i18n::s().subscription_removed);
        } else {
            assert_eq!(log[0].level, LogLevel::Error);
            assert_eq!(log[0].message, "error");
        }
        assert!(!app.state().servers.subscription_busy);
    }
}

#[test]
fn an_in_use_group_stays_intact() {
    let mut app = app();
    let id = String::from("https-a");
    let state = app.state_mut();
    state.connection.set_tunnel(TunnelState::Connecting {
        profile: "de".into(),
    });
    state.servers.confirm_subscription = Some(id.clone());
    let _ = remove(&mut app, id.clone());
    assert!(exists(app.state(), &id));
    assert!(app.state().writing.is_none());
    let line = app.state().connection.log.back().expect("группа занята");
    assert_eq!(line.level, LogLevel::Error);
    assert_eq!(line.message, crate::i18n::s().subscription_in_use);
}

#[test]
fn blank_new_subscription_cannot_start_the_service_or_import() {
    for online in [false, true] {
        let mut app = app();
        app.state_mut().connection.online = online;
        let _ = open(&mut app, None);
        let _ = app.update(Message::Servers(ServersMessage::SubscriptionKeyChanged(
            "   ".into(),
        )));
        assert_eq!(submit(&mut app).units(), 0);
        let line = app.state().connection.log.back().expect("ошибка ввода");
        assert_eq!(line.level, LogLevel::Error);
        assert_eq!(line.message, crate::i18n::s().subscription_required);
        assert!(!app.state().connection.starting);
        assert!(!app.state().servers.subscription_busy);
        assert!(app.state().servers.sync.running.is_none());
    }
}

#[test]
fn cancelled_import_cannot_overwrite_the_next_request() {
    let mut app = app();
    let _ = open(&mut app, None);
    let _ = app.update(Message::Servers(ServersMessage::SubscriptionKeyChanged(
        "https://example.org/private".into(),
    )));
    let _ = submit(&mut app);
    let _ = close(&mut app);
    assert!(app.state().servers.subscription_editor.is_none());
    let _ = open(&mut app, None);
    let draft = app
        .state()
        .servers
        .subscription_editor
        .as_ref()
        .expect("draft");
    assert!(draft.key().is_empty());
    let _ = close(&mut app);
    let _ = update(&mut app, "https-b".into());
    let _ = refreshed(&mut app, 1, Err("late".into()));
    assert!(app.state().servers.subscription_busy);
    assert!(app.state().connection.log.is_empty());
    let _ = refreshed(&mut app, 2, Err("failure".into()));
    assert!(!app.state().servers.subscription_busy);
    let log = &app.state().connection.log;
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].level, LogLevel::Error);
    assert_eq!(
        log[0].message,
        format!("{}: failure", crate::i18n::s().subscription_failed)
    );
    assert_eq!(app.state().config.profiles.len(), 2);
}
