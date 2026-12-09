use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_core::state::TunnelState;

use super::*;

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
