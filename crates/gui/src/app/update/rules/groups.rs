//! Настройки подписок сохраняются отдельно от черновика личных правил.

use iced::Task;
use penguin_config::schema::routing::TunnelMode;

use crate::app::update::save;
use crate::app::{App, Message};

pub(super) fn set_fallback(app: &mut App, id: &str, mode: Option<TunnelMode>) -> Task<Message> {
    let state = app.state_mut();
    if !state.can_edit_subscription()
        || state.active_rule_provider().map(|(active, _)| active) != Some(id)
    {
        return Task::none();
    }
    let Some(settings) = state.config.subscriptions.get_mut(id) else {
        return Task::none();
    };
    if settings.fallback_override == mode {
        return Task::none();
    }
    settings.fallback_override = mode;
    tracing::debug!(
        stage = "rule_fallback",
        changed = true,
        "изменён маршрут после всех правил"
    );
    save(app)
}

pub(super) fn move_manual(app: &mut App, id: &str, below: bool) -> Task<Message> {
    let state = app.state_mut();
    if state.manual_neighbor(below) != Some(id) {
        return Task::none();
    }
    let Some(settings) = state.config.subscriptions.get_mut(id) else {
        return Task::none();
    };
    settings.rules_before_manual = below;
    tracing::debug!(
        stage = "rule_order",
        changed = true,
        "изменён порядок групп правил"
    );
    save(app)
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::outbound::RawOutbound;
    use penguin_config::schema::profile::Profile;
    use penguin_config::schema::{SubscriptionRouting, SubscriptionSettings};
    use serde_json::json;

    use super::*;
    use crate::app::message::SplitTunnelMessage;

    fn select(app: &mut App, id: &str, mode: Option<TunnelMode>) {
        let _ = app.update(Message::SplitTunnel(SplitTunnelMessage::FallbackSelected {
            subscription: id.into(),
            mode,
        }));
    }

    #[test]
    fn fallback_only_edits_the_active_subscription_and_preserves_pending_rules() {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        for id in ["a", "b"] {
            let mut profile = Profile::new(id, id, RawOutbound::new("vless", json!({})));
            profile.subscription = Some(id.into());
            state.config.profiles.push(profile);
            state.config.set_subscription(
                id.into(),
                SubscriptionSettings {
                    use_routing: true,
                    routing: Some(SubscriptionRouting::default()),
                    ..Default::default()
                },
            );
        }
        state.config.active_profile = Some("a".into());
        state.config.routing.mode = TunnelMode::Block;
        state.dirty = true;
        let direct = Some(TunnelMode::Direct);
        select(&mut app, "a", direct);
        app.state_mut().config.routing.mode = TunnelMode::Direct;
        select(&mut app, "b", direct);
        app.state_mut().servers.subscription_busy = true;
        select(&mut app, "a", direct);
        app.state_mut().servers.subscription_busy = false;
        select(&mut app, "a", None);
        assert!(app.state().writing.is_none());

        for mode in [
            direct,
            Some(TunnelMode::Block),
            Some(TunnelMode::Tunnel),
            None,
        ] {
            select(&mut app, "a", mode);
            let state = app.state();
            assert_eq!(state.saved.subscriptions["a"].fallback_override, mode);
            assert_eq!(state.saved.subscriptions["b"].fallback_override, None);
            assert_eq!(state.effective_mode(), mode.unwrap_or(TunnelMode::Tunnel));
            assert_eq!(state.saved.routing.mode, TunnelMode::Tunnel);
            assert!(state.dirty);
        }
    }

    fn move_group(app: &mut App, id: &str, below: bool) {
        let _ = app.update(Message::SplitTunnel(SplitTunnelMessage::ManualGroupMoved {
            subscription: id.into(),
            below,
        }));
    }

    #[test]
    fn moving_past_one_provider_at_a_time_keeps_unsaved_rules_private() {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        state.config.routing.rules = serde_json::from_value(json!([{
            "id": "draft", "when": {"dest_port": [443]}, "action": "block"
        }]))
        .unwrap();
        state.dirty = true;
        for id in ["a", "b", "c"] {
            state.config.set_subscription(
                id.into(),
                SubscriptionSettings {
                    use_routing: id != "b",
                    ..Default::default()
                },
            );
        }
        assert_eq!(state.manual_neighbor(false), None);
        assert_eq!(state.manual_neighbor(true), Some("a"));
        move_group(&mut app, "c", true);
        app.state_mut().servers.subscription_busy = true;
        move_group(&mut app, "a", true);
        app.state_mut().servers.subscription_busy = false;
        app.state_mut().split_tunnel.search = "a".into();
        move_group(&mut app, "a", true);
        assert!(app.state().writing.is_none());
        app.state_mut().split_tunnel.search.clear();

        move_group(&mut app, "a", true);
        assert_eq!(app.state().manual_neighbor(false), Some("a"));
        assert_eq!(app.state().manual_neighbor(true), Some("c"));
        assert!(app.state().saved.subscriptions["a"].rules_before_manual);
        move_group(&mut app, "c", true);
        assert_eq!(app.state().manual_neighbor(true), None);
        assert!(app.state().saved.subscriptions["c"].rules_before_manual);
        move_group(&mut app, "c", false);
        let state = app.state();
        assert!(!state.saved.subscriptions["c"].rules_before_manual);
        assert!(state.saved.subscriptions["a"].rules_before_manual);
        assert!(!state.saved.subscriptions["b"].rules_before_manual);
        assert!(state.saved.routing.rules.is_empty());
        assert_eq!(state.config.routing.rules[0].id, "draft");
        assert!(state.dirty);
    }
}
