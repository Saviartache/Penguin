//! Порядок групп сохраняется отдельно от черновика личных правил и общего режима.

use uikit::Task;

use crate::app::update::save;
use crate::app::{App, Message};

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
    use penguin_config::schema::SubscriptionSettings;
    use penguin_config::schema::routing::TunnelMode;
    use serde_json::json;

    use super::*;
    use crate::app::message::SplitTunnelMessage;

    fn move_group(app: &mut App, id: &str, below: bool) {
        let _ = app.update(Message::SplitTunnel(SplitTunnelMessage::ManualGroupMoved {
            subscription: id.into(),
            below,
        }));
    }

    #[test]
    fn moving_past_one_provider_at_a_time_keeps_unsaved_rules_private() {
        let mut app = App::online_for_test();
        let _ = app.update(Message::SplitTunnel(SplitTunnelMessage::ModeSelected(
            TunnelMode::Direct,
        )));
        let state = app.state_mut();
        state.config.routing.rules = serde_json::from_value(json!([{
            "id": "draft", "when": {"dest_port": [443]}, "action": "block"
        }]))
        .unwrap();
        assert!(state.dirty);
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
        assert_eq!(state.saved.routing.mode, TunnelMode::Tunnel);
        assert_eq!(state.config.routing.mode, TunnelMode::Direct);
        assert_eq!(state.config.routing.rules[0].id, "draft");
        assert!(state.dirty);
    }
}
