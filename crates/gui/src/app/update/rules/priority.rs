//! Порядок в черновике совпадает с устойчивой сортировкой маршрутизатора.

use penguin_config::schema::rule::RuleConfig;

use crate::app::State;

pub(super) fn insert_first(state: &mut State, mut rule: RuleConfig) {
    let rules = &mut state.config.routing.rules;
    let split = rules.partition_point(|r| r.pinned);
    let (index, group) = if rule.pinned {
        state.split_tunnel.pinned_collapsed = false;
        (0, &rules[..split])
    } else {
        state.split_tunnel.manual_collapsed = false;
        (split, &rules[split..])
    };
    rule.priority = group.iter().map(|r| r.priority).min().unwrap_or(0);
    rules.insert(index, rule);
    state.split_tunnel.last_click = None;
}

pub(super) fn pin(state: &mut State, index: usize, id: &str, pinned: bool) {
    let rules = &mut state.config.routing.rules;
    let split = &mut state.split_tunnel;
    if split.dragging.is_some()
        || !rules
            .get(index)
            .is_some_and(|r| r.id == id && r.pinned != pinned)
    {
        return;
    }
    let mut rule = rules.remove(index);
    rule.pinned = pinned;
    insert_first(state, rule);
    state.dirty = true;
    tracing::debug!(
        stage = "rule_pin",
        changed = true,
        "изменён приоритет правила"
    );
}

/// Равный приоритет у места назначения сохраняет видимый порядок при загрузке.
pub(super) fn move_rule(rules: &mut [RuleConfig], from: usize, to: usize) -> bool {
    if from == to
        || from >= rules.len()
        || to >= rules.len()
        || rules[from].pinned != rules[to].pinned
    {
        return false;
    }
    rules[from].priority = rules[to].priority;
    if from < to {
        rules[from..=to].rotate_left(1);
    } else {
        rules[to..=from].rotate_right(1);
    }
    true
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::app::App;
    use crate::app::message::{Message, SplitTunnelMessage};

    fn app() -> App {
        let mut app = App::online_for_test();
        app.state_mut().config.routing.rules = serde_json::from_value(json!([
            {"id":"p", "pinned":true, "priority":10, "when":{"domain":["test.example"]}, "action":"block"},
            {"id":"r", "priority":-4, "when":{"dest_port":[80]}, "action":"direct"},
            {"id":"s", "priority":9, "when":{"dest_port":[443]}, "action":"tunnel"}
        ]))
        .unwrap();
        app
    }

    #[test]
    fn pin_changes_only_the_draft_and_rejects_stale_clicks() {
        let mut app = app();
        let event = Message::SplitTunnel(SplitTunnelMessage::RulePinned {
            index: 2,
            id: "s".into(),
            pinned: true,
        });
        app.state_mut().split_tunnel.pinned_collapsed = true;
        let _ = app.update(event.clone());
        let _ = app.update(event);
        let state = app.state();
        let rules = &state.config.routing.rules;
        assert_eq!(rules[0].id, "s");
        assert!(rules[0].pinned && rules[1].pinned && !rules[2].pinned);
        assert!(rules.is_sorted_by_key(RuleConfig::order_key));
        assert!(!state.split_tunnel.pinned_collapsed);
        assert!(state.dirty && state.writing.is_none());
        assert!(state.saved.routing.rules.is_empty());
        pin(app.state_mut(), 0, "s", false);
        let rules = &app.state().config.routing.rules;
        assert_eq!(rules[1].id, "s");
        assert!(!rules[1].pinned);
        assert!(rules.is_sorted_by_key(RuleConfig::order_key));
    }

    #[test]
    fn moving_stays_within_a_section_and_survives_sorting() {
        let mut app = app();
        let rules = &mut app.state_mut().config.routing.rules;
        assert!(!move_rule(rules, 0, 1));
        assert!(move_rule(rules, 2, 1));
        assert_eq!(rules[1].id, "s");
        assert!(rules.is_sorted_by_key(RuleConfig::order_key));
    }

    #[test]
    fn new_exception_can_be_pinned_before_saving() {
        let mut app = app();
        for action in [
            SplitTunnelMessage::EditorOpened(None),
            SplitTunnelMessage::PinNewRule(true),
            SplitTunnelMessage::DraftEntryChanged("other.example".into()),
            SplitTunnelMessage::DraftEntrySubmitted,
            SplitTunnelMessage::DraftSaved,
        ] {
            let _ = app.update(Message::SplitTunnel(action));
        }
        let rules = &app.state().config.routing.rules;
        assert_eq!(rules.len(), 4);
        assert!(rules[0].pinned);
        assert_eq!(rules[1].id, "p");
        assert!(rules.is_sorted_by_key(RuleConfig::order_key));
    }

    #[test]
    fn editing_preserves_pins_and_new_rules_start_the_regular_group() {
        let mut app = app();
        for action in [
            SplitTunnelMessage::EditorOpened(Some(0)),
            SplitTunnelMessage::DraftNameChanged("Pinned".into()),
            SplitTunnelMessage::DraftSaved,
            SplitTunnelMessage::EditorOpened(None),
            SplitTunnelMessage::DraftEntryChanged("other.example".into()),
            SplitTunnelMessage::DraftEntrySubmitted,
            SplitTunnelMessage::DraftSaved,
            SplitTunnelMessage::Save,
        ] {
            let _ = app.update(Message::SplitTunnel(action));
        }
        let rules = &app.state().saved.routing.rules;
        assert_eq!(rules.len(), 4);
        assert!(rules[0].pinned);
        assert_eq!(rules[0].name, "Pinned");
        assert!(!rules[1].pinned);
        assert_eq!(rules[2].id, "r");
        assert!(rules.is_sorted_by_key(RuleConfig::order_key));
    }
}
