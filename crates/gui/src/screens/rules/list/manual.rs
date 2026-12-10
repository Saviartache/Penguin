//! Личные правила сохраняют исходные индексы при поиске и перемещении группы.

use iced::Element;

use super::{found, row};
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;
use crate::screens::table::{self, action, group};

pub(super) fn append<'a>(state: &'a State, rows: &mut Vec<Element<'a, Message>>) {
    let rules = &state.config.routing.rules;
    if rules.is_empty() {
        return;
    }
    let query = state.split_tunnel.search.trim();
    let all = query.is_empty() || table::matches(query, &[crate::i18n::s().manual_rules]);
    if all {
        rows.push(header(state, rules.len()));
        if query.is_empty() && state.split_tunnel.manual_collapsed {
            return;
        }
    }
    let start = rows.len();
    for (index, rule) in rules.iter().enumerate() {
        if all || found(rule, query) {
            rows.push(row(state, index, rule));
        }
    }
    if !all && rows.len() > start {
        rows.insert(start, header(state, rows.len() - start));
    }
}

fn header(state: &State, count: usize) -> Element<'_, Message> {
    let t = crate::i18n::s();
    let split = &state.split_tunnel;
    let fold = split.search.trim().is_empty().then_some((
        split.manual_collapsed,
        Message::SplitTunnel(SplitTunnelMessage::ManualGroupToggled),
    ));
    let mut line = group::heading(state, t.manual_rules, count, fold);
    for (label, below) in [(t.move_up, false), (t.move_down, true)] {
        if let Some(id) = state.manual_neighbor(below) {
            let event = SplitTunnelMessage::ManualGroupMoved {
                subscription: id.into(),
                below,
            };
            line = line.push_auto(action(label, 96.0, Message::SplitTunnel(event)));
        }
    }
    line.build()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::app::App;

    fn count(app: &App) -> usize {
        let mut rows = Vec::new();
        append(app.state(), &mut rows);
        rows.len()
    }

    #[test]
    fn search_temporarily_opens_personal_rules_without_changing_their_fold() {
        let mut app = App::online_for_test();
        app.state_mut().config.routing.rules = serde_json::from_value(json!([
            {"id":"a", "when":{"dest_port":[80]}, "action":"direct"},
            {"id":"b", "when":{"domain":["test.example"]}, "action":"block"}
        ]))
        .unwrap();
        let toggle = Message::SplitTunnel(SplitTunnelMessage::ManualGroupToggled);
        assert_eq!(count(&app), 3);
        let _ = app.update(toggle.clone());
        assert_eq!(count(&app), 1);
        app.state_mut().split_tunnel.search = "test.example".into();
        assert_eq!(count(&app), 2);
        let _ = app.update(toggle.clone());
        app.state_mut().split_tunnel.search = crate::i18n::s().manual_rules.into();
        assert_eq!(count(&app), 3);
        app.state_mut().split_tunnel.search = "missing.example".into();
        assert_eq!(count(&app), 0);
        app.state_mut().split_tunnel.search.clear();
        assert_eq!(count(&app), 1);
        let _ = app.update(toggle);
        assert_eq!(count(&app), 3);
        assert!(!app.state().dirty);
        assert!(app.state().writing.is_none());
    }
}
