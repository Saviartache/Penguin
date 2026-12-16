//! Личные правила сохраняют исходные индексы при поиске и перемещении группы.

use uikit::Element;
use uikit::widgets::terminal::{self as table, grid, group};

use super::{found, row};
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;

pub(super) fn append<'a>(state: &'a State, pinned: bool, rows: &mut Vec<Element<'a, Message>>) {
    let rules = &state.config.routing.rules;
    let split = &state.split_tunnel;
    let t = crate::i18n::s();
    let first_manual = rules.partition_point(|rule| rule.pinned);
    let (indices, title, collapsed, toggle) = if pinned {
        (
            0..first_manual,
            t.pinned_rules,
            split.pinned_collapsed,
            SplitTunnelMessage::PinnedGroupToggled,
        )
    } else {
        (
            first_manual..rules.len(),
            t.manual_rules,
            split.manual_collapsed,
            SplitTunnelMessage::ManualGroupToggled,
        )
    };
    if indices.is_empty() {
        return;
    }
    let query = split.search.trim();
    if query.is_empty() {
        let fold = Some((collapsed, Message::SplitTunnel(toggle)));
        let line = group::heading(state.palette.primary, title, "", indices.len(), fold);
        rows.push(if pinned {
            group::band(line)
        } else {
            with_controls(state, line)
        });
        if collapsed {
            return;
        }
    }
    let all = query.is_empty() || table::matches(query, &[title]);
    let start = rows.len();
    for index in indices {
        let rule = &rules[index];
        if all || found(rule, query) {
            rows.push(row(state, index, rule));
        }
    }
    if !query.is_empty() && rows.len() > start {
        let line = group::heading(state.palette.primary, title, "", rows.len() - start, None);
        rows.insert(start, group::band(line));
    }
}

fn with_controls<'a>(
    state: &State,
    mut line: uikit::layout::Flex<'a, Message>,
) -> Element<'a, Message> {
    let t = crate::i18n::s();
    for (label, below) in [(t.move_up, false), (t.move_down, true)] {
        let event = state.manual_neighbor(below).map(|id| {
            Message::SplitTunnel(SplitTunnelMessage::ManualGroupMoved {
                subscription: id.into(),
                below,
            })
        });
        line = line.push(grid::command(label, event));
    }
    group::band(line)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::app::App;

    fn count(app: &App, pinned: bool) -> usize {
        let mut rows = Vec::new();
        append(app.state(), pinned, &mut rows);
        rows.len()
    }

    #[test]
    fn pinned_section_has_its_own_fold_and_search() {
        let mut app = App::online_for_test();
        app.state_mut().config.routing.rules = serde_json::from_value(json!([
            {"id":"p", "pinned":true, "when":{"domain":["pin.example"]}, "action":"block"},
            {"id":"q", "pinned":true, "when":{"dest_port":[80]}, "action":"direct"},
            {"id":"a", "when":{"domain":["other.example"]}, "action":"direct"}
        ]))
        .unwrap();
        let toggle = Message::SplitTunnel(SplitTunnelMessage::PinnedGroupToggled);
        assert_eq!(count(&app, true), 3);
        let _ = app.update(toggle.clone());
        assert_eq!(count(&app, true), 1);
        assert_eq!(count(&app, false), 2);
        app.state_mut().split_tunnel.search = "pin.example".into();
        assert_eq!(count(&app, true), 2);
        assert_eq!(count(&app, false), 0);
        let _ = app.update(toggle);
        app.state_mut().split_tunnel.search = crate::i18n::s().pinned_rules.into();
        assert_eq!(count(&app, true), 3);
        app.state_mut().split_tunnel.search.clear();
        assert_eq!(count(&app, true), 1);
        assert!(!app.state().dirty);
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
        assert_eq!(count(&app, true), 0);
        assert_eq!(count(&app, false), 3);
        let _ = app.update(toggle.clone());
        assert_eq!(count(&app, false), 1);
        app.state_mut().split_tunnel.search = "test.example".into();
        assert_eq!(count(&app, false), 2);
        let _ = app.update(toggle.clone());
        app.state_mut().split_tunnel.search = crate::i18n::s().manual_rules.into();
        assert_eq!(count(&app, false), 3);
        app.state_mut().split_tunnel.search = "missing.example".into();
        assert_eq!(count(&app, false), 0);
        app.state_mut().split_tunnel.search.clear();
        assert_eq!(count(&app, false), 1);
        let _ = app.update(toggle);
        assert_eq!(count(&app, false), 3);
        assert!(!app.state().dirty);
        assert!(app.state().writing.is_none());
    }
}
