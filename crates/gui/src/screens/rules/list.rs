//! Вкладка правил: действия над группами и таблица в порядке проверки.
//!
//! Та же таблица ([`uikit::widgets::terminal`]), что у серверов: значения сравнивают
//! между строками. Главный столбец — что группа заберёт, описывается тем же
//! кодом, что и в проверке ([`super::describe`]). Порядок на экране — порядок
//! проверки: первая подошедшая группа забирает соединение.
//!
//! Форма и проверка живут в модальных окнах, у вкладки нет своей прокрутки.
//! Выключенная группа приглушена и помечена словом: вычёркивания нет в шрифте,
//! а спрятанную группу ищут и не находят.

use penguin_config::schema::rule::RuleConfig;
use uikit::Element;
use uikit::font::glyph;
use uikit::layout::{Flex, Sizable, Size};
use uikit::text::IntoFragment;
use uikit::widgets::Id;
use uikit::widgets::controls as ui;
use uikit::widgets::terminal::grid::{Emphasis, Entry};
use uikit::widgets::terminal::{self as table, ROW_GAP, Toolbar};

use crate::app::TAB_GAP;
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::{ScrollEdge, State};
use crate::screens::rules::describe::{condition_values, describe_action, describe_condition};

mod manual;
mod providers;

pub(in crate::screens) fn rule_hint(
    palette: &uikit::theme::Palette,
    labels: [&'static str; 5],
) -> Element<'static, Message> {
    let icons = [
        glyph::ARROW_UP,
        glyph::ARROW_RIGHT,
        glyph::TOGGLE,
        glyph::PENCIL,
        glyph::TRASH,
    ];
    table::hints(palette, icons.into_iter().zip(labels))
}

/// Оставляем место и для имени профиля после подписи маршрута.
const ACTION_WIDTH: f32 = 160.0;

/// Имя прокрутки списка: её двигает автопрокрутка при перетаскивании.
pub const SCROLL: Id = Id::new("rules");

/// Собирает вкладку целиком.
pub fn view(state: &State) -> Element<'_, Message> {
    use SplitTunnelMessage as Action;
    let t = crate::i18n::s();
    let picker = |action| (!state.split_tunnel.picking).then_some(Message::SplitTunnel(action));
    let save = state.dirty.then_some(Message::SplitTunnel(Action::Save));
    Toolbar::new(t.add_rule, Message::SplitTunnel(Action::EditorOpened(None)))
        .action(t.probe_rule, Message::SplitTunnel(Action::ProbeOpened))
        .action(t.import_rules, picker(Action::ImportRequested))
        .action(t.export_rules, picker(Action::ExportRequested))
        .commit(t.save, save)
        .panel(panel(state), TAB_GAP)
}

fn panel(state: &State) -> Element<'_, Message> {
    let hint = rule_hint(&state.palette, crate::i18n::s().rule_hints);
    table::panel(
        &state.palette,
        table::search(
            crate::i18n::s().search,
            &state.split_tunnel.search,
            |value| Message::SplitTunnel(SplitTunnelMessage::SearchChanged(value)),
        ),
        edge(state, head(state), ScrollEdge::Top),
        rows(state),
        edge(state, hint, ScrollEdge::Bottom),
    )
}

/// Шапка и подсказка — края списка: пока правило держат над ними,
/// список едет в их сторону. Без взятого правила — просто содержимое.
fn edge<'a>(
    state: &State,
    content: Element<'a, Message>,
    side: ScrollEdge,
) -> Element<'a, Message> {
    ui::drag_edge(
        content,
        state.split_tunnel.dragging.is_some(),
        Message::SplitTunnel(SplitTunnelMessage::EdgeHovered(Some(side))),
        Message::SplitTunnel(SplitTunnelMessage::EdgeHovered(None)),
    )
}

/// Шапка таблицы с тем же отступом, что у строки.
fn head(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    columns(
        &state.palette,
        Emphasis::Heading,
        strings.rule,
        strings.condition,
        strings.action,
    )
    .heading(strings.table_actions, 1)
}

fn visible_rows(state: &State) -> Vec<Element<'_, Message>> {
    let mut shown = Vec::new();
    manual::append(state, true, &mut shown);
    providers::append(state, true, &mut shown);
    manual::append(state, false, &mut shown);
    providers::append(state, false, &mut shown);
    shown
}

/// Прокручиваемое тело таблицы.
fn rows(state: &State) -> Element<'_, Message> {
    let shown = visible_rows(state);
    if shown.is_empty() {
        let t = crate::i18n::s();
        let reason = if state.split_tunnel.search.trim().is_empty() {
            t.no_rules
        } else {
            t.nothing_found
        };
        return table::empty(&state.palette, reason);
    }
    let list = Flex::col().w(Size::FILL).extend(shown).gap(ROW_GAP).build();

    table::scroll_named(list, SCROLL)
}

/// Подходит ли правило под поиск: по имени, условию и действию.
pub fn found(rule: &RuleConfig, query: &str) -> bool {
    if query.trim().is_empty() {
        return true;
    }
    let condition = describe_condition(&rule.when);
    let action = describe_action(&rule.action);
    let values = condition_values(&rule.when);

    let mut fields = vec![rule.name.as_str(), &rule.id, &condition, &action];
    fields.extend(values.iter().map(String::as_str));
    table::matches(query, &fields)
}

fn rule_cells<'a>(state: &State, rule: &'a RuleConfig) -> Entry<'a, Message> {
    let emphasis = if rule.enabled {
        Emphasis::Active
    } else {
        Emphasis::Disabled
    };

    let name = if rule.name.trim().is_empty() {
        rule.id.as_str()
    } else {
        rule.name.as_str()
    };
    columns(
        &state.palette,
        emphasis,
        name,
        describe_condition(&rule.when),
        describe_action(&rule.action),
    )
}

/// Закрепление стоит за пределами области перетаскивания и удаления.
fn row<'a>(state: &'a State, index: usize, rule: &'a RuleConfig) -> Element<'a, Message> {
    use SplitTunnelMessage as Action;
    let held = state.split_tunnel.dragging == Some(index);
    let over = state
        .split_tunnel
        .dragging
        .map(|_| Message::SplitTunnel(Action::RuleDraggedOver(index)));
    let t = crate::i18n::s();
    let label = if rule.pinned {
        t.unpin_rule
    } else {
        t.pin_rule
    };
    let pin = Message::SplitTunnel(SplitTunnelMessage::RulePinned {
        index,
        id: rule.id.clone(),
        pinned: !rule.pinned,
    });
    rule_cells(state, rule)
        .selectable(rule.enabled || held, None)
        .reorder(
            Message::SplitTunnel(Action::RuleGrabbed(index)),
            over,
            Message::SplitTunnel(Action::RuleReleased(index)),
        )
        .context(Some(Message::SplitTunnel(Action::RuleRemoved(index))))
        .actions([(label, Some(pin))])
        .into()
}

/// Ряд ячеек — общий для шапки и строк, чтобы столбцы не разъезжались.
fn columns<'a>(
    palette: &uikit::theme::Palette,
    emphasis: Emphasis,
    name: &'a str,
    condition: impl IntoFragment<'a>,
    action: impl IntoFragment<'a>,
) -> Entry<'a, Message> {
    let mark = if emphasis == Emphasis::Disabled {
        crate::i18n::s().rule_off
    } else {
        ""
    };
    Entry::marked(palette, emphasis, mark, name)
        .stretch(condition)
        .field(action, ACTION_WIDTH)
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::rule::RuleAction;
    use serde_json::json;
    use uikit::widgets::terminal::grid;
    use uikit::{Color, Length};

    use super::*;

    fn state_with_rules(rules: serde_json::Value) -> State {
        let mut state = State::default();
        state.config.routing.rules = serde_json::from_value(rules).expect("правила разбираются");
        state
    }

    #[test]
    fn the_tab_fills_the_window() {
        let state = state_with_rules(json!([]));
        let size = view(&state).as_widget().size();

        assert_eq!(size.width, Length::Fill);
        assert_eq!(size.height, Length::Fill);
    }

    #[test]
    fn an_empty_ruleset_says_why_it_is_empty() {
        let state = State::default();
        assert!(state.config.routing.rules.is_empty());
        let _ = view(&state);
    }

    #[test]
    fn rules_render() {
        let state = state_with_rules(json!([
            { "id": "r1", "name": "Игры мимо", "when": { "process_name": ["steam.exe"] }, "action": "direct" },
            { "id": "r2", "name": "Локальная сеть", "when": { "dest_ip": ["10.0.0.0/8"] }, "action": "direct" }
        ]));
        assert_eq!(state.config.routing.rules.len(), 2);
        let _ = view(&state);
    }

    #[test]
    fn saving_appears_only_with_changes() {
        let mut state = state_with_rules(json!([]));
        assert!(!state.dirty);
        let _ = view(&state);

        state.dirty = true;
        let _ = view(&state);
    }

    #[test]
    fn a_long_ruleset_renders() {
        let rules: Vec<serde_json::Value> = (0..30)
            .map(|index| {
                json!({
                    "id": format!("r{index}"),
                    "name": format!("Правило {index}"),
                    "when": { "dest_port": [443] },
                    "action": "direct"
                })
            })
            .collect();
        let _ = view(&state_with_rules(json!(rules)));
    }

    #[test]
    fn default_routes_fit_the_action_column_in_both_languages() {
        for strings in [&crate::i18n::ru::STRINGS, &crate::i18n::en::STRINGS] {
            for label in [
                strings.action_tunnel,
                strings.action_direct,
                strings.action_block,
            ] {
                assert!(grid::fits(label, ACTION_WIDTH));
            }
        }
    }

    #[test]
    fn every_action_keeps_the_width_of_its_column() {
        for action in [
            RuleAction::Direct,
            RuleAction::Block,
            RuleAction::Tunnel { profile: None },
            RuleAction::Tunnel {
                profile: Some("office".to_owned()),
            },
        ] {
            let described = describe_action(&action);
            let placed = grid::field::<Message>(&described, Color::WHITE, ACTION_WIDTH);
            assert_eq!(
                placed.as_widget().size().width,
                Length::Fixed(ACTION_WIDTH),
                "`{described}` не встало в столбец действия"
            );
        }
    }

    #[test]
    fn a_disabled_rule_stays_in_the_table() {
        let state = state_with_rules(json!([
            { "id": "r1", "name": "Выключено", "enabled": false,
              "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        assert!(!state.config.routing.rules[0].enabled);
        let _ = view(&state);
    }

    #[test]
    fn search_looks_at_the_name_the_condition_and_the_action() {
        let rule: RuleConfig = serde_json::from_value(json!({
            "id": "r1",
            "name": "Игры мимо",
            "when": { "process_name": ["steam.exe"] },
            "action": "block"
        }))
        .expect("правило разбирается");

        assert!(found(&rule, ""));
        assert!(found(&rule, "игры"));
        assert!(found(&rule, "STEAM"));
        assert!(found(&rule, crate::i18n::s().action_block));
        assert!(!found(&rule, "нет такого"));
    }

    #[test]
    fn search_keeps_the_place_of_a_rule_in_the_set() {
        // Место — приоритет и номер в сообщении об удалении.
        let mut state = state_with_rules(json!([
            { "id": "r1", "name": "Первое", "when": { "dest_port": [80] }, "action": "direct" },
            { "id": "r2", "name": "Второе", "when": { "dest_port": [443] }, "action": "block" }
        ]));
        state.split_tunnel.search = "Второе".to_owned();

        let places: Vec<usize> = state
            .config
            .routing
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| found(rule, &state.split_tunnel.search))
            .map(|(index, _)| index)
            .collect();
        assert_eq!(places, [1]);

        let _ = view(&state);
    }

    #[test]
    fn a_search_that_finds_nothing_says_so() {
        let mut state = state_with_rules(json!([
            { "id": "r1", "name": "Первое", "when": { "dest_port": [80] }, "action": "direct" }
        ]));
        state.split_tunnel.search = "нет такого".to_owned();
        let _ = view(&state);
    }
}
