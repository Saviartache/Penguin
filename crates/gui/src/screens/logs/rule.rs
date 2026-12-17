//! Окно «Правило для соединения»: что ловить, в какую группу и куда.
//!
//! Сверху — соединение и нынешнее решение, под чертой — сетка: подписи одной
//! колонкой слева, выбор справа, по строке на вопрос.
//! Группа стоит перед «куда»: у существующей группы действие своё и
//! показано словом, выбирают его только новой.

use uikit::layout::{Flex, gap};
use uikit::text::short_path as shorten;
use uikit::tokens::type_scale;
use uikit::widgets::{
    ButtonGroup, Checkbox, Label, Modal, Select, action_row, form, terminal as table,
};
use uikit::{Alignment, Element};

use crate::app::message::{LogsMessage, Message};
use crate::app::state::State;
use crate::forms::flow::{FlowRule, widths};
use crate::forms::rule::Action;

/// Ширина окна — как у окна группы.
const WIDTH: f32 = 620.0;

/// Ширина колонки подписей: «ПРИЛОЖЕНИЕ» целиком и воздух до выбора.
const LABEL_WIDTH: f32 = 120.0;

/// Наибольшая длина пути приложения в знаках.
const PATH_WIDTH: usize = 56;

/// Собирает окно.
pub fn view<'a>(state: &'a State, window: &'a FlowRule) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let palette = &state.palette;
    let rules = &state.config.routing.rules;
    let groups = window.groups(rules);

    let action: Element<'_, Message> = match window
        .target
        .and_then(|target| groups.iter().find(|(at, _, _)| *at == target))
    {
        // У существующей группы действие своё.
        Some((_, _, action)) => Label::muted(action.label()).size(type_scale::BODY).into(),
        None => ButtonGroup::choices(Action::choices(), window.action, |action| {
            Message::Logs(LogsMessage::ActionSelected(action))
        })
        .into(),
    };

    let grid = Flex::col()
        .push_auto(form::labeled(
            strings.catch_address,
            LABEL_WIDTH,
            address(window),
        ))
        .push_auto(form::labeled(strings.catch_app, LABEL_WIDTH, app(window)))
        .push_auto(form::labeled(
            strings.into_group,
            LABEL_WIDTH,
            target(window, &groups),
        ))
        .push_auto(form::labeled(strings.action, LABEL_WIDTH, action))
        .gap(gap::SM)
        .build();

    let mut form = Flex::col()
        .push_auto(connection(state, window))
        .push_auto(table::divider(palette))
        .push_auto(grid)
        .gap(gap::MD);
    if state.dirty {
        form = form.push_auto(Label::new(strings.save_all_rules));
    }

    let mut modal = Modal::new(form.build())
        .title(strings.flow_rule)
        .max_width(WIDTH)
        .on_dismiss(Message::Logs(LogsMessage::RuleClosed));
    if !window.is_empty() {
        modal = modal.on_enter(Message::Logs(LogsMessage::RuleSaved));
    }
    modal.into()
}

/// Соединение и нынешнее решение: что именно меняют.
fn connection<'a>(state: &'a State, window: &'a FlowRule) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let flow = &window.flow;
    let who = flow.process.as_deref().unwrap_or("?");
    let reason = decision_label(state, flow.rule.as_deref());

    // Без стрелки: её нет в шрифте, и запасной знак налезал на адрес.
    let route = Flex::row()
        .push_auto(Label::new(who))
        .push_auto(Label::muted(&flow.target).size(type_scale::BODY))
        .gap(gap::LG)
        .align(Alignment::Center)
        .build();

    Flex::col()
        .push_auto(route)
        .push_auto(Label::caption(format!(
            "{} {} · {reason}",
            strings.decided_now,
            flow.action().label()
        )))
        .gap(gap::XS)
        .build()
}

fn decision_label<'a>(state: &'a State, id: Option<&'a str>) -> &'a str {
    let Some(id) = id else {
        return crate::i18n::s().global_mode;
    };
    if let Some(rule) = state.saved.routing.rules.iter().find(|r| r.id == id) {
        return if rule.name.is_empty() { id } else { &rule.name };
    }
    if id.starts_with("subscription/") {
        return crate::i18n::s().provider_rules;
    }
    id
}

/// Адрес: флажок с самим адресом; у домена — ещё выбор ширины.
fn address(window: &FlowRule) -> Element<'_, Message> {
    let options = widths(window.flow.host());
    let check = |label: String| {
        Checkbox::new(label, window.catch_host)
            .on_toggle(|on| Message::Logs(LogsMessage::CatchHost(on)))
    };
    if options.len() == 1 {
        return check(window.flow.host().to_owned()).into();
    }

    let chosen = window.width.min(options.len().saturating_sub(1));
    let width = Select::keyed(options.into_iter().enumerate(), Some(chosen), |at| {
        Message::Logs(LogsMessage::WidthSelected(at))
    });
    action_row![check(String::new()), width].into()
}

/// Приложение: флажок с именем, путь — под ним, с отступом флажка.
fn app(window: &FlowRule) -> Element<'_, Message> {
    let name = window
        .flow
        .process
        .clone()
        .unwrap_or_else(|| "?".to_owned());
    let (check, path) = match window.app() {
        Some(path) => (
            Checkbox::new(name, window.catch_app)
                .on_toggle(|on| Message::Logs(LogsMessage::CatchApp(on))),
            shorten(path, PATH_WIDTH),
        ),
        // Без пути правило приложение не узнает — флажок не нажимается.
        None => (
            Checkbox::new(name, false),
            crate::i18n::s().path_unknown.to_owned(),
        ),
    };

    check.description(path)
}

/// Новая группа или одна из тех, что добавленное расширит.
fn target<'a>(window: &FlowRule, groups: &[(usize, &str, Action)]) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let fresh = (None, strings.new_group.to_owned());
    let choices = std::iter::once(fresh).chain(
        groups
            .iter()
            .map(|(index, name, action)| (Some(*index), format!("{name} · {}", action.label()))),
    );
    let selector = Select::keyed(choices, Some(window.target), |target| {
        Message::Logs(LogsMessage::TargetSelected(target))
    });
    if window.target.is_some() {
        return selector.into();
    }
    let pin = Checkbox::new(strings.pin_rule, window.pinned)
        .on_toggle(|on| Message::Logs(LogsMessage::PinNewRule(on)));
    action_row![selector, pin].into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forms::flow::Flow;

    fn window(path: Option<&str>) -> FlowRule {
        FlowRule::new(Flow {
            target: "www.tm.trafficmanager.net:443".to_owned(),
            process: Some("CloudMounter".to_owned()),
            process_path: path.map(str::to_owned),
            decision: "proxy[hysteria]".to_owned(),
            rule: None,
        })
    }

    #[test]
    fn provider_category_is_distinct_from_unmatched_traffic() {
        let state = State::default();
        let t = crate::i18n::s();
        assert_eq!(
            decision_label(&state, Some("subscription/a/2")),
            t.provider_rules
        );
        assert_eq!(decision_label(&state, None), t.global_mode);
        assert_eq!(decision_label(&state, Some("removed")), "removed");
    }

    #[test]
    fn renders_with_and_without_a_path() {
        let state = State::default();
        let _ = view(
            &state,
            &window(Some(
                "/Applications/CloudMounter.app/Contents/MacOS/CloudMounter",
            )),
        );
        let _ = view(&state, &window(None));
    }

    #[test]
    fn renders_for_an_existing_group() {
        let mut state = State::default();
        state.config.routing.rules = serde_json::from_value(serde_json::json!([
            { "id": "r1", "name": "Облака", "when": { "domain_suffix": ["a.example"] }, "action": "direct" }
        ]))
        .expect("правила разбираются");
        let mut window = window(None);
        window.target = Some(0);
        let _ = view(&state, &window);
    }
}
