//! Правка правил раздельного тоннелирования.
//!
//! Личные правила сохраняются по «Сохранить», настройки подписки — сразу.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use iced::Task;
use iced::widget::scrollable::AbsoluteOffset;
use penguin_config::export::{Exported, to_surge};
use penguin_config::import::{Imported, parse_surge};
use penguin_config::schema::rule::RuleConfig;
use penguin_ipc::schema::{LogLevel, Request};

use crate::app::App;
use crate::app::message::{FileFailure, Message, SplitTunnelMessage};
use crate::app::state::{RuleClick, ScrollEdge, SplitTunnelState};
use crate::app::update::{request, save_rules};
use crate::forms::rule;
use crate::screens::rules::list;

mod groups;
mod priority;

/// Предел между щелчками двойного: системный по умолчанию на macOS и Windows — около 0,5 с.
const DOUBLE_CLICK: Duration = Duration::from_millis(450);

/// Шаг автопрокрутки за такт [`AUTO_SCROLL_TICK`]: около десяти строк в секунду.
const SCROLL_STEP: f32 = 12.0;

/// Такт автопрокрутки.
pub const AUTO_SCROLL_TICK: Duration = Duration::from_millis(40);

/// Имя файла, предлагаемое окном сохранения.
const EXPORT_FILE_NAME: &str = "penguin-rules.conf";

impl FileFailure {
    fn message(self, operation: &str) -> String {
        match self {
            Self::Dialog => crate::i18n::s().pick_failed.into(),
            Self::Io(kind) => format!("{operation}: {kind}"),
            Self::Interrupted => format!("{operation}: {}", ErrorKind::Interrupted),
        }
    }
}

/// Разбирает экран правил.
pub fn handle(app: &mut App, message: SplitTunnelMessage) -> Task<Message> {
    match message {
        SplitTunnelMessage::ModeSelected(mode) => {
            if app.state().config.routing.mode != mode {
                app.state_mut().config.routing.mode = mode;
                app.state_mut().dirty = true;
            }
            Task::none()
        }
        SplitTunnelMessage::ManualGroupToggled | SplitTunnelMessage::PinnedGroupToggled => {
            let split = &mut app.state_mut().split_tunnel;
            if split.search.trim().is_empty() {
                let folded = if matches!(message, SplitTunnelMessage::PinnedGroupToggled) {
                    &mut split.pinned_collapsed
                } else {
                    &mut split.manual_collapsed
                };
                *folded = !*folded;
            }
            Task::none()
        }
        SplitTunnelMessage::RulePinned { index, id, pinned } => {
            priority::pin(app.state_mut(), index, &id, pinned);
            Task::none()
        }
        SplitTunnelMessage::FallbackSelected { subscription, mode } => {
            groups::set_fallback(app, &subscription, mode)
        }
        SplitTunnelMessage::ManualGroupMoved {
            subscription,
            below,
        } => groups::move_manual(app, &subscription, below),
        SplitTunnelMessage::RuleGrabbed(index) => {
            let split = &mut app.state_mut().split_tunnel;
            split.dragging = Some(index);
            split.pressed = Some(index);
            split.edge = None;
            Task::none()
        }
        SplitTunnelMessage::EdgeHovered(edge) => {
            app.state_mut().split_tunnel.edge = edge;
            Task::none()
        }
        SplitTunnelMessage::AutoScroll => auto_scroll(&app.state().split_tunnel),
        SplitTunnelMessage::RuleDraggedOver(to) => {
            dragged_over(app, to);
            Task::none()
        }
        SplitTunnelMessage::RuleReleased(index) => released(app, index, Instant::now()),
        SplitTunnelMessage::ProviderRuleToggled {
            subscription,
            index,
            name,
            enabled,
        } => toggle_provider_rule(app, &subscription, index, &name, enabled),
        SplitTunnelMessage::SearchChanged(value) => {
            app.state_mut().split_tunnel.search = value;
            Task::none()
        }
        SplitTunnelMessage::RuleRemoved(index) => {
            let rules = &mut app.state_mut().config.routing.rules;
            if index < rules.len() {
                rules.remove(index);
                app.state_mut().dirty = true;
            }
            Task::none()
        }
        SplitTunnelMessage::ProbeOpened | SplitTunnelMessage::ProbeClosed => {
            let split = &mut app.state_mut().split_tunnel;
            split.probe_open = matches!(message, SplitTunnelMessage::ProbeOpened);
            invalidate_probe(split);
            Task::none()
        }
        SplitTunnelMessage::ProbeDestinationChanged(value) => {
            let split = &mut app.state_mut().split_tunnel;
            split.probe_destination = value;
            invalidate_probe(split);
            Task::none()
        }
        SplitTunnelMessage::ProbeProcessChanged(value) => {
            let split = &mut app.state_mut().split_tunnel;
            split.probe_process = value;
            invalidate_probe(split);
            Task::none()
        }
        SplitTunnelMessage::ProbeRequested => probe(app),
        SplitTunnelMessage::EditorOpened(index) => open_editor(app, index),
        SplitTunnelMessage::EditorClosed => {
            app.state_mut().split_tunnel.editor = None;
            Task::none()
        }
        SplitTunnelMessage::AppSearchChanged(value) => {
            app.state_mut().split_tunnel.app_search = value;
            Task::none()
        }
        SplitTunnelMessage::AppToggled(path, checked) => {
            if let Some(draft) = app.state_mut().split_tunnel.editor.as_mut() {
                draft.toggle_process(&path, checked);
            }
            Task::none()
        }
        SplitTunnelMessage::AppPickRequested => pick(app),
        SplitTunnelMessage::AppPicked(picked) => picked_file(app, picked),
        SplitTunnelMessage::DraftNameChanged(value) => {
            if let Some(draft) = app.state_mut().split_tunnel.editor.as_mut() {
                draft.name = value;
            }
            Task::none()
        }
        SplitTunnelMessage::DraftSectionSelected(section) => {
            let split = &mut app.state_mut().split_tunnel;
            split.section = section;
            split.entry.clear();
            Task::none()
        }
        SplitTunnelMessage::DraftEntryChanged(value) => {
            app.state_mut().split_tunnel.entry = value;
            Task::none()
        }
        SplitTunnelMessage::DraftEntrySubmitted => {
            let split = &mut app.state_mut().split_tunnel;
            if let Some(draft) = split.editor.as_mut() {
                // Непонятое остаётся в поле: его поправят, а не наберут заново.
                split.entry = draft.add(&split.entry);
            }
            Task::none()
        }
        SplitTunnelMessage::DraftValueRemoved(value) => {
            if let Some(draft) = app.state_mut().split_tunnel.editor.as_mut() {
                draft.remove(&value);
            }
            Task::none()
        }
        SplitTunnelMessage::DraftActionSelected(action) => {
            if let Some(draft) = app.state_mut().split_tunnel.editor.as_mut() {
                draft.action = action;
            }
            Task::none()
        }
        SplitTunnelMessage::PinNewRule(pinned) => {
            if let Some(draft) = app.state_mut().split_tunnel.editor.as_mut()
                && draft.index.is_none()
            {
                draft.pinned = pinned;
            }
            Task::none()
        }
        SplitTunnelMessage::DraftNetworkSelected(network) => {
            if let Some(draft) = app.state_mut().split_tunnel.editor.as_mut() {
                draft.network = network;
            }
            Task::none()
        }
        SplitTunnelMessage::DraftSaved => save_draft(app),
        SplitTunnelMessage::GeoIpSent(result) => {
            let state = app.state_mut();
            state.split_tunnel.sending_geoip = false;
            state.split_tunnel.geoip_sent = result.is_ok();
            if result.is_err() {
                state
                    .connection
                    .push_log(LogLevel::Error, crate::i18n::s().geoip_not_sent.into());
            }
            Task::none()
        }
        SplitTunnelMessage::ImportRequested => import(app),
        SplitTunnelMessage::Imported(result) => imported(app, result),
        SplitTunnelMessage::ExportRequested => export(app),
        SplitTunnelMessage::Exported(result) => {
            let state = app.state_mut();
            state.split_tunnel.picking = false;
            match result {
                Ok(None) => {}
                Ok(Some(report)) => state.connection.push_log(LogLevel::Info, report),
                Err(error) => state.connection.push_log(
                    LogLevel::Error,
                    error.message(crate::i18n::s().export_failed),
                ),
            }
            Task::none()
        }
        SplitTunnelMessage::Save => save_rules(app),
    }
}

fn toggle_provider_rule(
    app: &mut App,
    id: &str,
    index: usize,
    name: &str,
    enabled: bool,
) -> Task<Message> {
    let state = app.state_mut();
    if !state.can_edit_subscription() {
        return Task::none();
    }
    let Some(rule) = state
        .config
        .subscriptions
        .get_mut(id)
        .filter(|s| s.use_routing)
        .and_then(|s| s.routing.as_mut())
        .and_then(|r| r.rules.get_mut(index))
        .filter(|rule| rule.name == name && rule.enabled != enabled)
    else {
        return Task::none();
    };
    rule.enabled = enabled;
    // Сохраняются настройки подписки. Личные правила остаются в черновике.
    super::commands::save(app)
}

/// Передаёт службе базу GeoIP, если правилам она нужна; раз за запуск.
pub fn send_geoip(app: &mut App) -> Task<Message> {
    let state = app.state_mut();
    if state.split_tunnel.geoip_sent
        || state.split_tunnel.sending_geoip
        || !crate::geoip::wanted(&state.config.routing.rules)
    {
        return Task::none();
    }
    state.split_tunnel.sending_geoip = true;
    Task::perform(crate::geoip::send_to_service(), |result| {
        Message::SplitTunnel(SplitTunnelMessage::GeoIpSent(result))
    })
}

fn invalidate_probe(split: &mut SplitTunnelState) {
    split.probe_serial = split.probe_serial.wrapping_add(1);
    split.probe_result = None;
}

fn probe(app: &mut App) -> Task<Message> {
    let state = &mut app.state_mut().split_tunnel;
    if state.probe_destination.trim().is_empty() {
        return Task::none();
    }

    invalidate_probe(state);
    let process = Some(state.probe_process.trim().to_owned()).filter(|value| !value.is_empty());

    let query = Request::Explain {
        destination: state.probe_destination.trim().to_owned(),
        process,
        udp: false,
    };
    request(app, query)
}

/// Открывает правило, которое можно показать в форме, и обновляет список приложений.
fn open_editor(app: &mut App, index: Option<usize>) -> Task<Message> {
    let draft = match index {
        Some(index) => {
            let rules = &app.state().config.routing.rules;
            rules.get(index).and_then(|found| rule::load(index, found))
        }
        None => Some(rule::Draft::default()),
    };
    let Some(draft) = draft else {
        return Task::none();
    };

    // Открывается то, что в группе есть: правят обычно его.
    let section = rule::Section::ALL
        .into_iter()
        .find(|section| !draft.values(*section).is_empty())
        .unwrap_or_default();

    let split = &mut app.state_mut().split_tunnel;
    split.editor = Some(draft);
    split.section = section;
    split.app_search.clear();
    split.entry.clear();
    request(app, Request::ListProcesses)
}

/// Показывает окно выбора файла; второе поверх первого не открывается.
fn pick(app: &mut App) -> Task<Message> {
    let split = &mut app.state_mut().split_tunnel;
    if split.picking {
        return Task::none();
    }
    split.picking = true;

    Task::perform(pick_program(), |picked| {
        Message::SplitTunnel(SplitTunnelMessage::AppPicked(picked))
    })
}

fn picked_file(app: &mut App, picked: Result<Option<String>, FileFailure>) -> Task<Message> {
    let split = &mut app.state_mut().split_tunnel;
    split.picking = false;

    match picked {
        // Закрыл окно без выбора — не ошибка.
        Ok(None) => {}
        Ok(Some(path)) => {
            // Окно правила могли закрыть, пока искали файл.
            if let Some(draft) = split.editor.as_mut() {
                draft.toggle_process(&path, true);
            }
            // Поиск спрятал бы выбранное: кнопку жмут, когда он ничего не нашёл.
            split.app_search.clear();
        }
        Err(error) => app
            .state_mut()
            .connection
            .push_log(LogLevel::Error, error.message(crate::i18n::s().pick_failed)),
    }
    Task::none()
}

/// Ставит группу из окна правки в набор; сохраняет только «Сохранить».
fn save_draft(app: &mut App) -> Task<Message> {
    let Some(draft) = app.state().split_tunnel.editor.clone() else {
        return Task::none();
    };
    if store_draft(app, &draft) {
        // Окно закрывается сразу, иначе черновик выглядит ещё не сохранённым.
        app.state_mut().split_tunnel.editor = None;
    }
    Task::none()
}

/// Новое правило открывает свою группу, правленое сохраняет место и закрепление.
pub fn store_draft(app: &mut App, draft: &rule::Draft) -> bool {
    let rules = &app.state().config.routing.rules;
    let previous = draft.index.and_then(|index| rules.get(index));
    let id = previous.map_or_else(|| rule::unique_id(rules), |found| found.id.clone());

    let Some(mut built) = draft.build(id) else {
        return false;
    };
    if let Some(index) = draft.index {
        let Some(previous) = previous else {
            return false;
        };
        built.enabled = previous.enabled;
        built.priority = previous.priority;
        built.pinned = previous.pinned;
        app.state_mut().config.routing.rules[index] = built;
    } else {
        priority::insert_first(app.state_mut(), built);
    }
    app.state_mut().dirty = true;
    true
}

/// Показывает окно выбора списка; окно выбора одно на экран.
fn import(app: &mut App) -> Task<Message> {
    let split = &mut app.state_mut().split_tunnel;
    if split.picking {
        return Task::none();
    }
    split.picking = true;

    Task::perform(read_rule_list(), |read| {
        Message::SplitTunnel(SplitTunnelMessage::Imported(read))
    })
}

fn imported(app: &mut App, read: Result<Option<Imported>, FileFailure>) -> Task<Message> {
    app.state_mut().split_tunnel.picking = false;
    let (level, report) = match read {
        Ok(None) => return Task::none(),
        Ok(Some(list)) if list.rules.is_empty() && list.mode.is_none() => {
            (LogLevel::Error, crate::i18n::s().import_empty.into())
        }
        Ok(Some(list)) => (LogLevel::Info, apply_import(app, list)),
        Err(error) => (
            LogLevel::Error,
            error.message(crate::i18n::s().import_failed),
        ),
    };
    app.state_mut().connection.push_log(level, report);
    Task::none()
}

/// Дописывает группы в конец набора и берёт «всё остальное» из `FINAL`; итог —
/// строкой для человека. Сохраняет, как и правка, только «Сохранить».
fn apply_import(app: &mut App, list: Imported) -> String {
    let strings = crate::i18n::s();
    let added = list.rules.len();
    let routing = &mut app.state_mut().config.routing;
    let priority = routing
        .rules
        .last()
        .filter(|r| !r.pinned)
        .map_or(0, |r| r.priority);
    for mut imported in list.rules {
        imported.priority = priority;
        imported.id = rule::unique_id(&routing.rules);
        if imported.name.is_empty() {
            strings.unnamed_rule.clone_into(&mut imported.name);
        }
        routing.rules.push(imported);
    }
    if let Some(mode) = list.mode {
        routing.mode = mode;
    }
    app.state_mut().dirty = true;

    let mut report = format!("{}: {added}", strings.imported_groups);
    if !list.skipped.is_empty() {
        report.push_str(&format!(
            " · {}: {}",
            strings.skipped_lines,
            list.skipped.len()
        ));
    }
    report
}

/// Выгружает набор, как он виден в окне, вместе с несохранёнными правками.
fn export(app: &mut App) -> Task<Message> {
    let split = &mut app.state_mut().split_tunnel;
    if split.picking {
        return Task::none();
    }
    split.picking = true;

    let routing = &app.state().config.routing;
    let exported = to_surge(&routing.rules, routing.mode);
    Task::perform(write_rule_list(exported), |written| {
        Message::SplitTunnel(SplitTunnelMessage::Exported(written))
    })
}

fn export_report(exported: &Exported) -> String {
    let strings = crate::i18n::s();
    let mut report = format!("{}: {}", strings.exported_groups, exported.written);
    if !exported.skipped.is_empty() {
        report.push_str(&format!(
            " · {}: {}",
            strings.skipped_groups,
            exported.skipped.len()
        ));
    }
    report
}

/// Отпускание над строкой. Без сдвига это щелчок: он включает или выключает
/// правило сразу, без ожидания второго. Второй щелчок вскоре после первого
/// возвращает правило как было и открывает правку.
fn released(app: &mut App, index: usize, now: Instant) -> Task<Message> {
    let state = app.state_mut();
    state.split_tunnel.dragging = None;
    // Глобальное отпускание `pressed` не трогает: порядок двух сообщений не задан.
    if state.split_tunnel.pressed.take() != Some(index) {
        return Task::none();
    }

    let first = state.split_tunnel.last_click.take();
    toggle(&mut state.config.routing.rules, index);
    match first {
        Some(first) if first.index == index && now - first.at <= DOUBLE_CLICK => {
            state.dirty = first.dirty_before;
            open_editor(app, Some(index))
        }
        _ => {
            state.split_tunnel.last_click = Some(RuleClick {
                index,
                at: now,
                dirty_before: state.dirty,
            });
            state.dirty = true;
            Task::none()
        }
    }
}

fn toggle(rules: &mut [RuleConfig], index: usize) {
    if let Some(rule) = rules.get_mut(index) {
        rule.enabled = !rule.enabled;
    }
}

/// Сдвигает список к краю, за которым держат правило. Строка, наехавшая под
/// курсор, сообщает о себе сама: у неё сменились границы.
fn auto_scroll(split: &SplitTunnelState) -> Task<Message> {
    let Some(edge) = split.edge.filter(|_| split.dragging.is_some()) else {
        return Task::none();
    };
    let step = match edge {
        ScrollEdge::Top => -SCROLL_STEP,
        ScrollEdge::Bottom => SCROLL_STEP,
    };
    iced::widget::operation::scroll_by(list::SCROLL, AbsoluteOffset { x: 0.0, y: step })
}

/// Взятое правило встаёт на место строки под курсором и едет дальше с ним.
fn dragged_over(app: &mut App, to: usize) {
    let state = app.state_mut();
    let Some(from) = state.split_tunnel.dragging else {
        return;
    };
    if priority::move_rule(&mut state.config.routing.rules, from, to) {
        state.split_tunnel.dragging = Some(to);
        state.split_tunnel.pressed = None;
        state.dirty = true;
    }
}

/// Просит систему показать окно выбора файла в отдельном потоке (оно держит поток).
///
/// Путь нормализуется как в списке службы, иначе один файл выглядел бы двумя
/// приложениями.
async fn pick_program() -> Result<Option<String>, FileFailure> {
    // Подписи переведены здесь: платформенный слой языка не знает.
    let title = crate::i18n::s().pick_app_title;
    let filter = crate::i18n::s().programs;

    let path =
        tokio::task::spawn_blocking(move || penguin_platform::dialog::pick_program(title, filter))
            .await
            .map_err(|_| FileFailure::Interrupted)?
            .map_err(|_| FileFailure::Dialog)?;
    Ok(path.map(|path| penguin_core::path::normalize(&path.to_string_lossy())))
}

/// Спрашивает файл и читает его в отдельном потоке: окно держит поток, чтение — тоже.
async fn read_rule_list() -> Result<Option<Imported>, FileFailure> {
    let title = crate::i18n::s().import_title;
    let filter = crate::i18n::s().rule_lists;

    tokio::task::spawn_blocking(move || {
        let Some(path) = penguin_platform::dialog::pick_rule_list(title, filter)
            .map_err(|_| FileFailure::Dialog)?
        else {
            return Ok(None);
        };
        let text = std::fs::read_to_string(path)?;
        Ok(Some(parse_surge(&text)))
    })
    .await
    .map_err(|_| FileFailure::Interrupted)?
}

/// Спрашивает, куда сохранить, и пишет файл в отдельном потоке, как и чтение.
async fn write_rule_list(exported: Exported) -> Result<Option<String>, FileFailure> {
    let title = crate::i18n::s().export_title;
    let filter = crate::i18n::s().rule_lists;
    let report = export_report(&exported);

    tokio::task::spawn_blocking(move || {
        let Some(path) = penguin_platform::dialog::save_rule_list(title, filter, EXPORT_FILE_NAME)
            .map_err(|_| FileFailure::Dialog)?
        else {
            return Ok(None);
        };
        std::fs::write(path, exported.text)?;
        Ok(Some(report))
    })
    .await
    .map_err(|_| FileFailure::Interrupted)?
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::routing::TunnelMode;
    use serde_json::json;

    use super::*;

    fn app_with_rules(rules: serde_json::Value) -> App {
        let mut app = App::online_for_test();
        app.state_mut().config.routing.rules =
            serde_json::from_value::<Vec<RuleConfig>>(rules).expect("правила разбираются");
        app
    }

    #[test]
    fn provider_toggle_rejects_stale_events_and_keeps_personal_rules_unsaved() {
        use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
        use penguin_config::schema::{SubscriptionRouting, SubscriptionRule, SubscriptionSettings};

        let mut app = app_with_rules(json!([
            { "id": "manual", "when": { "dest_port": [443] }, "action": "block" }
        ]));
        let rule = SubscriptionRule::new(
            "geosite:ru".into(),
            RuleAction::Direct,
            &Condition::Leaf(Leaf::DomainSuffix(vec!["example.org".into()])),
        )
        .unwrap();
        let settings = SubscriptionSettings {
            use_routing: true,
            routing: Some(SubscriptionRouting {
                rules: vec![rule],
                ..Default::default()
            }),
            ..Default::default()
        };
        let state = app.state_mut();
        state.dirty = true;
        state.config.set_subscription("https-a".into(), settings);
        let change = |name: &str| SplitTunnelMessage::ProviderRuleToggled {
            subscription: "https-a".into(),
            index: 0,
            name: name.into(),
            enabled: false,
        };
        let _ = handle(&mut app, change("geosite:old"));
        assert!(app.state().writing.is_none());
        app.state_mut().servers.subscription_busy = true;
        let _ = handle(&mut app, change("geosite:ru"));
        assert!(app.state().writing.is_none());
        app.state_mut().servers.subscription_busy = false;
        let _ = handle(&mut app, change("geosite:ru"));
        let state = app.state();
        assert!(state.dirty);
        assert!(state.saved.routing.rules.is_empty());
        let routes = state.saved.subscriptions["https-a"]
            .routing
            .as_ref()
            .unwrap();
        assert!(!routes.rules[0].enabled);
    }

    #[test]
    fn toggling_a_rule_marks_the_config_dirty() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        assert!(!app.state().dirty);

        let _ = handle(&mut app, SplitTunnelMessage::RuleGrabbed(0));
        let _ = handle(&mut app, SplitTunnelMessage::RuleReleased(0));

        assert!(app.state().dirty);
        assert!(!app.state().config.routing.rules[0].enabled);
        assert!(app.state().split_tunnel.editor.is_none());
    }

    fn click(app: &mut App, index: usize, at: Instant) {
        let _ = handle(app, SplitTunnelMessage::RuleGrabbed(index));
        let _ = released(app, index, at);
    }

    #[test]
    fn a_double_click_opens_the_rule_and_leaves_it_as_it_was() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        let start = Instant::now();

        click(&mut app, 0, start);
        click(&mut app, 0, start + Duration::from_millis(200));

        assert!(app.state().config.routing.rules[0].enabled);
        assert!(!app.state().dirty, "двойной щелчок ничего не правит");
        assert!(app.state().split_tunnel.editor.is_some());
    }

    #[test]
    fn slow_clicks_toggle_twice() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" },
            { "id": "r2", "when": { "dest_port": [80] }, "action": "direct" }
        ]));
        let start = Instant::now();

        click(&mut app, 0, start);
        click(&mut app, 0, start + DOUBLE_CLICK * 2);
        assert!(app.state().config.routing.rules[0].enabled);
        assert!(app.state().split_tunnel.editor.is_none());

        // Быстрые щелчки по разным строкам — два одиночных.
        click(&mut app, 0, start + DOUBLE_CLICK * 4);
        click(&mut app, 1, start + DOUBLE_CLICK * 4);
        let rules = &app.state().config.routing.rules;
        assert!(!rules[0].enabled && !rules[1].enabled);
        assert!(app.state().split_tunnel.editor.is_none());
    }

    #[test]
    fn removing_out_of_range_does_nothing() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::RuleRemoved(99));

        assert_eq!(app.state().config.routing.rules.len(), 1);
        assert!(!app.state().dirty, "ничего не изменилось — и правок нет");
    }

    #[test]
    fn removing_a_rule_works() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" },
            { "id": "r2", "when": { "dest_port": [80] }, "action": "block" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::RuleRemoved(0));

        assert_eq!(app.state().config.routing.rules.len(), 1);
        assert_eq!(app.state().config.routing.rules[0].id, "r2");
    }

    #[test]
    fn mode_change_reaches_the_config() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::ModeSelected(TunnelMode::Block),
        );
        assert_eq!(app.state().config.routing.mode, TunnelMode::Block);
        assert!(app.state().dirty);
    }

    #[test]
    fn an_imported_list_joins_the_end_of_the_set() {
        let mut app = app_with_rules(json!([
            { "id": "rule-1", "priority": 50, "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        let list = parse_surge(
            "[Rule]\nDOMAIN-SUFFIX,a.example,DIRECT\n# Почта\nDOMAIN,b.example,PROXY\n\
             USER-AGENT,Line*,PROXY\nFINAL,REJECT",
        );
        let _ = handle(&mut app, SplitTunnelMessage::Imported(Ok(Some(list))));

        let state = app.state();
        let ids: Vec<&str> = state
            .config
            .routing
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids, ["rule-1", "rule-2", "rule-3"]);
        assert!(state.config.routing.rules.is_sorted_by_key(|r| r.priority));
        assert_eq!(
            state.config.routing.rules[1].name,
            crate::i18n::s().unnamed_rule
        );
        assert_eq!(state.config.routing.rules[2].name, "Почта");
        assert_eq!(state.config.routing.mode, TunnelMode::Block);
        assert!(state.dirty);
        let line = state.connection.log.back().expect("итог импорта");
        assert_eq!(line.level, LogLevel::Info);
        let report = &line.message;
        assert!(report.contains(": 2") && report.contains(": 1"), "{report}");
        assert!(!report.contains("a.example"));
    }

    #[test]
    fn an_empty_list_changes_nothing() {
        let mut app = app_with_rules(json!([]));
        let list = parse_surge("[Rule]\nIP-ASN,1,DIRECT");
        let _ = handle(&mut app, SplitTunnelMessage::Imported(Ok(Some(list))));

        assert!(app.state().config.routing.rules.is_empty());
        assert!(!app.state().dirty);
        let line = app.state().connection.log.back().expect("пустой список");
        assert_eq!(line.message, crate::i18n::s().import_empty);
        assert_eq!(line.level, LogLevel::Error);
    }

    #[test]
    fn the_export_report_names_partial_groups() {
        let rules = serde_json::from_value::<Vec<RuleConfig>>(json!([
            { "id": "r1", "when": { "domain": ["a.example"] }, "action": "direct" },
            { "id": "r2", "when": { "geo_ip": ["RU"] }, "action": "direct" }
        ]))
        .expect("правила разбираются");
        let report = export_report(&to_surge(&rules, TunnelMode::Tunnel));
        let strings = crate::i18n::s();
        assert_eq!(
            report,
            format!(
                "{}: 1 · {}: 1",
                strings.exported_groups, strings.skipped_groups
            )
        );
        let mut app = app_with_rules(json!([]));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::Exported(Ok(Some(report.clone()))),
        );
        let line = app.state().connection.log.back().expect("итог экспорта");
        assert_eq!(line.level, LogLevel::Info);
        assert_eq!(line.message, report);
    }

    #[test]
    fn a_closed_save_dialog_is_not_a_failure() {
        let mut app = app_with_rules(json!([]));
        app.state_mut().split_tunnel.picking = true;
        let _ = handle(&mut app, SplitTunnelMessage::Exported(Ok(None)));

        assert!(!app.state().split_tunnel.picking);
        assert!(app.state().connection.log.is_empty());
    }

    #[test]
    fn a_closed_dialog_is_not_a_failure() {
        let mut app = app_with_rules(json!([]));
        app.state_mut().split_tunnel.picking = true;
        let _ = handle(&mut app, SplitTunnelMessage::Imported(Ok(None)));

        assert!(!app.state().split_tunnel.picking);
        assert!(app.state().connection.log.is_empty());
    }

    #[test]
    fn file_errors_are_logged_without_paths() {
        let strings = crate::i18n::s();
        let kind = ErrorKind::PermissionDenied;
        let failure = FileFailure::from(std::io::Error::new(kind, "/private/rules"));
        for (message, expected) in [
            (
                SplitTunnelMessage::Imported(Err(failure)),
                strings.import_failed,
            ),
            (
                SplitTunnelMessage::Exported(Err(failure)),
                strings.export_failed,
            ),
        ] {
            let mut app = app_with_rules(json!([]));
            app.state_mut().split_tunnel.picking = true;
            let _ = handle(&mut app, message);
            assert!(!app.state().split_tunnel.picking);
            let line = app.state().connection.log.back().expect("ошибка файла");
            assert_eq!(line.level, LogLevel::Error);
            assert_eq!(line.message, format!("{expected}: {kind}"));
        }
    }

    #[test]
    fn geoip_is_busy_only_during_upload_and_retries_after_failure() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "geo_ip": ["RU"] }, "action": "direct" }
        ]));
        assert_eq!(send_geoip(&mut app).units(), 1);
        assert!(app.state().split_tunnel.sending_geoip);
        assert_eq!(send_geoip(&mut app).units(), 0);
        let _ = handle(
            &mut app,
            SplitTunnelMessage::GeoIpSent(Err("/private/db".into())),
        );
        assert!(!app.state().split_tunnel.sending_geoip);
        let line = app.state().connection.log.back().expect("ошибка GeoIP");
        assert_eq!(line.level, LogLevel::Error);
        assert_eq!(line.message, crate::i18n::s().geoip_not_sent);

        assert_eq!(send_geoip(&mut app).units(), 1);
        let _ = handle(&mut app, SplitTunnelMessage::GeoIpSent(Ok(())));
        assert!(!app.state().split_tunnel.sending_geoip);
        assert!(app.state().split_tunnel.geoip_sent);
        assert_eq!(send_geoip(&mut app).units(), 0);
    }

    #[test]
    fn a_new_grab_forgets_the_edge_of_the_last_drag() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::RuleGrabbed(0));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::EdgeHovered(Some(ScrollEdge::Bottom)),
        );
        assert_eq!(app.state().split_tunnel.edge, Some(ScrollEdge::Bottom));

        // Края пропадают вместе с перетаскиванием и выхода из них не сообщают.
        let _ = handle(&mut app, SplitTunnelMessage::RuleGrabbed(0));
        assert_eq!(app.state().split_tunnel.edge, None);
    }

    #[test]
    fn dragging_past_the_edge_does_nothing() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::RuleGrabbed(0));
        let _ = handle(&mut app, SplitTunnelMessage::RuleDraggedOver(1));
        assert!(!app.state().dirty);
    }

    #[test]
    fn editing_a_group_keeps_its_place_and_identity() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [443] }, "action": "direct" },
            { "id": "keep", "enabled": false, "when": { "domain_suffix": ["a.com"] }, "action": "block" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(Some(1)));
        assert_eq!(
            app.state().split_tunnel.section,
            rule::Section::Hosts,
            "окно открылось на том, что в группе есть"
        );
        let _ = handle(
            &mut app,
            SplitTunnelMessage::DraftValueRemoved("a.com".to_owned()),
        );
        let _ = handle(
            &mut app,
            SplitTunnelMessage::DraftEntryChanged("b.com ???".to_owned()),
        );
        let _ = handle(&mut app, SplitTunnelMessage::DraftEntrySubmitted);
        assert_eq!(
            app.state().split_tunnel.entry,
            "???",
            "непонятое осталось в поле"
        );
        let _ = handle(&mut app, SplitTunnelMessage::DraftSaved);

        let rules = &app.state().config.routing.rules;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].id, "keep");
        assert!(!rules[1].enabled, "правка включила выключенное");
        assert_eq!(
            rules[1].when,
            penguin_config::schema::rule::Condition::Leaf(
                penguin_config::schema::rule::Leaf::DomainSuffix(vec!["b.com".to_owned()])
            )
        );
    }

    #[test]
    fn a_handwritten_rule_does_not_open() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "not": { "dest_port": [443] } }, "action": "direct" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(Some(0)));
        assert!(app.state().split_tunnel.editor.is_none());
    }

    #[test]
    fn empty_probe_does_not_ask_the_daemon() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::ProbeDestinationChanged("   ".to_owned()),
        );
        assert_eq!(
            handle(&mut app, SplitTunnelMessage::ProbeRequested).units(),
            0
        );
        assert!(app.state().split_tunnel.probe_result.is_none());
        assert!(!app.state().busy());
    }

    #[test]
    fn a_late_explanation_cannot_replace_the_current_probe() {
        use crate::app::message::IpcMessage;
        use penguin_ipc::schema::Explanation;

        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::ProbeOpened);
        app.state_mut().split_tunnel.probe_destination = "a.example:443".into();
        let reply = |serial, decision: &str| {
            Message::Ipc(IpcMessage::RuleExplanation(
                serial,
                Box::new(Explanation {
                    decision: decision.into(),
                    reason: String::new(),
                    rules: Vec::new(),
                }),
            ))
        };
        for change in [
            SplitTunnelMessage::ProbeDestinationChanged("b.example:443".into()),
            SplitTunnelMessage::ProbeProcessChanged("app.exe".into()),
            SplitTunnelMessage::ProbeClosed,
        ] {
            let _ = handle(&mut app, SplitTunnelMessage::ProbeRequested);
            let old = app.state().split_tunnel.probe_serial;
            let _ = handle(&mut app, change);
            if !app.state().split_tunnel.probe_open {
                let _ = handle(&mut app, SplitTunnelMessage::ProbeOpened);
            }
            let _ = app.update(reply(old, "direct"));
            assert!(app.state().split_tunnel.probe_result.is_none());
            assert!(!app.state().busy());
        }

        let _ = handle(&mut app, SplitTunnelMessage::ProbeRequested);
        let old = app.state().split_tunnel.probe_serial;
        let _ = handle(&mut app, SplitTunnelMessage::ProbeRequested);
        let current = app.state().split_tunnel.probe_serial;
        let _ = app.update(reply(current, "block"));
        assert!(app.state().busy());
        let _ = app.update(reply(old, "direct"));
        assert!(!app.state().busy());
        let result = app.state().split_tunnel.probe_result.as_ref().unwrap();
        assert_eq!(result.decision, "block");
    }

    #[test]
    fn closing_the_editor_does_not_hide_pending_requests() {
        use crate::app::message::IpcMessage;
        use penguin_ipc::schema::Response;

        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(&mut app, SplitTunnelMessage::EditorClosed);
        assert!(app.state().busy());
        app.state_mut().split_tunnel.probe_destination = "example.org".into();
        let _ = handle(&mut app, SplitTunnelMessage::ProbeRequested);
        let _ = app.update(Message::Ipc(IpcMessage::Response(Box::new(
            Response::Processes { apps: vec![] },
        ))));
        assert!(app.state().busy());
        let _ = app.update(Message::Ipc(IpcMessage::Response(Box::new(
            Response::error("offline", false),
        ))));
        assert!(!app.state().busy());
        let line = app.state().connection.log.back().expect("ошибка проверки");
        assert_eq!(line.level, LogLevel::Error);
    }

    #[test]
    fn adding_a_rule_puts_it_in_the_config_and_clears_the_draft() {
        let mut app = app_with_rules(json!([]));

        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::DraftNameChanged("Игры".to_owned()),
        );
        let _ = handle(
            &mut app,
            SplitTunnelMessage::AppToggled("c:/games/steam.exe".to_owned(), true),
        );
        let _ = handle(&mut app, SplitTunnelMessage::DraftSaved);

        assert_eq!(app.state().config.routing.rules.len(), 1);
        assert_eq!(app.state().config.routing.rules[0].name, "Игры");
        assert!(
            app.state().split_tunnel.editor.is_none(),
            "окно осталось открытым с добавленным правилом"
        );
        assert!(app.state().dirty);
    }

    #[test]
    fn a_new_rule_goes_first() {
        let mut app = app_with_rules(json!([
            { "id": "old", "priority": -5, "when": { "dest_port": [443] }, "action": "direct" },
            { "id": "low", "priority": -20, "when": { "dest_port": [80] }, "action": "direct" }
        ]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::AppToggled("c:/games/steam.exe".to_owned(), true),
        );
        let _ = handle(&mut app, SplitTunnelMessage::DraftSaved);

        let rules = &app.state().config.routing.rules;
        assert_eq!(rules.len(), 3);
        assert_ne!(rules[0].id, "old");
        assert_eq!(rules[0].priority, -20, "приоритет не ниже самого раннего");
    }

    #[test]
    fn dragging_follows_the_cursor_until_release() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "priority": 1, "when": { "dest_port": [1] }, "action": "direct" },
            { "id": "r2", "priority": 2, "when": { "dest_port": [2] }, "action": "direct" },
            { "id": "r3", "priority": 3, "when": { "dest_port": [3] }, "action": "direct" }
        ]));
        let ids = |app: &App| {
            let rules = &app.state().config.routing.rules;
            rules
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };

        let _ = handle(&mut app, SplitTunnelMessage::RuleDraggedOver(1));
        assert!(
            !app.state().dirty,
            "без взятого правила проход курсора ничего не двигает"
        );

        let _ = handle(&mut app, SplitTunnelMessage::RuleGrabbed(0));
        let _ = handle(&mut app, SplitTunnelMessage::RuleDraggedOver(1));
        let _ = handle(&mut app, SplitTunnelMessage::RuleDraggedOver(2));
        assert_eq!(ids(&app), "r2,r3,r1");
        assert_eq!(app.state().split_tunnel.dragging, Some(2));
        assert_eq!(app.state().config.routing.rules[2].priority, 3);
        assert!(app.state().dirty);

        let _ = handle(&mut app, SplitTunnelMessage::RuleReleased(2));
        assert_eq!(app.state().split_tunnel.dragging, None);
        assert!(
            app.state().split_tunnel.editor.is_none(),
            "отпускание после перетаскивания — не щелчок"
        );
    }

    #[test]
    fn a_press_and_release_on_the_same_row_is_a_click() {
        let mut app = app_with_rules(json!([
            { "id": "r1", "when": { "dest_port": [1] }, "action": "direct" },
            { "id": "r2", "when": { "dest_port": [2] }, "action": "direct" }
        ]));

        let _ = handle(&mut app, SplitTunnelMessage::RuleGrabbed(1));
        // Повторный вход в свою же строку перетаскиванием не считается.
        let _ = handle(&mut app, SplitTunnelMessage::RuleDraggedOver(1));
        let _ = handle(&mut app, SplitTunnelMessage::RuleReleased(1));

        let ids: Vec<&str> = app
            .state()
            .config
            .routing
            .rules
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids, ["r1", "r2"], "порядок не менялся");
        assert!(!app.state().config.routing.rules[1].enabled);
    }

    #[test]
    fn an_empty_draft_adds_nothing() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::DraftNameChanged("Пусто".to_owned()),
        );
        let _ = handle(&mut app, SplitTunnelMessage::DraftSaved);

        assert!(app.state().config.routing.rules.is_empty());
        assert!(!app.state().dirty, "ничего не добавилось — и правок нет");
    }

    #[test]
    fn new_rules_never_collide_with_existing_identifiers() {
        let mut app = app_with_rules(json!([
            { "id": "rule-1", "when": { "dest_port": [443] }, "action": "direct" }
        ]));

        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::DraftEntryChanged("example.com".to_owned()),
        );
        let _ = handle(&mut app, SplitTunnelMessage::DraftEntrySubmitted);
        let _ = handle(&mut app, SplitTunnelMessage::DraftSaved);

        let ids: Vec<&str> = app
            .state()
            .config
            .routing
            .rules
            .iter()
            .map(|rule| rule.id.as_str())
            .collect();
        assert_eq!(ids, ["rule-2", "rule-1"]);
    }

    #[test]
    fn unique_id_skips_taken_ones() {
        let rules: Vec<RuleConfig> = serde_json::from_value(json!([
            { "id": "rule-1", "when": { "dest_port": [1] }, "action": "direct" },
            { "id": "rule-3", "when": { "dest_port": [3] }, "action": "direct" }
        ]))
        .expect("правила разбираются");

        assert_eq!(rule::unique_id(&rules), "rule-2");
        assert_eq!(rule::unique_id(&[]), "rule-1");
    }

    #[test]
    fn a_chosen_file_becomes_a_condition() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::AppSearchChanged("doom".to_owned()),
        );

        let _ = handle(
            &mut app,
            SplitTunnelMessage::AppPicked(Ok(Some("c:/games/doom/doom.exe".to_owned()))),
        );

        let draft = app
            .state()
            .split_tunnel
            .editor
            .as_ref()
            .expect("окно открыто");
        assert_eq!(draft.processes, ["c:/games/doom/doom.exe"]);
        assert!(
            app.state().split_tunnel.app_search.is_empty(),
            "отбор по строке поиска спрятал бы только что выбранное"
        );
    }

    #[test]
    fn a_closed_window_adds_nothing() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(&mut app, SplitTunnelMessage::AppPicked(Ok(None)));

        let draft = app
            .state()
            .split_tunnel
            .editor
            .as_ref()
            .expect("окно открыто");
        assert!(draft.processes.is_empty());
        assert!(app.state().connection.log.is_empty());
    }

    #[test]
    fn a_window_that_did_not_open_is_reported() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::AppPicked(Err(FileFailure::Dialog)),
        );

        let line = app.state().connection.log.back().expect("ошибка окна");
        assert_eq!(line.level, LogLevel::Error);
        assert_eq!(line.message, crate::i18n::s().pick_failed);
        assert!(!app.state().split_tunnel.picking, "окна уже нет");
    }

    #[test]
    fn only_one_window_at_a_time() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));
        app.state_mut().split_tunnel.picking = true;
        for message in [
            SplitTunnelMessage::AppPickRequested,
            SplitTunnelMessage::ImportRequested,
            SplitTunnelMessage::ExportRequested,
        ] {
            assert_eq!(handle(&mut app, message).units(), 0);
            assert!(app.state().split_tunnel.picking);
        }
    }

    #[test]
    fn a_new_window_keeps_the_previous_error_in_the_log() {
        let mut app = app_with_rules(json!([]));
        let _ = handle(
            &mut app,
            SplitTunnelMessage::AppPicked(Err(FileFailure::Dialog)),
        );
        let _ = handle(&mut app, SplitTunnelMessage::EditorOpened(None));

        assert_eq!(app.state().connection.log.len(), 1);
        assert!(app.state().split_tunnel.editor.is_some());
    }

    #[test]
    fn saving_clears_the_dirty_flag() {
        let mut app = app_with_rules(json!([]));
        app.state_mut().dirty = true;
        let _ = handle(&mut app, SplitTunnelMessage::Save);
        assert!(!app.state().dirty);
    }
}
