//! Модальное окно группы: имя, что забирает, куда отправляет.
//!
//! Что забирает — три раздела вкладками: «приложения, и сайты, и порты»; на
//! вкладке — сколько в разделе значений, пустой раздел — «любые». Вкладки, а
//! не три списка подряд: в группе бывают сотни доменов, и строкой они не
//! влезают, а тремя списками — не влезает окно.
//!
//! Приложения приходят от службы (у окна нет прав узнать путь чужого процесса),
//! но это только запущенное, поэтому есть выбор файла; выбранное встаёт в список
//! первой строкой.

use penguin_core::network::Network;
use penguin_ipc::schema::AppInfo;
use uikit::layout::{Flex, gap};
use uikit::text::short_path as shorten;
use uikit::widgets::{
    Button, ButtonGroup, Checkbox, ChoiceList, Modal, TextInput, action_row, form,
};
use uikit::{Element, Sizable};

use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;
use crate::forms::rule::{Action, Draft, Section};
use crate::screens::rules::values;

/// Ширина окна — как у окна профиля.
const WIDTH: f32 = 620.0;

/// Высота списка приложений: фиксированная (растянутое схлопнулось бы в ноль),
/// вместе с остальными разделами помещается в наименьшее окно.
const LIST_HEIGHT: f32 = 140.0;

/// Наибольшая длина пути в строке списка в знаках.
const PATH_WIDTH: usize = 52;

/// Собирает модальное окно группы.
pub fn view<'a>(state: &'a State, draft: &'a Draft) -> Element<'a, Message> {
    let strings = crate::i18n::s();
    let open = state.split_tunnel.section;

    let body = match open {
        Section::Apps => apps(state, draft),
        Section::Hosts | Section::Ports => values::view(state, draft, open, LIST_HEIGHT),
    };
    let tabs = ButtonGroup::choices(
        Section::ALL.map(|section| (section, tab_label(draft, section))),
        open,
        |section| Message::SplitTunnel(SplitTunnelMessage::DraftSectionSelected(section)),
    );
    let name = TextInput::new(strings.rule_name, &draft.name)
        .on_input(|value| Message::SplitTunnel(SplitTunnelMessage::DraftNameChanged(value)));
    let pin = draft.index.is_none().then(|| {
        Checkbox::new(strings.pin_rule, draft.pinned)
            .on_toggle(|on| Message::SplitTunnel(SplitTunnelMessage::PinNewRule(on)))
    });

    let form = Flex::col()
        .push_auto(action_row![name, pin])
        .push_auto(Flex::col().push_auto(tabs).push_auto(body).gap(gap::SM))
        .push_auto(form::stacked(strings.traffic, traffic(draft)))
        .push_auto(form::stacked(strings.action, actions(draft)))
        .gap(gap::MD)
        .build();

    let title = match draft.index {
        Some(_) => strings.edit_rule,
        None => strings.new_rule,
    };

    // `Esc` и нажатие мимо панели — «Отмена».
    let mut modal = Modal::new(form)
        .title(title)
        .max_width(WIDTH)
        .on_dismiss(Message::SplitTunnel(SplitTunnelMessage::EditorClosed));
    // Без условий группа совпала бы со всем подряд.
    if !draft.is_empty() {
        modal = modal.on_enter(Message::SplitTunnel(SplitTunnelMessage::DraftSaved));
    }
    modal.into()
}

/// Подпись вкладки: имя раздела и число значений, пустой — «любые».
pub fn tab_label(draft: &Draft, section: Section) -> String {
    let strings = crate::i18n::s();
    let name = match section {
        Section::Apps => strings.apps_section,
        Section::Hosts => strings.hosts_section,
        Section::Ports => strings.ports_section,
    };
    match draft.values(section).len() {
        0 => format!("{name} · {}", strings.empty_means_any),
        count => format!("{name} · {count}"),
    }
}

/// Вид трафика: любой, TCP или UDP; выбранный — акцентом.
fn traffic<'a>(draft: &Draft) -> Element<'a, Message> {
    let choices = [
        (None, crate::i18n::s().traffic_any),
        (Some(Network::Tcp), "TCP"),
        (Some(Network::Udp), "UDP"),
    ];
    ButtonGroup::choices(choices, draft.network, |network| {
        Message::SplitTunnel(SplitTunnelMessage::DraftNetworkSelected(network))
    })
    .into()
}

/// Куда отправить: три кнопки, выбранная — акцентом.
fn actions<'a>(draft: &Draft) -> Element<'a, Message> {
    ButtonGroup::choices(Action::choices(), draft.action, |action| {
        Message::SplitTunnel(SplitTunnelMessage::DraftActionSelected(action))
    })
    .into()
}

/// Список приложений с отметками и кнопкой выбора файла.
fn apps<'a>(state: &'a State, draft: &'a Draft) -> Element<'a, Message> {
    let split = &state.split_tunnel;
    let strings = crate::i18n::s();
    let pick = Button::secondary(strings.pick_app).on_press_maybe(
        (!split.picking).then_some(Message::SplitTunnel(SplitTunnelMessage::AppPickRequested)),
    );
    let query = TextInput::new(strings.app_search, &split.app_search)
        .on_input(|value| Message::SplitTunnel(SplitTunnelMessage::AppSearchChanged(value)));

    // Выбранное файлом собирается на каждой отрисовке: отдельного списка нет,
    // список — само правило.
    let picked = picked_apps(&split.running_apps, &draft.processes);
    let mut shown = filter(&picked, &split.app_search);
    shown.extend(filter(&split.running_apps, &split.app_search));

    let reason = if split.running_apps.is_empty() {
        strings.no_apps
    } else {
        strings.nothing_found
    };
    let rows = shown.into_iter().map(|app| {
        let path = app.path.clone();
        Checkbox::new(label(app), draft.has_process(&app.path))
            .on_toggle(move |value| {
                Message::SplitTunnel(SplitTunnelMessage::AppToggled(path.clone(), value))
            })
            .aside(shorten(&app.path, PATH_WIDTH))
    });
    ChoiceList::new(rows)
        .empty_message(reason)
        .spacing(gap::XS)
        .h(LIST_HEIGHT)
        .filtered(action_row![query, pick])
}

/// Отмеченные приложения, которых нет среди запущенных: стоят первыми и снимаются
/// тем же флажком, иначе отметку не видно.
pub fn picked_apps(running: &[AppInfo], chosen: &[String]) -> Vec<AppInfo> {
    chosen
        .iter()
        .filter(|path| !running.iter().any(|app| &app.path == *path))
        .map(|path| AppInfo {
            name: penguin_core::path::file_name(path).to_owned(),
            path: path.clone(),
            // Запущенных копий нет.
            instances: 0,
        })
        .collect()
}

/// Подпись приложения; число копий — только если их больше одной.
pub fn label(app: &AppInfo) -> String {
    if app.instances > 1 {
        format!("{} ({})", app.name, app.instances)
    } else {
        app.name.clone()
    }
}

/// Отбирает приложения по строке поиска: по имени и по пути.
pub fn filter<'a>(apps: &'a [AppInfo], query: &str) -> Vec<&'a AppInfo> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return apps.iter().collect();
    }

    apps.iter()
        .filter(|app| {
            app.name.to_lowercase().contains(&query) || app.path.to_lowercase().contains(&query)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps_list() -> Vec<AppInfo> {
        vec![
            AppInfo {
                path: "c:/program files/google/chrome/chrome.exe".to_owned(),
                name: "chrome.exe".to_owned(),
                instances: 24,
            },
            AppInfo {
                path: "c:/games/steam/steam.exe".to_owned(),
                name: "steam.exe".to_owned(),
                instances: 1,
            },
        ]
    }

    #[test]
    fn instances_are_shown_only_when_there_are_several() {
        let apps = apps_list();
        assert_eq!(label(&apps[0]), "chrome.exe (24)");
        assert_eq!(label(&apps[1]), "steam.exe");
    }

    #[test]
    fn a_long_path_keeps_both_ends() {
        let path = r"D:\WpSystem\S-1-5-21-2960677031-2112851187-709588018-1001\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude-code.1.247\claude.exe";
        let short = shorten(path, PATH_WIDTH);

        assert_eq!(short.chars().count(), PATH_WIDTH);
        assert!(short.starts_with("D:"), "начало пути потеряно: {short}");
        assert!(short.ends_with("claude.exe"), "имя файла потеряно: {short}");
        assert!(short.contains('…'), "не сказано, что путь урезан");
    }

    #[test]
    fn a_short_path_is_left_alone() {
        let path = "c:/windows/system32/svchost.exe";
        assert_eq!(shorten(path, PATH_WIDTH), path);
    }

    #[test]
    fn cyrillic_paths_are_cut_by_characters() {
        let path = format!("D:/Программы/{}/приложение.exe", "п".repeat(100));
        let short = shorten(&path, PATH_WIDTH);
        assert_eq!(short.chars().count(), PATH_WIDTH);
    }

    #[test]
    fn search_looks_at_the_name_and_the_path() {
        let apps = apps_list();
        assert_eq!(filter(&apps, "chrome").len(), 1);
        assert_eq!(filter(&apps, "games").len(), 1);
        assert_eq!(filter(&apps, "").len(), 2);
        assert!(filter(&apps, "нет такого").is_empty());
        assert_eq!(filter(&apps, "  CHROME  ").len(), 1);
    }

    #[test]
    fn renders_without_apps() {
        let state = State::default();
        assert!(state.split_tunnel.running_apps.is_empty());
        let _ = view(&state, &Draft::default());
    }

    #[test]
    fn renders_with_apps_and_marks() {
        let mut state = State::default();
        state.split_tunnel.running_apps = apps_list();

        let mut draft = Draft::default();
        draft.toggle_process("c:/games/steam/steam.exe", true);
        let _ = view(&state, &draft);
    }

    #[test]
    fn an_empty_draft_offers_no_answer() {
        let draft = Draft {
            name: "Пусто".to_owned(),
            ..Draft::default()
        };
        assert!(draft.is_empty());
        let _ = view(&State::default(), &draft);
    }

    #[test]
    fn a_program_chosen_by_file_joins_the_list() {
        let running = apps_list();
        let chosen = ["c:/games/doom/doom.exe".to_owned()];

        let picked = picked_apps(&running, &chosen);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].path, chosen[0]);
        assert_eq!(picked[0].name, "doom.exe", "имя файла взято не из пути");
        assert_eq!(picked[0].instances, 0, "не запущено ни одной копии");
    }

    #[test]
    fn a_running_program_is_not_listed_twice() {
        let running = apps_list();
        let chosen = [running[1].path.clone()];

        assert!(picked_apps(&running, &chosen).is_empty());
    }

    #[test]
    fn the_chosen_program_comes_first() {
        let mut state = State::default();
        state.split_tunnel.running_apps = apps_list();

        let mut draft = Draft::default();
        draft.toggle_process("c:/games/doom/doom.exe", true);

        let picked = picked_apps(&state.split_tunnel.running_apps, &draft.processes);
        let mut shown = filter(&picked, "");
        shown.extend(filter(&state.split_tunnel.running_apps, ""));

        assert_eq!(shown[0].path, "c:/games/doom/doom.exe");
        assert_eq!(shown.len(), 3);
        let _ = view(&state, &draft);
    }

    #[test]
    fn the_button_goes_quiet_while_the_window_is_open() {
        let mut state = State::default();
        state.split_tunnel.picking = true;
        let _ = view(&state, &Draft::default());
    }

    #[test]
    fn a_picker_error_keeps_the_edited_rule_open() {
        let mut app = crate::app::App::online_for_test();
        let split = &mut app.state_mut().split_tunnel;
        split.editor = Some(Draft::default());
        split.app_search = "example".into();
        split.picking = true;
        let _ = app.update(Message::SplitTunnel(SplitTunnelMessage::AppPicked(Err(
            crate::app::message::FileFailure::Dialog,
        ))));
        let state = app.state();
        let draft = state.split_tunnel.editor.as_ref().expect("редактор");
        assert_eq!(state.split_tunnel.app_search, "example");
        assert!(!state.split_tunnel.picking);
        let _ = view(state, draft);
    }

    #[test]
    fn the_window_fits_the_smallest_window() {
        const { assert!(LIST_HEIGHT < crate::app::EXPANDED.height) };
    }
}
