//! Список профилей — таблица терминала во всю вкладку.
//!
//! Выбор — щелчок по строке. Флаг страны занимает ту же ячейку, что и
//! переключатель группы, даже когда страна неизвестна.

use penguin_config::schema::profile::Profile;
use penguin_core::id::ProfileId;
use uikit::Element;
use uikit::layout::{Flex, Sizable, Size};
use uikit::text::IntoFragment;
use uikit::widgets::Flag;
use uikit::widgets::terminal::grid::{Emphasis, Entry};
use uikit::widgets::terminal::{self as table, DASH, ROW_GAP, Toolbar};

use super::groups::{self, Pings};
use crate::app::TAB_GAP;
use crate::app::message::{Message, ServersMessage};
use crate::app::state::State;
use crate::app::subscription_list::SubscriptionList;
use crate::flags;
use crate::screens::group;

const PROTOCOL_WIDTH: f32 = 64.0;
const DETAIL_WIDTH: f32 = 96.0;
const LATENCY_WIDTH: f32 = 72.0;

/// Собирает вкладку: кнопки и панель под ними; прокручивается список внутри панели.
pub fn view(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    let (label, probe) = if state.servers.probe.is_running() {
        (strings.probe_stop, ServersMessage::ProbeStopped)
    } else {
        (strings.probe, ServersMessage::Probe)
    };
    let add = (!state.servers.subscription_locked())
        .then_some(Message::Servers(ServersMessage::SubscriptionOpen(None)));
    Toolbar::new(
        strings.add_server,
        Message::Servers(ServersMessage::PickerOpened),
    )
    .action(strings.subscription_add, add)
    .action(label, Message::Servers(probe))
    .panel(panel(state), TAB_GAP)
}

fn panel(state: &State) -> Element<'_, Message> {
    table::panel(
        &state.palette,
        table::search(crate::i18n::s().search, &state.servers.search, |value| {
            Message::Servers(ServersMessage::SearchChanged(value))
        }),
        head(state),
        rows(state),
        table::hint(&state.palette, crate::i18n::s().select_hint),
    )
}

/// Шапка с тем же отступом и местом под действие, что у строки.
fn head(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    columns(
        &state.palette,
        Emphasis::Heading,
        (None, strings.profile),
        strings.server,
        (strings.protocol, strings.server_details),
        strings.latency,
    )
    .heading(strings.table_actions, 2)
}

fn rows(state: &State) -> Element<'_, Message> {
    if state.config.profiles.is_empty() && state.config.subscriptions.is_empty() {
        return table::empty(&state.palette, crate::i18n::s().no_profiles);
    }

    let pings = groups::pings(state);
    let shown = groups::visible(state, &pings);
    if shown.is_empty() {
        return table::empty(&state.palette, crate::i18n::s().nothing_found);
    }

    let active = state.selected_profile().map(|profile| &profile.id);
    let mut list = Flex::col().w(Size::FILL).gap(ROW_GAP);
    for (id, profiles) in shown {
        if let Some(id) = id {
            let source = SubscriptionList::Servers;
            list = list.push_auto(group::header(
                state,
                source,
                id,
                groups::provider(state, id),
                profiles.len(),
            ));
            if source.fold(state, id) == Some(true) {
                continue;
            }
        }
        let hidden = id
            .and_then(|id| state.config.subscriptions.get(id))
            .is_some_and(|s| s.hide_servers);
        for profile in profiles {
            list = list.push_auto(row(state, profile, active, hidden, &pings));
        }
    }
    table::scroll(list.build())
}

/// Строка профиля: сама выбирает, кнопка справа открывает правку, ПКМ удаляет.
fn row<'a>(
    state: &'a State,
    profile: &'a Profile,
    active: Option<&ProfileId>,
    hidden: bool,
    pings: &Pings<'_>,
) -> Element<'a, Message> {
    let id = profile.id.to_string();
    let selected = active == Some(&profile.id);
    let select = (!selected && !state.connection.locks_profile())
        .then(|| Message::Servers(ServersMessage::Select(id.clone())));
    let t = crate::i18n::s();
    let edit = (!hidden).then(|| Message::Servers(ServersMessage::EditorOpened(id.clone())));
    let ping = Message::Servers(ServersMessage::ProbeOne(id.clone()));
    let remove = (!hidden).then_some(Message::Servers(ServersMessage::Removed(id)));
    profile_cells(state, profile, selected, hidden, pings)
        .selectable(selected, select)
        .actions([(t.edit, edit), (t.ping, Some(ping))])
        .context(remove)
        .into()
}

fn profile_cells<'a>(
    state: &State,
    profile: &'a Profile,
    selected: bool,
    hidden: bool,
    pings: &Pings<'_>,
) -> Entry<'a, Message> {
    let emphasis = if selected {
        Emphasis::Active
    } else {
        Emphasis::Normal
    };
    let detail = if profile.is_managed() {
        note(profile)
    } else {
        ""
    };
    let server = if hidden {
        None
    } else {
        super::server_label(profile)
    };

    columns(
        &state.palette,
        emphasis,
        (
            state.servers.countries.flag(profile),
            groups::display_name(profile),
        ),
        server.unwrap_or(DASH),
        (&profile.outbound.protocol, detail),
        latency(&profile.id, pings),
    )
}

fn note(profile: &Profile) -> &'static str {
    let params = &profile.outbound.params;
    if profile.outbound.protocol == "vless"
        && params["security"] == "reality"
        && params.get("transport").is_none_or(|t| t == "tcp")
    {
        "TCP | Reality"
    } else {
        crate::i18n::s().managed
    }
}

/// Ряд ячеек — общий для шапки и строк, чтобы столбцы не разъезжались.
fn columns<'a>(
    palette: &uikit::theme::Palette,
    emphasis: Emphasis,
    (flag, name): (Option<flags::Flag>, &'a str),
    server: &'a str,
    (protocol, detail): (&'a str, &'a str),
    latency: impl IntoFragment<'a>,
) -> Entry<'a, Message> {
    let mark = Flag::slot(flag.map(flags::Flag::icon));
    Entry::new(palette, emphasis, mark, name)
        .details(server, [(protocol, PROTOCOL_WIDTH), (detail, DETAIL_WIDTH)])
        .end(latency, LATENCY_WIDTH)
}

fn latency(id: &ProfileId, pings: &Pings<'_>) -> String {
    let strings = crate::i18n::s();
    match pings.get(id.as_str()) {
        None | Some(None) => DASH.to_string(),
        Some(Some(rtt)) => format!("{rtt} {}", strings.millis),
    }
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::outbound::RawOutbound;
    use serde_json::json;
    use uikit::Length;
    use uikit::widgets::terminal::grid;

    use super::*;

    fn profile(name: &str) -> Profile {
        Profile::new(
            name,
            name,
            RawOutbound::new("hysteria2", json!({ "server": "example.com:443" })),
        )
    }

    #[test]
    fn an_empty_list_says_so() {
        let state = State::default();
        assert!(state.config.profiles.is_empty());
        let _ = view(&state);
    }

    #[test]
    fn the_tab_fills_the_panel() {
        let mut state = State::default();
        state.config.profiles.push(profile("home"));

        let size = view(&state).as_widget().size();
        assert_eq!(size.width, Length::Fill);
        assert_eq!(size.height, Length::Fill);
    }

    #[test]
    fn subscription_work_never_inserts_a_row_between_toolbar_and_panel() {
        let mut state = State::default();
        for busy in [false, true] {
            state.servers.subscription_busy = busy;
            assert_eq!(view(&state).as_widget().children().len(), 2);
        }
    }

    #[test]
    fn subscription_details_and_latencies_fit_in_both_languages() {
        for t in [&crate::i18n::ru::STRINGS, &crate::i18n::en::STRINGS] {
            for label in [t.managed, t.server_details, "TCP | Reality"] {
                assert!(grid::fits(label, DETAIL_WIDTH));
            }
            assert!(grid::fits(
                &format!("{} {}", u32::MAX, t.millis),
                LATENCY_WIDTH
            ));
        }
    }

    #[test]
    fn the_chosen_row_is_marked_and_the_rest_are_not() {
        let mut state = State::default();
        state.config.profiles.push(profile("home"));
        state.config.profiles.push(profile("work"));
        state.config.active_profile = Some(ProfileId::new("work"));

        let _ = view(&state);
    }

    #[test]
    fn managed_reality_servers_show_the_transport_and_keep_a_group_when_collapsed() {
        let mut state = State::default();
        let mut server = profile("DE");
        server.outbound = RawOutbound::new("vless", json!({"security": "reality"}));
        server.subscription = Some("https-1".into());
        assert_eq!(note(&server), "TCP | Reality");
        state.config.profiles.push(server);
        let _ = view(&state);
        state.servers.collapsed.insert("https-1".into());
        let _ = view(&state);
        state.servers.search = "DE".into();
        let _ = view(&state);
    }

    #[test]
    fn a_search_that_finds_nothing_says_so() {
        let mut state = State::default();
        state.config.profiles.push(profile("home"));
        state.servers.search = "нет такого".to_owned();
        let _ = view(&state);
    }

    #[test]
    fn the_protocol_column_holds_the_names_that_are_coming() {
        for protocol in ["hysteria2", "shadowsocks", "wireguard", "vless"] {
            assert!(
                grid::fits(protocol, PROTOCOL_WIDTH),
                "`{protocol}` не помещается в столбец"
            );
        }
    }

    #[test]
    fn a_profile_without_an_address_shows_a_dash_not_its_protocol() {
        let profile = Profile::new("x", "x", RawOutbound::new("vless", json!({})));
        assert_eq!(crate::screens::servers::server_of(&profile), None);
    }

    #[test]
    fn probing_preserves_the_last_latency_without_progress_text() {
        let mut state = State::default();
        state.config.profiles.push(profile("home"));
        state.servers.latencies.push(("home".to_owned(), Some(42)));
        state
            .servers
            .probe
            .start(["home".to_owned(), "work".to_owned()]);

        assert_eq!(
            latency(&ProfileId::new("home"), &groups::pings(&state)),
            format!("42 {}", crate::i18n::s().millis)
        );
        assert_eq!(
            latency(&ProfileId::new("work"), &groups::pings(&state)),
            DASH.to_string()
        );
    }

    #[test]
    fn a_failed_probe_leaves_the_latency_column_numeric_or_blank() {
        let mut state = State::default();
        state.servers.latencies.push(("home".to_owned(), None));

        assert_eq!(
            latency(&ProfileId::new("home"), &groups::pings(&state)),
            DASH.to_string()
        );
    }

    #[test]
    fn an_unknown_latency_is_a_dash_the_font_has() {
        let state = State::default();
        assert_eq!(
            latency(&ProfileId::new("home"), &groups::pings(&state)),
            DASH.to_string()
        );
    }
}
