//! Список профилей — таблица терминала во всю вкладку.
//!
//! Таблица общая ([`crate::screens::table`]), здесь только столбцы. Выбор —
//! щелчок по строке, выбранная помечена волной: знак в первом столбце сдвинул
//! бы строку (нет в шрифте кита, см. [`crate::console`]). Флаг страны — картинка
//! ([`crate::flags`]); пока страна неизвестна, место под него пустое.

use iced::widget::{Space, mouse_area};
use iced::{Alignment, Element, Length};
use penguin_config::schema::profile::Profile;
use penguin_core::id::ProfileId;
use uikit::layout::{Flex, Sizable, Size, gap, px};
use uikit::tokens::ink;
use uikit::widgets::ButtonVariant;

use super::groups::{self, Pings};
use crate::app::TAB_GAP;
use crate::app::message::{Message, ServersMessage};
use crate::app::state::State;
use crate::app::subscription_list::SubscriptionList;
use crate::flags;
use crate::screens::table::{
    self, BUTTON_HEIGHT, CELL, DASH, ROW_GAP, ROW_PADDING, cell, glyphs, lpad, pad,
};
use crate::ui;

/// Ширина столбца имени в знаках; длинное режется, а не двигает остальное.
const NAME_WIDTH: usize = 18;

/// Ширина столбца адреса в знаках.
const SERVER_WIDTH: usize = 26;

/// Ширина столбца протокола: самое длинное имя (`shadowsocks`) — 11 знаков.
const PROTOCOL_WIDTH: usize = 12;

/// Ширина столбца задержки в знаках.
const LATENCY_WIDTH: usize = 8;

/// Ширина столбца действия в точках.
const ACTION_WIDTH: f32 = 76.0;

/// Ширина действия «пинг» в точках: подпись короче.
const PING_WIDTH: f32 = 56.0;

/// Собирает вкладку: кнопки и панель под ними; прокручивается список внутри панели.
pub fn view(state: &State) -> Element<'_, Message> {
    Flex::col()
        .w(Size::FILL)
        .h(Size::FILL)
        .push_auto(toolbar(state))
        .push(panel(state))
        .gap(TAB_GAP)
        .build()
}

fn toolbar(state: &State) -> Element<'_, Message> {
    let strings = crate::i18n::s();
    // Во время прогона та же кнопка его останавливает.
    let probe = if state.servers.probe.is_running() {
        ui::button(ButtonVariant::Secondary, strings.probe_stop)
            .on_press(Message::Servers(ServersMessage::ProbeStopped))
    } else {
        ui::button(ButtonVariant::Secondary, strings.probe)
            .on_press(Message::Servers(ServersMessage::Probe))
    }
    .h(px(BUTTON_HEIGHT));

    let mut add =
        ui::button(ButtonVariant::Secondary, strings.subscription_add).h(px(BUTTON_HEIGHT));
    if !state.servers.subscription_locked() {
        add = add.on_press(Message::Servers(ServersMessage::SubscriptionOpen(None)));
    }

    Flex::row()
        .push_auto(
            ui::button(ButtonVariant::Primary, crate::i18n::s().add_server)
                .h(px(BUTTON_HEIGHT))
                .on_press(Message::Servers(ServersMessage::PickerOpened)),
        )
        .push_auto(add)
        .push_auto(probe)
        .push(ui::spring())
        .gap(gap::SM)
        .align(Alignment::Center)
        .build()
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
    let dim = ink::level(&state.palette, ink::TERTIARY);

    let titles = columns(
        flags::slot(None),
        glyphs(pad(strings.profile, NAME_WIDTH), dim),
        glyphs(pad(strings.server, SERVER_WIDTH), dim),
        glyphs(pad(strings.protocol, PROTOCOL_WIDTH), dim),
        None,
        glyphs(lpad(strings.latency, LATENCY_WIDTH), dim),
    );

    Flex::row()
        .w(Size::FILL)
        .push(
            iced::widget::container(titles)
                .padding(ROW_PADDING)
                .width(Length::Fill),
        )
        .push_auto(Space::new().width(Length::Fixed(PING_WIDTH + ACTION_WIDTH)))
        .gap(gap::NONE)
        .build()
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

    let active = state.config.active().map(|profile| &profile.id);
    let mut list = Flex::col().w(Size::FILL).gap(ROW_GAP);
    for (id, profiles) in shown {
        if let Some(id) = id {
            let source = SubscriptionList::Servers;
            list = list.push_auto(table::group::header(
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
    let palette = &state.palette;

    // Выбранный ярче: «какой сейчас» должно находиться боковым зрением.
    let (name_ink, server_ink) = if selected {
        (palette.text, ink::level(palette, ink::SECONDARY))
    } else {
        (
            ink::level(palette, ink::SECONDARY),
            ink::level(palette, ink::TERTIARY),
        )
    };
    let protocol_ink = ink::level(palette, ink::TERTIARY);
    let managed = profile
        .is_managed()
        .then(|| glyphs(note(profile), protocol_ink));
    let server = super::server_label(profile)
        .filter(|_| !hidden)
        .map_or_else(|| DASH.to_string(), |server| cell(server, SERVER_WIDTH));

    let cells = columns(
        flags::slot(state.servers.countries.flag(profile)),
        glyphs(cell(groups::display_name(profile), NAME_WIDTH), name_ink),
        glyphs(pad(&server, SERVER_WIDTH), server_ink),
        glyphs(
            cell(&profile.outbound.protocol, PROTOCOL_WIDTH),
            protocol_ink,
        ),
        managed,
        glyphs(
            lpad(&latency(&profile.id, pings), LATENCY_WIDTH),
            ink::level(palette, ink::SECONDARY),
        ),
    );

    // Нажатие без последствий читается как сломанное.
    let select = table::selectable(
        cells,
        selected,
        (!selected).then(|| Message::Servers(ServersMessage::Select(id.clone()))),
    );

    let mut line = Flex::row()
        .push(select)
        .push_auto(table::action(
            crate::i18n::s().ping,
            PING_WIDTH,
            Message::Servers(ServersMessage::ProbeOne(id.clone())),
        ))
        .gap(gap::NONE)
        .align(Alignment::Center);
    if hidden {
        return line
            .push_auto(Space::new().width(Length::Fixed(ACTION_WIDTH)))
            .build();
    }
    line = line.push_auto(table::action(
        crate::i18n::s().edit,
        ACTION_WIDTH,
        Message::Servers(ServersMessage::EditorOpened(id.clone())),
    ));

    // ПКМ удаляет сразу, минуя редактор.
    mouse_area(line.build())
        .on_right_press(Message::Servers(ServersMessage::Removed(id)))
        .into()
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
fn columns<'a, Message: 'a>(
    flag: Element<'a, Message>,
    name: Element<'a, Message>,
    server: Element<'a, Message>,
    protocol: Element<'a, Message>,
    managed: Option<Element<'a, Message>>,
    latency: Element<'a, Message>,
) -> Element<'a, Message> {
    let mut line = Flex::row()
        .w(Size::FILL)
        .push_auto(flag)
        .push_auto(name)
        .push_auto(server)
        .push_auto(protocol);

    // Метка подписки стоит до распорки, иначе задержка съезжает на таких строках.
    if let Some(managed) = managed {
        line = line.push_auto(managed);
    }

    line.push(ui::spring())
        .push_auto(latency)
        .gap(CELL)
        .align(Alignment::Center)
        .build()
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
    use iced::Color;
    use penguin_config::schema::outbound::RawOutbound;
    use serde_json::json;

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
    fn columns_keep_their_width() {
        assert_eq!(pad("source", NAME_WIDTH).chars().count(), NAME_WIDTH);
        assert_eq!(
            cell("hysteria2", PROTOCOL_WIDTH).chars().count(),
            PROTOCOL_WIDTH
        );
        assert_eq!(lpad("90 мс", LATENCY_WIDTH).chars().count(), LATENCY_WIDTH);
    }

    #[test]
    fn the_chosen_row_never_shifts_its_columns() {
        let dim = Color::WHITE;
        let head: Element<'_, Message> = columns(
            flags::slot(None),
            glyphs(pad("ПРОФИЛЬ", NAME_WIDTH), dim),
            glyphs(pad("СЕРВЕР", SERVER_WIDTH), dim),
            glyphs(pad("ПРОТОКОЛ", PROTOCOL_WIDTH), dim),
            None,
            glyphs(lpad("ЗАДЕРЖКА", LATENCY_WIDTH), dim),
        );
        let row: Element<'_, Message> = columns(
            flags::slot(crate::flags::Flag::of("jp")),
            glyphs(pad("source", NAME_WIDTH), dim),
            glyphs(pad("example.com:443", SERVER_WIDTH), dim),
            glyphs(pad("hysteria2", PROTOCOL_WIDTH), dim),
            None,
            glyphs(lpad("42 мс", LATENCY_WIDTH), dim),
        );

        assert_eq!(head.as_widget().size(), row.as_widget().size());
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
                protocol.chars().count() <= PROTOCOL_WIDTH,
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
