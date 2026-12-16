//! Окно в покое: консоль и одна кнопка.
//!
//! Консоль рисует [`uikit::widgets::console`]; здесь её строки: конфигурация,
//! заголовок трафика и две скорости с историей текущего подключения.

mod history;
pub mod menu;

use std::time::Instant;

use penguin_config::schema::profile::Profile;
use penguin_core::id::ProfileId;
use penguin_core::state::TunnelState;
use penguin_core::stats::format_bytes;
use uikit::Element;
use uikit::layout::{Flex, Sizable, Size, gap, px};
use uikit::tokens::graph::band_colors;
use uikit::tokens::type_scale;
use uikit::widget::text;
use uikit::widgets::console::{self, Choice, Picker, Reveal};
use uikit::widgets::{Button, Flag};

use self::history::History;
use crate::app::message::{HomeMessage, Message};
use crate::app::state::{GRAPH_POINTS, State};
use crate::screens::servers::display_name;
use crate::screens::tunnel::{describe_button, describe_service_button};

type Trace<'a> = uikit::widgets::Trace<History<'a>, GRAPH_POINTS>;
type Line<'a> = console::Line<Trace<'a>>;

/// Высота кнопки: единственное действие окна не должно быть легко промахнуть.
const BUTTON_HEIGHT: f32 = 40.0;

const NONE: &str = uikit::widgets::terminal::DASH;

/// Собирает компактный экран.
pub fn view(state: &State) -> Element<'_, Message> {
    let picker = Picker {
        toggle: Message::Home(HomeMessage::ProfileMenu(state.profile_menu.is_none())),
        choose: |at| Message::Home(HomeMessage::ProfileChosen(at)),
        scroll: |rows| Message::Home(HomeMessage::ProfileScrolled(rows)),
    };

    // Размер колонки явный: растянутая консоль в группе «по содержимому» схлопнется.
    Flex::col()
        .w(Size::FILL)
        .h(Size::FILL)
        .push(console::view(
            &state.palette,
            &lines(state, Instant::now()),
            reveal(state),
            (!state.connection.locks_profile()).then_some(&picker),
        ))
        .push_auto(connection_action(state))
        .gap(gap::SM)
        .build()
}

fn lines(state: &State, now: Instant) -> Vec<Line<'_>> {
    let mut lines = config(state);
    let strings = crate::i18n::s();
    let connection = &state.connection;
    let [down, up] = History::pair(connection);
    let [incoming, outgoing] = band_colors(state.theme);
    lines.push(Line::Section(
        strings.traffic.to_uppercase(),
        Some(uptime(connection.uptime_secs(now))),
    ));
    lines.push(Line::Pair(
        strings.incoming.to_uppercase(),
        rate(down.current()),
        Some(Trace::new(down, incoming)),
    ));
    lines.push(Line::Pair(
        strings.outgoing.to_uppercase(),
        rate(up.current()),
        Some(Trace::new(up, outgoing)),
    ));
    lines
}

fn reveal(state: &State) -> Reveal {
    match state.boot.progress() {
        Some(fraction) if fraction < 1.0 => Reveal::Typing(fraction),
        _ => Reveal::Done,
    }
}

fn config(state: &State) -> Vec<Line<'static>> {
    let strings = crate::i18n::s();
    let head = Line::Section(strings.configuration.to_uppercase(), None);

    let Some(profile) = state.selected_profile() else {
        return vec![head, pair(strings.profile, strings.no_profiles.to_owned())];
    };

    let mut lines = vec![
        head,
        Line::Pick(
            strings.profile.to_uppercase(),
            display_name(profile).to_owned(),
            flag(state, profile),
        ),
    ];
    match state.profile_menu {
        Some(top) => lines.extend(choices(state, top)),
        None => lines.extend(details(state, profile)),
    }
    lines
}

/// Строки под профилем; открытый список встаёт на их место.
fn details(state: &State, profile: &Profile) -> [Line<'static>; menu::ROWS] {
    let strings = crate::i18n::s();
    [
        pair(
            strings.server,
            crate::screens::servers::server_label(profile)
                .filter(|_| !state.config.hides_server(profile))
                .map_or_else(|| NONE.to_owned(), str::to_owned),
        ),
        pair(strings.protocol, profile.outbound.protocol.clone()),
        pair(strings.latency, latency(state, &profile.id)),
        pair(
            strings.global_mode,
            crate::i18n::mode_label(state.config.routing.mode).to_owned(),
        ),
        pair(strings.rules, state.config.routing.rules.len().to_string()),
    ]
}

/// Видимое окно списка профилей; недостающие строки пустые, чтобы ниже ничего не съехало.
fn choices(state: &State, top: f32) -> Vec<Line<'static>> {
    let config = &state.config;
    let active = state.selected_profile().map(|profile| &profile.id);
    let mut lines: Vec<Line> = menu::window(top, config.profiles.len())
        .map(|at| {
            let profile = &config.profiles[at];
            let chosen = active == Some(&profile.id);
            Line::Choice(Choice {
                name: display_name(profile).to_owned(),
                note: latency(state, &profile.id),
                chosen,
                index: at,
                flag: flag(state, profile),
            })
        })
        .collect();
    lines.resize_with(menu::ROWS, || Line::Blank);
    lines
}

/// Флаг страны сервера профиля, если она известна.
fn flag(state: &State, profile: &Profile) -> Option<Flag> {
    state
        .servers
        .countries
        .flag(profile)
        .map(crate::flags::Flag::icon)
}

/// Последняя задержка профиля или дефис.
fn latency(state: &State, profile: &ProfileId) -> String {
    state
        .servers
        .latencies
        .iter()
        .find(|(id, _)| id == profile.as_str())
        .and_then(|(_, rtt)| *rtt)
        .map_or_else(
            || NONE.to_owned(),
            |rtt| format!("{rtt} {}", crate::i18n::s().millis),
        )
}

/// Строка «поле — значение»; заглавные только для консоли, переводы общие.
fn pair(label: &str, value: String) -> Line<'static> {
    Line::Pair(label.to_uppercase(), value, None)
}

fn connection_action(state: &State) -> Element<'_, Message> {
    let connection = &state.connection;
    let (label, variant) = if connection.online {
        describe_button(&connection.tunnel)
    } else {
        describe_service_button(connection.starting)
    };

    let button = Button::new(text(label).size(type_scale::LEAD))
        .variant(variant)
        .h(px(BUTTON_HEIGHT))
        .w(Size::FILL);
    if connection.is_busy_with_service() || matches!(connection.tunnel, TunnelState::Disconnecting)
    {
        return button.into();
    }
    button
        .on_press(Message::Home(HomeMessage::ToggleConnection))
        .into()
}

fn uptime(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = seconds / 60 % 60;
    let seconds = seconds % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

fn rate(bytes: u64) -> String {
    format!("{}/с", format_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::outbound::RawOutbound;
    use penguin_config::schema::profile::Profile;
    use penguin_config::schema::routing::TunnelMode;
    use penguin_config::schema::{SubscriptionRouting, SubscriptionSettings};
    use penguin_core::id::ProfileId;
    use penguin_core::state::TunnelState;
    use serde_json::json;
    use uikit::{Color, Length, ThemeType};

    use super::*;

    /// Знаки, которых в моноширинном шрифте кита может не быть.
    const RISKY: [char; 3] = ['—', '–', '…'];

    fn with_profile() -> State {
        let mut state = State::default();
        state.config.profiles.push(Profile::new(
            "home",
            "home",
            RawOutbound::new("hysteria2", json!({ "server": "example.com:443" })),
        ));
        state
    }

    fn latest_levels(state: &State) -> [f32; 2] {
        History::pair(&state.connection).map(|history| history.levels().next_back().unwrap())
    }

    fn trace<'a>(line: &Line<'a>, label: &str, speed: u64) -> Trace<'a> {
        let Line::Pair(name, value, Some(trace)) = line else {
            panic!("нет графика для {label}");
        };
        assert_eq!(name, &label.to_uppercase());
        assert_eq!(value, &rate(speed));
        assert_eq!(trace.history.current(), speed);
        *trace
    }

    fn traces(state: &State) -> [Trace<'_>; 2] {
        let rows = lines(state, Instant::now());
        let [Line::Section(title, time), down, up] = &rows[config(state).len()..] else {
            panic!("ожидались заголовок трафика и две скорости");
        };
        let strings = crate::i18n::s();
        assert_eq!(title, &strings.traffic.to_uppercase());
        let speeds = if state.connection.tunnel.is_active() {
            state.connection.rate
        } else {
            assert_eq!(time.as_deref(), Some("00:00:00"));
            Default::default()
        };
        [
            trace(down, strings.incoming, speeds.down_bps),
            trace(up, strings.outgoing, speeds.up_bps),
        ]
    }

    #[test]
    fn the_column_declares_its_own_size() {
        let state = State::default();
        let element = view(&state);
        let size = element.as_widget().size();

        assert_eq!(size.width, Length::Fill);
        assert_eq!(size.height, Length::Fill);
    }

    #[test]
    fn the_profile_line_opens_a_menu() {
        let mut state = with_profile();
        let now = Instant::now();
        assert!(
            lines(&state, now)
                .iter()
                .any(|line| matches!(line, Line::Pick(..)))
        );

        let closed = lines(&state, now).len();
        state.profile_menu = Some(0.0);
        let open = lines(&state, now);
        // Раскрытие списка не должно сдвигать графики.
        assert_eq!(open.len(), closed, "список сдвинул строки под собой");
        assert!(matches!(
            open[2],
            Line::Choice(Choice {
                chosen: true,
                index: 0,
                ..
            })
        ));
        let _ = view(&state);
    }

    #[test]
    fn numbered_subscription_locations_share_a_label_but_keep_their_selection() {
        let mut state = State::default();
        let servers = [1, 2].map(|n| {
            let mut profile = Profile::new(
                format!("pl-{n}"),
                format!("Польша {n}"),
                RawOutbound::new("vless", json!({"server": format!("pl{n}.example:443")})),
            );
            profile.subscription = Some("https-test".into());
            profile.country = Some("PL".into());
            profile
        });
        state.config.profiles = servers.to_vec();
        state.config.active_profile = Some(servers[1].id.clone());
        state.profile_menu = Some(0.0);
        let menu = config(&state);
        assert!(matches!(&menu[1], Line::Pick(_, name, _) if name == "Польша"));
        for (index, line) in menu[2..4].iter().enumerate() {
            let Line::Choice(choice) = line else {
                panic!("expected server");
            };
            assert_eq!(choice.name, "Польша");
            assert_eq!(choice.index, index);
            assert_eq!(choice.chosen, index == 1);
        }
        state
            .config
            .merge_subscription(servers.into_iter().rev().collect(), false);
        let active = state.config.active().unwrap();
        assert_eq!(
            crate::screens::servers::server_of(active),
            Some("pl2.example:443")
        );
    }

    #[test]
    fn renders_without_profiles() {
        let state = State::default();
        let _ = view(&state);
    }

    #[test]
    fn renders_connected() {
        let mut state = State::default();
        state.connection.online = true;
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 42,
        });
        let _ = view(&state);
    }

    #[test]
    fn the_console_opens_with_the_configuration() {
        let state = with_profile();
        let Some(Line::Section(head, None)) = lines(&state, Instant::now()).into_iter().next()
        else {
            panic!("первой строкой не заголовок раздела")
        };
        assert_eq!(head, crate::i18n::s().configuration.to_uppercase());
    }

    #[test]
    fn traffic_header_shows_connection_time_even_without_graph_samples() {
        let mut state = with_profile();
        let now = Instant::now();
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 90_061,
        });
        let rows = lines(&state, now);
        let Line::Section(_, time) = &rows[config(&state).len()] else {
            panic!("нет заголовка трафика");
        };
        assert_eq!(time.as_deref(), Some("25:01:01"));
    }

    #[test]
    fn both_charts_show_zero_even_without_a_profile_or_connection() {
        for mut state in [State::default(), with_profile()] {
            state.connection.rate.up_bps = 123_456;
            state.connection.rate.down_bps = 654_321;
            for trace in traces(&state) {
                assert!(trace.history.levels().eq([0.0]));
            }
        }
    }

    #[test]
    fn both_charts_appear_when_connecting_and_stay_during_reconnection() {
        let mut state = with_profile();
        for tunnel in [
            TunnelState::Connecting {
                profile: ProfileId::new("home"),
            },
            TunnelState::Connected {
                profile: ProfileId::new("home"),
                uptime_secs: 1,
            },
            TunnelState::Reconnecting {
                profile: ProfileId::new("home"),
                attempt: 1,
                reason: "тайм-аут".into(),
            },
        ] {
            state.connection.set_tunnel(tunnel);
            for trace in traces(&state) {
                assert!(trace.history.levels().eq([0.0]));
            }
        }
    }

    #[test]
    fn histories_without_a_tunnel_stay_at_rest() {
        let mut state = State::default();
        state.connection.apply_throughput(
            penguin_core::stats::Throughput {
                up_bps: 4_096,
                down_bps: 0,
            },
            penguin_core::stats::Traffic::default(),
            0,
        );

        assert_eq!(latest_levels(&state), [0.0; 2]);

        state.connection.online = true;
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        assert_eq!(latest_levels(&state), [0.0, 0.25]);
    }

    #[test]
    fn both_directions_use_the_same_scale_even_after_different_peaks() {
        let mut state = State::default();
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        for (down_bps, up_bps) in [(1_000_000, 0), (250_000, 250_000)] {
            state.connection.apply_throughput(
                penguin_core::stats::Throughput { down_bps, up_bps },
                penguin_core::stats::Traffic::default(),
                0,
            );
        }
        assert_eq!(latest_levels(&state), [0.5; 2]);
        state.connection.rate.up_bps = 10_000;
        assert_eq!(latest_levels(&state), [0.5, 0.1]);
    }

    #[test]
    fn histories_read_the_freshest_sample_against_the_peak() {
        let mut state = State::default();
        state.connection.online = true;
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        assert_eq!(latest_levels(&state), [0.0; 2]);

        for step in 1..=4 {
            state.connection.apply_throughput(
                penguin_core::stats::Throughput {
                    up_bps: step * 1_000_000,
                    down_bps: 0,
                },
                penguin_core::stats::Traffic::default(),
                0,
            );
        }
        assert_eq!(latest_levels(&state), [0.0, 1.0]);

        state.connection.apply_throughput(
            penguin_core::stats::Throughput {
                up_bps: 1_000_000,
                down_bps: 250_000,
            },
            penguin_core::stats::Traffic::default(),
            0,
        );
        assert_eq!(
            latest_levels(&state),
            [0.25, 0.5],
            "скорость упала вчетверо от пика"
        );
    }

    #[test]
    fn switching_the_theme_recolors_both_charts() {
        let (mut app, _) = crate::app::App::new(ThemeType::Dark, false);
        app.state_mut()
            .connection
            .set_tunnel(TunnelState::Connecting {
                profile: ProfileId::new("home"),
            });
        let mut palettes: Vec<[Color; 2]> = Vec::new();
        for _ in ThemeType::ALL {
            let colors = traces(app.state()).map(|trace| trace.color);
            assert_eq!(colors, band_colors(app.state().theme));
            assert_ne!(colors[0], colors[1]);
            for previous in &palettes {
                assert_ne!(previous[0], colors[0]);
                assert_ne!(previous[1], colors[1]);
            }
            palettes.push(colors);
            let _ = app.next_theme();
        }
    }

    #[test]
    fn each_rate_keeps_its_own_history_as_samples_arrive() {
        use penguin_core::stats::{Throughput, Traffic};

        let mut state = with_profile();
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        let samples = [(1_000_000, 62_500), (250_000, 1_000_000), (0, 250_000)];
        let incoming = [1.0, 0.5, 0.0];
        let outgoing = [0.25, 1.0, 0.5];
        for (i, (down_bps, up_bps)) in samples.into_iter().enumerate() {
            state.connection.apply_throughput(
                Throughput { down_bps, up_bps },
                Traffic::default(),
                1,
            );
            let [down, up] = traces(&state);
            assert!(down.history.levels().eq(incoming[..=i].iter().copied()));
            assert!(up.history.levels().eq(outgoing[..=i].iter().copied()));
        }
    }

    #[test]
    fn service_activity_and_failures_do_not_add_console_rows() {
        let mut state = with_profile();
        for stopping in [false, true] {
            state.connection.stopping = stopping;
            state.connection.mark_offline("служба остановлена");
            for chart in traces(&state) {
                assert!(chart.history.levels().eq([0.0]));
            }
        }
    }

    #[test]
    fn a_subscription_keeps_the_global_mode_in_the_console() {
        let mut state = with_profile();
        state.config.profiles[0].subscription = Some("https-test".into());
        state.config.set_subscription(
            "https-test".into(),
            SubscriptionSettings {
                use_routing: true,
                routing: Some(SubscriptionRouting::default()),
                ..Default::default()
            },
        );
        let title = crate::i18n::s().global_mode.to_uppercase();
        for mode in TunnelMode::ALL {
            state.config.routing.mode = mode;
            let value = config(&state).into_iter().find_map(|line| match line {
                Line::Pair(label, value, _) if label == title => Some(value),
                _ => None,
            });
            assert_eq!(value.as_deref(), Some(crate::i18n::mode_label(mode)));
        }
    }

    #[test]
    fn no_console_value_uses_a_glyph_the_font_may_lack() {
        for line in &lines(&with_profile(), Instant::now()) {
            let (label, value) = match line {
                Line::Pair(label, value, _)
                | Line::Pick(label, value, _)
                | Line::Choice(Choice {
                    name: label,
                    note: value,
                    ..
                }) => (label.as_str(), value.as_str()),
                Line::Section(label, note) => (label.as_str(), note.as_deref().unwrap_or("")),
                Line::Blank => continue,
            };

            for glyph in RISKY {
                assert!(
                    !label.contains(glyph),
                    "в подписи «{label}» знак {glyph}, которого в шрифте может не быть"
                );
                assert!(
                    !value.contains(glyph),
                    "в значении «{value}» знак {glyph}, которого в шрифте может не быть"
                );
            }
        }
    }

    #[test]
    fn a_profile_without_a_latency_still_ends_at_the_right_edge() {
        let latency = lines(&with_profile(), Instant::now())
            .into_iter()
            .find_map(|line| match line {
                Line::Pair(label, value, _) if label == crate::i18n::s().latency.to_uppercase() => {
                    Some(value)
                }
                _ => None,
            })
            .expect("строки задержки нет");

        assert_eq!(latency, NONE);
    }

    #[test]
    fn sizes_read_in_human_units() {
        assert_eq!(rate(0), "0 Б/с");
        assert_eq!(rate(512), "512 Б/с");
        assert_eq!(rate(1024), "1.0 КБ/с");
        assert_eq!(rate(1024 * 1024 * 3 / 2), "1.5 МБ/с");
    }

    #[test]
    fn the_console_shows_the_measured_bytes_per_second() {
        use penguin_core::stats::Traffic;

        let mut state = State::default();
        let sample = Traffic {
            downloaded: 2048,
            uploaded: 1024,
            ..Traffic::default()
        };
        let speed = sample.rate_since(&Traffic::default(), 2.0);
        state.connection.apply_throughput(speed, sample, 1);
        assert_eq!(rate(state.connection.rate.down_bps), "1.0 КБ/с");
        assert_eq!(rate(state.connection.rate.up_bps), "512 Б/с");
    }

    #[test]
    fn rate_is_bytes_per_second_not_bits() {
        assert_eq!(rate(8 * 1024), "8.0 КБ/с");
    }
}
