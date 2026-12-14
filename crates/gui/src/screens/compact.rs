//! Окно в покое: консоль и одна кнопка.
//!
//! Консоль рисует [`crate::console`]; здесь её строки: конфигурация,
//! заголовок трафика, поток данных (пока соединение поднимается или работает) и
//! цифры, прижатые к нижнему краю.

pub mod menu;

use iced::widget::text;
use iced::{Color, Element, color};
use penguin_config::schema::profile::Profile;
use penguin_core::id::ProfileId;
use penguin_core::state::TunnelState;
use penguin_core::stats::format_bytes;
use uikit::ThemeType;
use uikit::layout::{Flex, Sizable, Size, gap, px};
use uikit::tokens::type_scale;
use uikit::widgets::Button;

use crate::app::message::{HomeMessage, Message};
use crate::app::state::State;
use crate::console::{self, Choice, Line, Picker, Reveal};
use crate::flags::Flag;
use crate::screens::servers::display_name;
use crate::screens::tunnel::{describe_button, describe_service_button};

/// Высота кнопки: единственное действие окна не должно быть легко промахнуть.
const BUTTON_HEIGHT: f32 = 40.0;

/// Значение, которого нет: дефис, а не тире (см. правило про глифы в [`crate::console`]).
const NONE: &str = "-";

/// Нижняя граница шкалы в байтах в секунду, чтобы мелкие пакеты не давали полный ход.
const MIN_SCALE: u64 = 64 * 1024;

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
        .push(console::console(
            &state.palette,
            &lines(state),
            reveal(state),
            (!state.connection.locks_profile()).then_some(&picker),
        ))
        .push_auto(button(state))
        .gap(gap::SM)
        .build()
}

fn lines(state: &State) -> Vec<Line> {
    let mut lines = config(state);
    let strings = crate::i18n::s();
    let connection = &state.connection;
    let colors = streaming(state).then(|| band_colors(state.theme));
    if colors.is_none() {
        // Пустота прижимает раздел трафика к нижнему краю.
        lines.push(Line::Space);
    }
    lines.push(Line::Section(strings.traffic.to_uppercase()));
    if let Some(colors) = colors {
        let loads = loads(state);
        lines.push(Line::Stream(std::array::from_fn(|i| (loads[i], colors[i]))));
    }
    let directions = [
        (strings.incoming, connection.rate.down_bps),
        (strings.outgoing, connection.rate.up_bps),
    ];
    for (i, (label, speed)) in directions.into_iter().enumerate() {
        let marker = colors.map(|colors| colors[i]);
        lines.push(Line::Pair(label.to_uppercase(), rate(speed), marker));
    }
    lines
}

/// Цвета входящего и исходящего трафика для графика и меток под ним.
/// Смесь 1:1 даёт тон акцента темы. На сетке области разделены просветом.
fn band_colors(theme: ThemeType) -> [Color; 2] {
    match theme {
        ThemeType::LightBlue => [color!(0x10155c), color!(0x005359)],
        ThemeType::LightGreen => [color!(0x002239), color!(0x2e541f)],
        ThemeType::LightOrange => [color!(0x4a001c), color!(0x654500)],
        ThemeType::LightPurple => [color!(0x001860), color!(0x792d76)],
        ThemeType::Dark => [color!(0xb394ff), color!(0xd1f2ff)],
    }
}

/// Поток показывается, пока тоннель поднимается, работает или переподключается.
fn streaming(state: &State) -> bool {
    matches!(
        state.connection.tunnel,
        TunnelState::Connecting { .. }
            | TunnelState::Connected { .. }
            | TunnelState::Reconnecting { .. }
    )
}

/// Обе скорости на одной шкале. Корень сохраняет видимость слабого потока.
fn loads(state: &State) -> [f32; 2] {
    let connection = &state.connection;
    if !connection.tunnel.is_active() {
        return [0.0; 2];
    }
    let peak = connection.graph_scale();
    let scale = peak.down_bps.max(peak.up_bps).max(MIN_SCALE) as f32;
    let flow = |rate: u64| (rate as f32 / scale).sqrt();
    [flow(connection.rate.down_bps), flow(connection.rate.up_bps)]
}

fn reveal(state: &State) -> Reveal {
    match state.boot.progress() {
        Some(fraction) if fraction < 1.0 => Reveal::Typing(fraction),
        _ => Reveal::Done,
    }
}

fn config(state: &State) -> Vec<Line> {
    let strings = crate::i18n::s();
    let head = Line::Section(strings.configuration.to_uppercase());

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
fn details(state: &State, profile: &Profile) -> [Line; menu::ROWS] {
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
fn choices(state: &State, top: f32) -> Vec<Line> {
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
    state.servers.countries.flag(profile)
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
fn pair(label: &str, value: String) -> Line {
    Line::Pair(label.to_uppercase(), value, None)
}

fn button(state: &State) -> Element<'_, Message> {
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

fn rate(bytes: u64) -> String {
    format!("{}/с", format_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use iced::Length;
    use penguin_config::schema::outbound::RawOutbound;
    use penguin_config::schema::profile::Profile;
    use penguin_config::schema::routing::TunnelMode;
    use penguin_config::schema::{SubscriptionRouting, SubscriptionSettings};
    use penguin_core::id::ProfileId;
    use penguin_core::state::TunnelState;
    use serde_json::json;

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
        assert!(
            lines(&state)
                .iter()
                .any(|line| matches!(line, Line::Pick(..)))
        );

        let closed = lines(&state).len();
        state.profile_menu = Some(0.0);
        let open = lines(&state);
        // Иначе поток ниже сменит место в дереве и начнётся заново.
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
        let Some(Line::Section(head)) = lines(&state).into_iter().next() else {
            panic!("первой строкой не заголовок раздела")
        };
        assert_eq!(head, crate::i18n::s().configuration.to_uppercase());
    }

    #[test]
    fn without_a_connection_there_is_no_stream() {
        for state in [State::default(), with_profile()] {
            let lines = lines(&state);
            assert!(!lines.iter().any(|line| matches!(line, Line::Stream(_))));
            assert!(matches!(lines.last(), Some(Line::Pair(..))), "цифр нет");

            let at = lines
                .iter()
                .position(|line| matches!(line, Line::Space))
                .expect("пустоты нет");
            assert!(matches!(lines[at + 1], Line::Section(_)), "не над трафиком");
            assert_eq!(lines.len(), at + 4);
            let s = crate::i18n::s();
            for (line, label) in lines[at + 2..].iter().zip([s.incoming, s.outgoing]) {
                assert!(matches!(line, Line::Pair(name, _, None) if name == &label.to_uppercase()));
            }
        }
    }

    #[test]
    fn the_stream_appears_once_the_connection_starts() {
        let mut state = with_profile();
        for tunnel in [
            TunnelState::Connecting {
                profile: ProfileId::new("home"),
            },
            TunnelState::Connected {
                profile: ProfileId::new("home"),
                uptime_secs: 1,
            },
        ] {
            state.connection.set_tunnel(tunnel);
            assert!(
                lines(&state)
                    .iter()
                    .any(|line| matches!(line, Line::Stream(_)))
            );
        }
    }

    #[test]
    fn a_stream_without_a_tunnel_stays_at_rest() {
        let mut state = State::default();
        state.connection.apply_throughput(
            penguin_core::stats::Throughput {
                up_bps: 4_096,
                down_bps: 0,
            },
            penguin_core::stats::Traffic::default(),
            0,
        );

        assert_eq!(loads(&state), [0.0; 2], "тоннеля нет — полотно стоит");

        state.connection.online = true;
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        assert_eq!(loads(&state), [0.0, 0.25]);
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
        assert_eq!(loads(&state), [0.5; 2]);
        state.connection.rate.up_bps = 10_000;
        assert_eq!(loads(&state), [0.5, 0.1]);
    }

    #[test]
    fn the_stream_reads_the_freshest_sample_against_the_peak() {
        let mut state = State::default();
        state.connection.online = true;
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        assert_eq!(loads(&state), [0.0; 2]);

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
        assert_eq!(loads(&state), [0.0, 1.0]);

        state.connection.apply_throughput(
            penguin_core::stats::Throughput {
                up_bps: 1_000_000,
                down_bps: 250_000,
            },
            penguin_core::stats::Traffic::default(),
            0,
        );
        assert_eq!(
            loads(&state),
            [0.25, 0.5],
            "скорость упала вчетверо от пика"
        );
    }

    #[test]
    fn equal_mix_of_bands_has_the_theme_accent_hue() {
        // Сравниваем тон без влияния яркости и насыщенности.
        fn hue(color: Color) -> [f32; 3] {
            let min = color.r.min(color.g).min(color.b);
            let range = color.r.max(color.g).max(color.b) - min;
            [color.r, color.g, color.b].map(|channel| (channel - min) / range)
        }

        for &theme in ThemeType::ALL {
            let [incoming, outgoing] = band_colors(theme);
            let mixed = hue(uikit::color::mix(incoming, outgoing, 0.5));
            let accent = hue(theme.to_iced_theme().palette().primary);
            for (a, b) in mixed.into_iter().zip(accent) {
                assert!((a - b).abs() < 0.02, "{theme:?}: {mixed:?} / {accent:?}");
            }
        }
    }

    #[test]
    fn both_bands_keep_high_contrast_on_every_console_even_at_rest() {
        use uikit::color::{contrast_ratio, over, with_alpha};

        for &theme in ThemeType::ALL {
            let (background, _) = uikit::container::log_terminal_tones(theme == ThemeType::Dark);
            for color in band_colors(theme) {
                let bit = over(background, with_alpha(color, console::STREAM_MIN_OPACITY));
                let contrast = contrast_ratio(bit, background);
                assert!(contrast >= 7.0, "{theme:?}: {contrast:.2}");
            }
        }
    }

    #[test]
    fn incoming_and_outgoing_have_distinct_lightness_in_every_theme() {
        use uikit::color::{contrast_ratio, over, with_alpha};

        for &theme in ThemeType::ALL {
            let (background, _) = uikit::container::log_terminal_tones(theme == ThemeType::Dark);
            let [incoming, outgoing] = band_colors(theme);
            for opacity in [console::STREAM_MIN_OPACITY, 1.0] {
                let bit = |color| over(background, with_alpha(color, opacity));
                let contrast = contrast_ratio(bit(incoming), bit(outgoing));
                assert!(contrast >= 1.8, "{theme:?}: {contrast:.2}");
            }
        }
    }

    #[test]
    fn switching_the_theme_recolors_both_directions_of_a_live_stream() {
        let (mut app, _) = crate::app::App::new(ThemeType::Dark, false);
        app.state_mut()
            .connection
            .set_tunnel(TunnelState::Connecting {
                profile: ProfileId::new("home"),
            });
        let mut palettes: Vec<[Color; 2]> = Vec::new();
        for _ in ThemeType::ALL {
            let bands = lines(app.state())
                .into_iter()
                .find_map(|line| match line {
                    Line::Stream(bands) => Some(bands),
                    _ => None,
                })
                .expect("нет графика трафика");
            let colors = bands.map(|(_, color)| color);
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
    fn the_stream_stands_between_the_traffic_heading_and_its_numbers() {
        let mut state = with_profile();
        state.connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        let lines = lines(&state);

        let at = lines
            .iter()
            .position(|line| matches!(line, Line::Stream(_)))
            .expect("потока нет");
        assert!(matches!(lines[at - 1], Line::Section(_)), "без подписи");
        let Line::Stream(bands) = lines[at] else {
            unreachable!()
        };
        let s = crate::i18n::s();
        assert_eq!(lines.len(), at + 1 + bands.len());
        for (i, label) in [s.incoming, s.outgoing].iter().enumerate() {
            let Line::Pair(name, _, marker) = &lines[at + i + 1] else {
                panic!("нет подписи ленты");
            };
            assert_eq!(name, &label.to_uppercase());
            assert_eq!(*marker, Some(bands[i].1));
        }
    }

    #[test]
    fn service_activity_and_failures_do_not_add_console_rows() {
        let mut state = with_profile();
        for stopping in [false, true] {
            state.connection.stopping = stopping;
            state.connection.mark_offline("служба остановлена");
            assert!(matches!(lines(&state)[config(&state).len()], Line::Space));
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
        for line in &lines(&with_profile()) {
            let (label, value) = match line {
                Line::Pair(label, value, _)
                | Line::Pick(label, value, _)
                | Line::Choice(Choice {
                    name: label,
                    note: value,
                    ..
                }) => (label.as_str(), value.as_str()),
                Line::Section(label) => (label.as_str(), ""),
                Line::Blank | Line::Stream(_) | Line::Space => continue,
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
        let latency = lines(&with_profile())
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
