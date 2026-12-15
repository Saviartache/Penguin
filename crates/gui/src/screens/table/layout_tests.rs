use iced::advanced::graphics::text::font_system;
use iced::advanced::renderer::Headless;
use iced::advanced::widget::{Id, Operation, Tree};
use iced::advanced::{Layout, Shell, clipboard, layout, mouse};
use iced::{Element, Pixels, Rectangle, Renderer, Size};
use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_config::schema::rule::{Condition, Leaf, RuleAction};
use penguin_config::schema::{SubscriptionRouting, SubscriptionRule};
use penguin_core::state::TunnelState;
use serde_json::json;

use crate::app::{App, COMPACT, Message, State};
use crate::screens::{compact, rules, servers, settings};

#[derive(Default)]
struct Labels(Vec<(String, Rectangle)>);

impl Operation for Labels {
    fn traverse(&mut self, visit: &mut dyn FnMut(&mut dyn Operation)) {
        visit(self);
    }

    fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
        self.0.push((value.to_owned(), bounds));
    }
}

impl Labels {
    fn measure(view: Element<'_, Message>, width: f32) -> Self {
        Self::inspect(view, width, None).0
    }

    fn click(view: Element<'_, Message>, width: f32, label: &str) -> Message {
        let (_, mut messages) = Self::inspect(view, width, Some(label));
        assert_eq!(messages.len(), 1, "{label}");
        messages.remove(0)
    }

    fn inspect(
        mut view: Element<'_, Message>,
        width: f32,
        click: Option<&str>,
    ) -> (Self, Vec<Message>) {
        font_system()
            .write()
            .unwrap()
            .load_font(uikit::font::NERD_FONT_BYTES.into());
        let renderer = iced::futures::executor::block_on(<Renderer as Headless>::new(
            crate::ui::FONT,
            Pixels(16.0),
            Some("tiny-skia"),
        ))
        .unwrap();
        let mut tree = Tree::new(&view);
        let limits = layout::Limits::new(Size::ZERO, Size::new(width, 480.0));
        let node = view.as_widget_mut().layout(&mut tree, &renderer, &limits);
        let mut labels = Self::default();
        view.as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
        let mut messages = Vec::new();
        if let Some(label) = click {
            let cursor = mouse::Cursor::Available(labels.get(label).center());
            for event in [
                mouse::Event::ButtonPressed(mouse::Button::Left),
                mouse::Event::ButtonReleased(mouse::Button::Left),
            ] {
                view.as_widget_mut().update(
                    &mut tree,
                    &iced::Event::Mouse(event),
                    Layout::new(&node),
                    cursor,
                    &renderer,
                    &mut clipboard::Null,
                    &mut Shell::new(&mut messages),
                    &node.bounds(),
                );
            }
        }
        (labels, messages)
    }

    fn get(&self, label: &str) -> Rectangle {
        self.0
            .iter()
            .find(|(s, _)| s == label)
            .unwrap_or_else(|| panic!("нет подписи {label}"))
            .1
    }

    fn column(&self, header: &str, values: &[&str]) {
        let left = self.get(header).x;
        for value in values {
            assert!((self.get(value).x - left).abs() < 0.01, "{value}");
        }
    }
}

fn sample() -> State {
    let mut state = State::default();
    state.connection.online = true;
    let group = state
        .config
        .subscriptions
        .entry("https-test".into())
        .or_default();
    group.title = "Подписка".into();
    group.hide_servers = true;
    group.use_routing = true;
    let category = SubscriptionRule::new(
        "geosite:category-media".into(),
        RuleAction::Block,
        &Condition::Leaf(Leaf::Domain(vec!["video.example".into()])),
    )
    .unwrap();
    group.routing = Some(SubscriptionRouting {
        rules: vec![category],
        ..Default::default()
    });
    state.config.routing.rules = serde_json::from_value(json!([
        {"id":"p", "name":"Игры", "pinned":true, "when":{"dest_port":[80]}, "action":"direct"},
        {"id":"r", "name":"Работа", "enabled":false, "when":{"domain":["test.example"]}, "action":"tunnel"}
    ]))
    .unwrap();
    let mut managed = Profile::new(
        "de",
        "Франкфурт",
        RawOutbound::new(
            "vless",
            json!({"server":"hidden.example:443","security":"reality"}),
        ),
    );
    managed.country = Some("de".into());
    managed.subscription = Some("https-test".into());
    state.config.profiles = vec![
        Profile::new(
            "home",
            "Дом",
            RawOutbound::new("shadowsocks", json!({"server":"example.com:443"})),
        ),
        managed,
    ];
    state.servers.latencies.push(("de".into(), Some(42)));
    state
}

#[test]
fn compact_traffic_matches_configuration_rows() {
    let mut state = sample();
    state.connection.set_tunnel(TunnelState::Connected {
        profile: "home".into(),
        uptime_secs: 1,
    });
    state.connection.rate.down_bps = 1024;
    let labels = Labels::measure(compact::view(&state), COMPACT.width);
    let strings = crate::i18n::s();
    let label = labels.get(&strings.profile.to_uppercase());
    let value = labels.get("Дом");
    let config_y = labels.get(&strings.configuration.to_uppercase()).y;
    let traffic_y = labels.get(&strings.traffic.to_uppercase()).y;
    let incoming_y = labels.get(&strings.incoming.to_uppercase()).y;
    assert!(((incoming_y - traffic_y) - (label.y - config_y)).abs() < 0.01);
    for (name, rate) in [(strings.incoming, "1.0 КБ/с"), (strings.outgoing, "0 Б/с")] {
        let direction = labels.get(&name.to_uppercase());
        let speed = labels.get(rate);
        assert_eq!(direction.x, label.x);
        assert_eq!(direction.height, label.height);
        assert_eq!(speed.height, value.height);
        assert!((speed.x + speed.width - value.x - value.width).abs() < 0.01);
        assert!(labels.0.iter().any(|(text, dots)| {
            text.starts_with("...")
                && (dots.y - direction.y).abs() < 0.01
                && dots.x >= direction.x + direction.width
                && dots.x < speed.x
        }));
    }
}

#[test]
fn switching_profiles_by_click_in_compact_and_servers_waits_for_the_save() {
    use crate::app::message::IpcMessage;

    for in_compact in [true, false] {
        let mut app = App::online_for_test();
        let state = app.state_mut();
        *state = sample();
        state.connection.set_tunnel(TunnelState::Connected {
            profile: "home".into(),
            uptime_secs: 1,
        });
        let choose = if in_compact {
            let open = Labels::click(compact::view(app.state()), COMPACT.width, "Дом");
            let _ = app.update(open);
            assert!(app.state().profile_menu.is_some());
            Labels::click(compact::view(app.state()), COMPACT.width, "Франкфурт")
        } else {
            Labels::click(servers::view(app.state()), 848.0, "Франкфурт")
        };
        let _ = app.update(choose);
        assert!(app.state().profile_menu.is_none());
        assert_eq!(app.state().saved.active_profile, Some("de".into()));
        let pending = app.state().writing.as_ref().unwrap();
        assert_eq!(pending.connect, Some("de".into()));
        assert_eq!(app.state().selected_profile().unwrap().id.as_str(), "home");
        let connect = app.update(Message::Ipc(IpcMessage::Saved(Ok(()))));
        assert_eq!(connect.units(), 1);
    }
}

#[test]
fn ping_stays_in_the_last_column_even_when_editing_is_hidden() {
    let state = sample();
    for width in [600.0, 720.0, 848.0, 1080.0] {
        let labels = Labels::measure(servers::view(&state), width);
        labels.column("ПРОФИЛЬ", &["Дом", "Подписка", "Франкфурт"]);
        labels.column("СЕРВЕР", &["VLESS | TCP | Reality"]);
        labels.column("ПРОТОКОЛ", &["vless"]);
        if width >= 720.0 {
            labels.column("СЕРВЕР", &["example.com:443"]);
            labels.column("ДЕТАЛИ", &["TCP | Reality"]);
        }
        let right = labels.get("Удалить").center_x();
        assert!(right > width - 60.0);
        let pings: Vec<_> = labels.0.iter().filter(|(s, _)| s == "Пинг").collect();
        assert_eq!(pings.len(), 2);
        assert!(pings.iter().all(|(_, b)| b.center_x() == right));
        assert!(!labels.0.iter().any(|(s, _)| s.contains("hidden")));
        let latency = labels.get("42 мс");
        let title = labels.get("ЗАДЕРЖКА");
        assert_eq!(latency.x + latency.width, title.x + title.width);
    }
}

#[test]
fn personal_and_provider_rules_share_the_same_columns_and_action_slots() {
    let state = sample();
    for width in [600.0, 720.0, 848.0, 1080.0] {
        let labels = Labels::measure(rules::view(&state), width);
        let pin = labels.get("Закрепить");
        assert_eq!(pin.center_x(), labels.get("Ниже").center_x());
        assert_eq!(pin.center_x(), labels.get("Удалить").center_x());
        assert_eq!(pin.center_x(), labels.get("Открепить").center_x());
        labels.column("ГРУППА", &["Игры", "Работа", "GeoSite", "Мои правила"]);
        labels.column("ЧТО ЗАБИРАЕТ", &["домены: 1", "category-media"]);
        labels.column("КУДА", &["напрямую", "через тоннель", "заблокировать"]);
    }
}

#[test]
fn rule_hint_is_compact_and_uppercase_in_both_languages() {
    let state = State::default();
    for strings in [&crate::i18n::ru::STRINGS, &crate::i18n::en::STRINGS] {
        let hints = strings.rule_hints;
        let view = || rules::list::rule_hint(&state.palette, hints);
        let labels = Labels::measure(view(), 540.0);
        let top = labels.get(hints[0]).y;
        for label in hints {
            assert_eq!(label, label.to_uppercase());
            assert_eq!(labels.get(label).y, top, "{label}");
        }
        let narrow = Labels::measure(view(), 300.0);
        for (symbol, label) in [
            (uikit::font::glyph::PENCIL, hints[3]),
            (uikit::font::glyph::TRASH, hints[4]),
        ] {
            let icon = narrow.get(&symbol.to_string());
            let text = narrow.get(label);
            assert!(icon.x < text.x);
            assert_eq!(icon.center_y(), text.center_y());
        }
    }
}

#[test]
fn settings_values_fit_the_current_text_and_share_the_right_edge() {
    let mut state = State::default();
    state.config.network.dpi.enabled = true;
    state.config.network.dpi.strategy = penguin_core::dpi::DpiStrategy::Disorder;
    for width in [328.0, 600.0, 848.0] {
        let labels = Labels::measure(settings::view(&state), width);
        let right = width
            - super::PANEL_PADDING
            - uikit::scrollbar::SAFE_PADDING
            - super::ROW_PADDING.right;
        for value in [
            "[ ВКЛ ]",
            "[ ВЫКЛ ]",
            "[ DISORDER ]",
            "[ ВНУТРИ ДОМЕНА ]",
            "[ 0 ]",
            "[ 3 ]",
            "[ НЕ МЕНЯТЬ ]",
            "[ FAKE-IP ]",
            "[ Проверить ]",
        ] {
            let bounds = labels.get(value);
            assert!((bounds.x + bounds.width - right).abs() < 0.01, "{value}");
            assert_eq!(bounds.height, super::GLYPH);
        }
        assert!(labels.get("[ ВКЛ ]").width < labels.get("[ ВЫКЛ ]").width);
        assert!(labels.get("[ 0 ]").width < labels.get("[ ВКЛ ]").width);
    }
}

#[test]
fn a_long_setting_label_wraps_without_squeezing_the_value() {
    let mut state = State::default();
    state.config.network.dpi.enabled = true;
    state.config.network.dpi.split_pos = ["2", "sld+2", "midsld+2", "endhost-3"]
        .map(String::from)
        .into();
    let narrow = Labels::measure(settings::view(&state), 328.0);
    let wide = Labels::measure(settings::view(&state), 848.0);
    let value = "[ 2,sld+2,midsld+2,endhost-3 ]";
    let label = narrow.get(crate::i18n::s().dpi_split);
    assert!(label.height > super::GLYPH);
    assert!(label.x + label.width < narrow.get(value).x);
    assert_eq!(narrow.get(value).width, wide.get(value).width);
}
