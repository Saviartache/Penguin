//! Настройки одного источника. Новый ключ вводится только при добавлении.

use iced::widget::{Grid, text};
use iced::{Element, Length};
use penguin_config::schema::{
    SubscriptionSettings as Settings, SubscriptionSort as Sort, SubscriptionUserAgent as Agent,
};
use uikit::layout::{Flex, gap};
use uikit::tokens::type_scale;
use uikit::widgets::{Checkbox, Select, TextInput};

use crate::app::message::{Message, ServersMessage};
use crate::app::state::State;
use crate::forms::subscription::{Draft, Source};
use crate::screens::table;
use crate::ui;

mod interval;
use interval::Interval;

pub(super) fn form<'a>(state: &'a State, draft: &'a Draft) -> Element<'a, Message> {
    let t = crate::i18n::s();
    let s = &draft.settings;
    let https = draft.source() == Source::Https;
    let schedule = section(state, t.updates, schedule(s, https));
    let middle = if https {
        grid()
            .push(schedule)
            .push(section(state, t.subscription_device, device(draft)))
            .into()
    } else {
        schedule
    };
    let bottom = grid()
        .push(section(state, t.startup, startup(s)))
        .push(section(state, t.subscription_view, display(s)));
    let mut form = Flex::col()
        .gap(gap::XL)
        .push_auto(source(draft, false))
        .push_auto(middle);
    if https {
        let rules = toggle(s, t.subscription_use_rules, s.use_routing, |next, value| {
            next.use_routing = value;
        });
        form = form.push_auto(section(state, t.subscription_routing, rules));
    }
    form.push_auto(bottom).build()
}

fn grid<'a>() -> Grid<'a, Message> {
    Grid::new()
        .fluid(540)
        .height(Length::Shrink)
        .spacing(gap::XL)
}

pub(super) fn source(draft: &Draft, locked: bool) -> Element<'_, Message> {
    let t = crate::i18n::s();
    let s = &draft.settings;
    let mut name = TextInput::new("", &s.title);
    if !locked {
        name = name.on_input(move |title| changed(s, |next| next.title = title));
    }
    let name = field(t.rule_name, name);
    if draft.id.is_some() {
        return name;
    }
    let mut input = TextInput::new("", draft.key()).secure(locked);
    if !locked {
        input =
            input.on_input(|value| Message::Servers(ServersMessage::SubscriptionKeyChanged(value)));
    }
    grid().push(field(t.link, input)).push(name).into()
}

fn field<'a>(label: &'a str, input: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    Flex::col()
        .push_auto(text(label).size(type_scale::LEAD))
        .push_auto(input)
        .gap(gap::SM)
        .build()
}

fn section<'a>(state: &State, title: &str, body: Element<'a, Message>) -> Element<'a, Message> {
    let head = Flex::row()
        .push_auto(table::glyphs(title.to_owned(), state.palette.primary))
        .push(table::divider(&state.palette))
        .gap(gap::SM);
    Flex::col()
        .push_auto(head)
        .push_auto(body)
        .gap(gap::MD)
        .build()
}

fn startup(s: &Settings) -> Element<'_, Message> {
    let t = crate::i18n::s();
    Flex::col()
        .gap(gap::MD)
        .push_auto(toggle(
            s,
            t.subscription_on_open,
            s.update_on_open,
            |s, v| s.update_on_open = v,
        ))
        .push_auto(toggle(s, t.subscription_ping, s.ping_on_open, |s, v| {
            s.ping_on_open = v
        }))
        .push_auto(toggle(
            s,
            t.subscription_connect,
            s.connect_on_open,
            |s, v| s.connect_on_open = v,
        ))
        .build()
}

fn display(s: &Settings) -> Element<'_, Message> {
    let t = crate::i18n::s();
    Flex::col()
        .gap(gap::MD)
        .push_auto(toggle(s, t.subscription_hide, s.hide_servers, |s, v| {
            s.hide_servers = v
        }))
        .push_auto(toggle(
            s,
            t.subscription_collapse,
            s.allow_collapse,
            |s, v| s.allow_collapse = v,
        ))
        .push_auto(order(s))
        .build()
}

fn device(draft: &Draft) -> Element<'_, Message> {
    let t = crate::i18n::s();
    let s = &draft.settings;
    let selected = s
        .user_agent
        .or(draft.id.is_none().then_some(Agent::FOR_NEW));
    let clients = [Agent::KoalaClash, Agent::Happ, Agent::Penguin];
    let agent = Select::new(clients, selected, move |value| {
        changed(s, |next| next.user_agent = Some(value))
    })
    .placeholder(t.subscription_saved_agent);
    let hwid = toggle(s, t.subscription_hwid, s.send_hwid, |next, value| {
        next.send_hwid = value;
        if !value {
            next.hwid_cookie = false;
        }
    });
    let mut cookie = Checkbox::new(t.subscription_cookie, s.hwid_cookie);
    if s.send_hwid {
        cookie = cookie.on_toggle(move |value| changed(s, |next| next.hwid_cookie = value));
    }
    let timeout = Select::new(1..=60, Some(s.timeout_secs), move |seconds| {
        changed(s, |next| next.timeout_secs = seconds)
    });
    Flex::col()
        .gap(gap::MD)
        .push_auto(ui::form_row("User-Agent", agent))
        .push_auto(hwid)
        .push_auto(cookie)
        .push_auto(ui::form_row(t.subscription_seconds, timeout))
        .build()
}

fn schedule(s: &Settings, https: bool) -> Element<'_, Message> {
    let t = crate::i18n::s();
    let auto = toggle(s, t.subscription_auto, s.auto_update, |s, v| {
        s.auto_update = v
    });
    let notify = toggle(s, t.subscription_notify, s.notify, |s, v| s.notify = v);
    let toggles = Flex::col().gap(gap::MD).push_auto(auto).push_auto(notify);
    if !s.auto_update {
        return toggles.build();
    }
    let interval = ui::form_row(t.subscription_hours, Interval::picker(s, https));
    if https {
        toggles.push_auto(interval).build()
    } else {
        grid().push(toggles).push(interval).into()
    }
}

fn order(s: &Settings) -> Element<'_, Message> {
    let choices = [Sort::Original, Sort::Ping, Sort::Name].map(Order);
    let select = Select::new(choices, Some(Order(s.sort)), move |Order(value)| {
        changed(s, |next| next.sort = value)
    });
    ui::form_row(crate::i18n::s().subscription_sort, select)
}

#[derive(Clone, PartialEq)]
struct Order(Sort);

impl std::fmt::Display for Order {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let labels = crate::i18n::s().subscription_orders;
        f.write_str(match self.0 {
            Sort::Original => labels[0],
            Sort::Ping => labels[1],
            Sort::Name => labels[2],
        })
    }
}

fn toggle<'a>(
    source: &'a Settings,
    label: &str,
    value: bool,
    update: fn(&mut Settings, bool),
) -> Element<'a, Message> {
    Checkbox::new(label, value)
        .on_toggle(move |value| changed(source, |next| update(next, value)))
        .into()
}

fn changed(source: &Settings, update: impl FnOnce(&mut Settings)) -> Message {
    let mut next = Box::new(source.clone());
    update(&mut next);
    Message::Servers(ServersMessage::SubscriptionChanged(next))
}
