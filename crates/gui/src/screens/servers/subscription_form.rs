//! Настройки одного источника. Новый ключ вводится только при добавлении.

use iced::Element;
use penguin_config::schema::{SubscriptionSettings as Settings, SubscriptionSort as Sort};
use uikit::layout::{Flex, Sizable, Size, gap};
use uikit::tokens::type_scale;
use uikit::widgets::{Checkbox, Select, TextInput};

use crate::app::message::{Message, ServersMessage};
use crate::app::state::{State, SubscriptionEditor};
use crate::ui;

pub(super) fn form<'a>(state: &'a State, draft: &'a SubscriptionEditor) -> Element<'a, Message> {
    let t = crate::i18n::s();
    let s = &draft.settings;
    let key = &state.servers.subscription_key;
    let https = draft.id.as_deref().map_or_else(
        || !key.trim().starts_with("vpn://"),
        |id| id.starts_with("https-"),
    );
    let mut list = Flex::col().w(Size::FILL).gap(gap::MD);
    if draft.id.is_none() {
        let input = TextInput::new(t.subscription_key_hint, key)
            .secure(true)
            .on_input(|value| Message::Servers(ServersMessage::SubscriptionKeyChanged(value)));
        list = list.push_auto(ui::form_row(t.link, input));
    }

    let name = TextInput::new(t.optional_hint, &s.title)
        .on_input(move |title| changed(s, |next| next.title = title));
    list = list.push_auto(ui::form_row(t.rule_name, name));
    if https {
        list = list.push_auto(device(state, s));
    }
    let section = |label| ui::faint(&state.palette, label, type_scale::MICRO);
    list.push_auto(section(t.updates))
        .push_auto(schedule(s, https))
        .push_auto(section(t.startup))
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
        .push_auto(section(t.subscription_view))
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

fn device<'a>(state: &'a State, s: &'a Settings) -> Element<'a, Message> {
    let t = crate::i18n::s();
    let hwid = toggle(s, t.subscription_hwid, s.send_hwid, |next, value| {
        next.send_hwid = value;
        if !value {
            next.hwid_cookie = false;
        }
    });
    let mut list = Flex::col().push_auto(hwid).gap(gap::SM);
    if s.send_hwid {
        list = list
            .push_auto(ui::muted(
                &state.palette,
                t.subscription_privacy,
                type_scale::BODY,
            ))
            .push_auto(toggle(s, t.subscription_cookie, s.hwid_cookie, |s, v| {
                s.hwid_cookie = v
            }));
    }
    let timeout = Select::new(1..=60, Some(s.timeout_secs), move |seconds| {
        changed(s, |next| next.timeout_secs = seconds)
    });
    list.push_auto(ui::form_row(t.subscription_seconds, timeout))
        .build()
}

fn schedule(s: &Settings, https: bool) -> Element<'_, Message> {
    let t = crate::i18n::s();
    let auto = toggle(s, t.subscription_auto, s.auto_update, |s, v| {
        s.auto_update = v
    });
    let mut list = Flex::col().push_auto(auto).gap(gap::SM);
    if s.auto_update && https {
        list = list.push_auto(toggle(
            s,
            t.subscription_provider_interval,
            s.provider_interval,
            |s, v| s.provider_interval = v,
        ));
    }
    if s.auto_update && https && s.provider_interval {
        let hours = iced::widget::text(s.interval_hours).size(type_scale::LEAD);
        list = list.push_auto(ui::form_row(t.subscription_hours, hours));
    } else if s.auto_update {
        let hours = Select::new(1..=168, Some(s.interval_hours), move |hours| {
            changed(s, |next| next.interval_hours = hours)
        });
        list = list.push_auto(ui::form_row(t.subscription_hours, hours));
    }
    list.push_auto(toggle(s, t.subscription_notify, s.notify, |s, v| {
        s.notify = v
    }))
    .build()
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
