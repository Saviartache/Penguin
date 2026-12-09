//! Только подписи категорий. Содержимое баз остаётся сжатым до сборки маршрутов.

use iced::widget::{container, row};
use iced::{Element, Length};
use penguin_config::schema::routing::TunnelMode;
use penguin_config::schema::{SubscriptionRouting, SubscriptionRule};
use uikit::layout::gap;
use uikit::tokens::ink;
use uikit::widgets::Checkbox;

use super::{ACTION_WIDTH, NAME_WIDTH, columns, describe_action};
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;
use crate::screens::servers::subscription_title;
use crate::screens::table::{self, CELL, ROW_PADDING, glyphs, lpad};

fn active_group(state: &State) -> Option<&str> {
    let config = &state.config;
    let profile = match state.connection.tunnel.profile() {
        Some(id) => config.profile(id),
        None => config.active(),
    };
    profile?.subscription.as_deref()
}

pub(super) fn rows(state: &State) -> Vec<Element<'_, Message>> {
    let t = crate::i18n::s();
    let active = active_group(state);
    let blocked = state.config.routing.mode == TunnelMode::Block;
    let query = &state.split_tunnel.search;
    let mut rows = Vec::new();
    for (id, settings) in &state.config.subscriptions {
        if !settings.use_routing {
            continue;
        }
        let title = subscription_title(state, id);
        let all = table::matches(query, &[title, t.provider_rules]);
        let Some(routes) = &settings.routing else {
            if all || table::matches(query, &[t.provider_empty]) {
                rows.push(header(state, title, t.provider_empty, false));
            }
            continue;
        };
        let selected = active == Some(id.as_str()) && !blocked;
        let status = if blocked {
            t.provider_blocked
        } else if selected {
            t.provider_active
        } else {
            t.provider_inactive
        };
        let mut group = routes
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                all || table::matches(query, &[&rule.name, &describe_action(&rule.action)])
            })
            .peekable();
        let fallback = fallback_label(routes, blocked);
        let show_rest = all || table::matches(query, &[t.rest, fallback]);
        if group.peek().is_none() && !show_rest {
            continue;
        }
        rows.push(header(state, title, status, selected));
        for (index, rule) in group {
            rows.push(rule_row(state, id, index, rule));
        }
        if show_rest {
            rows.push(rest(state, fallback));
        }
    }
    rows
}

fn fallback_label(routes: &SubscriptionRouting, blocked: bool) -> &'static str {
    let t = crate::i18n::s();
    if blocked {
        t.action_block
    } else if routes.global_proxy {
        t.action_tunnel
    } else {
        t.action_direct
    }
}

fn rest<'a>(state: &State, fallback: &str) -> Element<'a, Message> {
    let dim = ink::level(&state.palette, ink::SECONDARY);
    let line = columns(
        glyphs(table::cell(crate::i18n::s().rest, NAME_WIDTH), dim),
        glyphs("", dim),
        None,
        glyphs(lpad(fallback, ACTION_WIDTH), dim),
    );
    container(line).padding(ROW_PADDING).into()
}

fn header<'a>(state: &State, title: &str, status: &str, selected: bool) -> Element<'a, Message> {
    let color = if selected {
        state.palette.primary
    } else {
        ink::level(&state.palette, ink::SECONDARY)
    };
    let label = crate::i18n::s().provider_rules;
    let caption = container(glyphs(format!("{label} · {title}"), color))
        .width(Length::Fill)
        .clip(true);
    container(row![caption, glyphs(status.to_owned(), color)].spacing(gap::SM))
        .padding(ROW_PADDING.top(gap::MD))
        .width(Length::Fill)
        .clip(true)
        .into()
}

fn rule_row<'a>(
    state: &State,
    subscription: &'a str,
    index: usize,
    rule: &'a SubscriptionRule,
) -> Element<'a, Message> {
    let t = crate::i18n::s();
    let (kind, name) = match rule.name.split_once(':') {
        Some(("geosite", category)) => ("GeoSite", category),
        Some(("geoip", category)) => ("GeoIP", category),
        _ => (t.provider_rules, rule.name.as_str()),
    };
    let mut toggle =
        Checkbox::new(kind, rule.enabled).width(Length::Fixed(CELL * NAME_WIDTH as f32));
    if state.connection.online && !state.servers.subscription_busy && !state.connection.stopping {
        toggle = toggle.on_toggle(move |enabled| {
            Message::SplitTunnel(SplitTunnelMessage::ProviderRuleToggled {
                subscription: subscription.to_owned(),
                index,
                name: rule.name.clone(),
                enabled,
            })
        });
    }
    let dim = ink::level(&state.palette, ink::TERTIARY);
    let color = if rule.enabled {
        state.palette.text
    } else {
        dim
    };
    let line = columns(
        toggle.into(),
        glyphs(name, color),
        (!rule.enabled).then(|| glyphs(t.rule_off, dim)),
        glyphs(lpad(&describe_action(&rule.action), ACTION_WIDTH), color),
    );
    container(line)
        .padding(ROW_PADDING)
        .width(Length::Fill)
        .into()
}

#[cfg(test)]
mod tests;
