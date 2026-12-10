//! Только подписи категорий. Содержимое баз остаётся сжатым до сборки маршрутов.

use iced::Element;
use penguin_config::schema::routing::TunnelMode;
use penguin_config::schema::{SubscriptionRouting, SubscriptionRule};
use uikit::tokens::ink;

use super::{ACTION_WIDTH, NAME_WIDTH, columns, describe_action};
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;
use crate::app::subscription_list::SubscriptionList;
use crate::screens::table::{self, glyphs, group, lpad};

fn active_group(state: &State) -> Option<&str> {
    let config = &state.config;
    let profile = match state.connection.tunnel.profile() {
        Some(id) => config.profile(id),
        None => config.active(),
    };
    profile?.subscription.as_deref()
}

pub(super) fn append<'a>(
    state: &'a State,
    before_manual: bool,
    rows: &mut Vec<Element<'a, Message>>,
) {
    let t = crate::i18n::s();
    let active = active_group(state);
    let blocked = state.config.routing.mode == TunnelMode::Block;
    let query = state.split_tunnel.search.trim();
    let list = SubscriptionList::Rules;
    for (id, settings) in state.rule_providers(before_manual) {
        let title = group::title(state, id);
        let all = table::matches(query, &[title, t.provider_rules]);
        let Some(routes) = &settings.routing else {
            if all || table::matches(query, &[t.provider_empty]) {
                rows.push(group::header(state, list, id, t.provider_empty, 0));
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
        if list.fold(state, id) == Some(true) {
            rows.push(group::header(state, list, id, status, routes.rules.len()));
            continue;
        }
        let start = rows.len();
        for (index, rule) in routes.rules.iter().enumerate() {
            if all || table::matches(query, &[&rule.name, &describe_action(&rule.action)]) {
                rows.push(rule_row(state, id, index, rule));
            }
        }
        let count = rows.len() - start;
        let fallback = fallback_label(routes, blocked);
        let show_rest = all || table::matches(query, &[t.rest, t.after_all_rules, fallback]);
        if count == 0 && !show_rest {
            continue;
        }
        rows.insert(start, group::header(state, list, id, status, count));
        if show_rest {
            rows.push(rest(state, fallback));
        }
    }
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
        glyphs(crate::i18n::s().after_all_rules, dim),
        None,
        glyphs(lpad(fallback, ACTION_WIDTH), dim),
    );
    table::selectable(line, false, None)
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
    let toggle = state.can_edit_subscription().then(|| {
        Message::SplitTunnel(SplitTunnelMessage::ProviderRuleToggled {
            subscription: subscription.to_owned(),
            index,
            name: rule.name.clone(),
            enabled: !rule.enabled,
        })
    });
    let dim = ink::level(&state.palette, ink::TERTIARY);
    let color = if rule.enabled {
        state.palette.text
    } else {
        dim
    };
    let line = columns(
        glyphs(table::cell(kind, NAME_WIDTH), color),
        glyphs(name, color),
        (!rule.enabled).then(|| glyphs(t.rule_off, dim)),
        glyphs(lpad(&describe_action(&rule.action), ACTION_WIDTH), color),
    );
    table::selectable(line, rule.enabled, toggle)
}

#[cfg(test)]
mod tests;
