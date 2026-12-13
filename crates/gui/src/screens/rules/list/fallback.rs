//! Единственная строка после всех групп. Сворачивание списков её не скрывает.

use iced::widget::container;
use iced::{Element, Length};
use penguin_config::schema::routing::TunnelMode;
use uikit::layout::gap;
use uikit::tokens::ink;
use uikit::widgets::Select;

use super::{ACTION_WIDTH, NAME_WIDTH, columns, without_pin};
use crate::app::message::{Message, SplitTunnelMessage};
use crate::app::state::State;
use crate::i18n::{mode_label, s};
use crate::screens::table::{self, BUTTON_HEIGHT, GLYPH, ROW_PADDING, glyphs, group, lpad};

#[derive(Clone, Copy, PartialEq)]
enum Choice {
    Provider(TunnelMode),
    Local(TunnelMode),
}

impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Provider(mode) => write!(f, "{} · {}", s().provider_default, mode_label(mode)),
            Self::Local(mode) => f.write_str(mode_label(mode)),
        }
    }
}

pub(super) fn append<'a>(state: &'a State, rows: &mut Vec<Element<'a, Message>>) {
    let config = &state.config;
    if config.routing.rules.is_empty() && !config.subscriptions.values().any(|s| s.use_routing) {
        return;
    }
    let t = s();
    let provider = state.active_rule_provider().and_then(|(id, settings)| {
        let default = settings.routing.as_ref()?.fallback_mode();
        Some((id, default, settings.fallback_override))
    });
    let (source, selected) = match provider {
        Some((id, default, local)) => (
            group::title(state, id),
            local.map_or(Choice::Provider(default), Choice::Local),
        ),
        None => (t.global_mode, Choice::Local(config.routing.mode)),
    };
    let label = selected.to_string();
    let fields = [t.rest, t.after_all_rules, source, &label];
    if !table::matches(&state.split_tunnel.search, &fields) {
        return;
    }
    let dim = ink::level(&state.palette, ink::SECONDARY);
    let action = if let Some((id, default, _)) = provider
        && state.can_edit_subscription()
    {
        selector(id, default, selected)
    } else {
        glyphs(lpad(&label, ACTION_WIDTH), dim)
    };
    let line = columns(
        glyphs(table::cell(t.rest, NAME_WIDTH), dim),
        glyphs(format!("{} · {source}", t.after_all_rules), dim),
        None,
        action,
    );
    let row = container(line)
        .padding(ROW_PADDING)
        .width(Length::Fill)
        .into();
    rows.push(if provider.is_some() {
        row
    } else {
        without_pin(row)
    });
}

fn selector(id: &str, default: TunnelMode, selected: Choice) -> Element<'_, Message> {
    let options =
        std::iter::once(Choice::Provider(default)).chain(TunnelMode::ALL.map(Choice::Local));
    Select::new(options, Some(selected), move |choice| {
        let mode = match choice {
            Choice::Provider(_) => None,
            Choice::Local(mode) => Some(mode),
        };
        Message::SplitTunnel(SplitTunnelMessage::FallbackSelected {
            subscription: id.into(),
            mode,
        })
    })
    .width(Length::Shrink)
    .height(BUTTON_HEIGHT)
    .menu_gap(gap::XS)
    .text_size(GLYPH)
    .into()
}
