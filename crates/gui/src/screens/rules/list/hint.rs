//! Подсказка над поиском. Значок и жест переносятся вместе.

use iced::theme::Palette;
use iced::widget::text::LineHeight;
use iced::widget::{Row, row};
use iced::{Alignment, Element, Length, Padding, Pixels};
use uikit::font::{glyph, icon};
use uikit::layout::gap;
use uikit::tokens::{ink, type_scale};

use crate::app::Message;
use crate::screens::table::glyphs;

/// Nerd Fonts `nf-fa-toggle_on`.
const TOGGLE: char = '\u{f205}';

pub(in crate::screens) fn rule_hint(
    palette: &Palette,
    labels: [&'static str; 6],
) -> Element<'static, Message> {
    let icons = [
        glyph::ARROW_UP,
        glyph::ARROW_RIGHT,
        TOGGLE,
        glyph::PENCIL,
        glyph::SORT,
        glyph::TRASH,
    ];
    let mark = ink::level(palette, ink::SECONDARY);
    let caption = ink::level(palette, ink::TERTIARY);
    let items = icons.into_iter().zip(labels).map(|(symbol, label)| {
        let icon = icon(symbol)
            .size(type_scale::DISPLAY)
            .line_height(LineHeight::Absolute(Pixels(type_scale::TITLE)))
            .color(mark);
        row![icon, glyphs(label, caption)]
            .align_y(Alignment::Center)
            .spacing(gap::XS)
            .into()
    });
    Row::with_children(items)
        .width(Length::Fill)
        .padding(Padding::ZERO.top(gap::XS))
        .spacing(gap::MD)
        .wrap()
        .vertical_spacing(gap::XS)
        .into()
}
