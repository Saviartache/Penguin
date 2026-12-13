//! Сетка списков. Флаг, отметка «выкл» и кнопка сворачивания занимают одно место.

use std::time::Duration;

use iced::widget::text::IntoFragment;
use iced::widget::{Row, Space, container, responsive, row, text, tooltip};
use iced::{Alignment, Color, Element, Length};
use uikit::layout::gap;

use super::{GLYPH, ROW_PADDING, glyphs};
use crate::app::Message;

const MARK_WIDTH: f32 = 24.0;
const NAME_WIDTH: f32 = 136.0;
const ACTION_WIDTH: f32 = 72.0;
pub(in crate::screens) const HEIGHT: f32 = GLYPH + gap::XS;
// У встроенного ZedMono шаг равен половине кегля.
const STEP: f32 = GLYPH / 2.0;

pub(in crate::screens) fn fits(value: &str, width: f32) -> bool {
    value.chars().nth((width / STEP) as usize).is_none() && !value.contains(['\n', '\r'])
}

pub(in crate::screens) fn start<'a>(
    mark: Element<'a, Message>,
    name: Element<'a, Message>,
) -> Row<'a, Message> {
    row![container(mark).center_x(MARK_WIDTH), name]
        .spacing(gap::SM)
        .align_y(Alignment::Center)
        .width(Length::Fill)
}

pub(in crate::screens) fn name(value: &str, color: Color) -> Element<'_, Message> {
    field(value, color, NAME_WIDTH)
}

pub(super) fn group_name(value: &str, count: usize, color: Color) -> Element<'_, Message> {
    row![stretch(value, color), glyphs(format!("({count})"), color)]
        .width(NAME_WIDTH)
        .spacing(gap::XS)
        .align_y(Alignment::Center)
        .into()
}

pub(in crate::screens) fn field<'a>(
    value: impl IntoFragment<'a>,
    color: Color,
    width: f32,
) -> Element<'a, Message> {
    let value = value.into_fragment();
    let columns = (width / STEP) as usize;
    let cell = |label| {
        container(glyphs(label, color))
            .width(width)
            .center_y(HEIGHT)
            .clip(true)
    };
    if fits(&value, width) {
        return cell(value).into();
    }
    let short = super::clip(value.lines().next().unwrap_or_default(), columns);
    tooltip(
        cell(short.into()),
        container(text(value).size(GLYPH)).max_width(420),
        tooltip::Position::Top,
    )
    .style(uikit::container::card)
    .gap(gap::XS)
    .delay(Duration::from_millis(350))
    .into()
}

/// Ячейка занимает весь остаток после раскладки остальных столбцов.
pub(in crate::screens) fn stretch<'a>(
    value: impl IntoFragment<'a>,
    color: Color,
) -> Element<'a, Message> {
    let value = value.into_fragment();
    responsive(move |size| field(value.clone(), color, size.width))
        .height(HEIGHT)
        .into()
}

pub(in crate::screens) fn heading<'a>(
    cells: Element<'a, Message>,
    actions: u16,
    color: Color,
) -> Element<'a, Message> {
    let label = glyphs(crate::i18n::s().table_actions, color);
    row![
        container(cells).padding(ROW_PADDING).width(Length::Fill),
        container(label).center_x(f32::from(actions) * ACTION_WIDTH)
    ]
    .align_y(Alignment::Center)
    .into()
}

pub(in crate::screens) fn command(label: &str, event: Option<Message>) -> Element<'_, Message> {
    match event {
        Some(event) => super::action(label, ACTION_WIDTH, event),
        None => Space::new().width(ACTION_WIDTH).into(),
    }
}
