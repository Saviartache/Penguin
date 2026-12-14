//! Подпись скорости и кривая последних замеров в компактном окне.

use iced::mouse::Cursor;
use iced::widget::canvas::{self, Frame, Geometry, LineJoin, Path, Stroke, gradient};
use iced::widget::{Space, text};
use iced::{Color, Element, Length, Point, Rectangle, Renderer, Theme};
use uikit::color::with_alpha;
use uikit::font::icon;
use uikit::layout::{Flex, Sizable, Size};
use uikit::tokens::type_scale;

use super::{CELL, History, cell};
use crate::app::state::GRAPH_POINTS;

const HALO: f32 = 5.0;
const COLUMNS: usize = 6;
const ROWS: usize = 3;

#[derive(Clone, Copy)]
pub(crate) struct Trace<'a> {
    pub(crate) history: History<'a>,
    pub(crate) color: Color,
    pub(crate) arrow: char,
}

impl<'a> Trace<'a> {
    pub(crate) fn new(history: History<'a>, color: Color, arrow: char) -> Self {
        Self {
            history,
            color,
            arrow,
        }
    }

    pub(super) fn view<Message: 'a>(self, label: String, speed: String) -> Element<'a, Message> {
        let heading = Flex::row()
            .push_auto(icon(self.arrow).size(type_scale::TITLE).color(self.color))
            .push_auto(cell(label, self.color))
            .push(Space::new().width(Length::Fill))
            .push_auto(text(speed).size(type_scale::TITLE).color(self.color))
            .gap(CELL);
        Flex::col()
            .h(Size::FILL)
            .push_auto(heading)
            .push(
                canvas::Canvas::new(self)
                    .width(Length::Fill)
                    .height(Length::Fill),
            )
            .build()
    }
}

impl<Message> canvas::Program<Message> for Trace<'_> {
    type State = ();

    fn draw(
        &self,
        _: &(),
        renderer: &Renderer,
        _: &Theme,
        bounds: Rectangle,
        _: Cursor,
    ) -> Vec<Geometry> {
        if bounds.width <= 2.0 * HALO || bounds.height <= 2.0 * HALO {
            return Vec::new();
        }
        let mut frame = Frame::new(renderer, bounds.size());
        let right = bounds.width - HALO;
        let bottom = bounds.height - HALO;
        let mut points = [Point::ORIGIN; GRAPH_POINTS];
        let levels = self.history.levels();
        let points = &mut points[..levels.len()];
        let step = right / (points.len() - 1).max(1) as f32;
        for (i, (point, level)) in points.iter_mut().rev().zip(levels.rev()).enumerate() {
            *point = Point::new(right - i as f32 * step, bottom - level * (bottom - HALO));
        }
        guides(&mut frame, right, bottom, self.color);
        let tip = points[points.len() - 1];
        if points.iter().all(|p| p.y == bottom) {
            frame.stroke(
                &Path::line(Point::new(0.0, bottom), tip),
                stroke(self.color),
            );
        } else if points.len() > 1 {
            curve(&mut frame, points, bottom, self.color);
        }
        frame.fill(&Path::circle(tip, HALO), with_alpha(self.color, 0.18));
        frame.fill(&Path::circle(tip, 2.6), self.color);
        vec![frame.into_geometry()]
    }
}

fn guides(frame: &mut Frame, right: f32, bottom: f32, color: Color) {
    let guides = Path::new(|path| {
        for i in 0..=ROWS {
            let y = HALO + (bottom - HALO) * i as f32 / ROWS as f32;
            path.move_to(Point::new(0.0, y));
            path.line_to(Point::new(right, y));
        }
        for i in 0..=COLUMNS {
            let x = right * i as f32 / COLUMNS as f32;
            path.move_to(Point::new(x, HALO));
            path.line_to(Point::new(x, bottom));
        }
    });
    frame.stroke(
        &guides,
        Stroke::default()
            .with_color(with_alpha(color, 0.12))
            .with_width(0.75),
    );
}

fn curve(frame: &mut Frame, points: &[Point], bottom: f32, color: Color) {
    let first = points[0];
    let last = points[points.len() - 1];
    let mut line = canvas::path::Builder::new();
    let mut area = canvas::path::Builder::new();
    line.move_to(first);
    area.move_to(first);
    let mut tangent = 0.0;
    for (i, pair) in points.windows(2).enumerate() {
        let (a, b) = (pair[0], pair[1]);
        let dx = (b.x - a.x) / 3.0;
        let start = Point::new(a.x + dx, a.y + tangent);
        tangent = slope(points, i + 1) / 3.0;
        let end = Point::new(b.x - dx, b.y - tangent);
        line.bezier_curve_to(start, end, b);
        area.bezier_curve_to(start, end, b);
    }
    area.line_to(Point::new(last.x, bottom));
    area.line_to(Point::new(first.x, bottom));
    area.close();
    let fill = gradient::Linear::new(Point::new(0.0, HALO), Point::new(0.0, bottom))
        .add_stop(0.0, with_alpha(color, 0.38))
        .add_stop(1.0, with_alpha(color, 0.03));
    frame.fill(&area.build(), fill);
    frame.stroke(&line.build(), stroke(color));
}

fn stroke(color: Color) -> Stroke<'static> {
    Stroke::default()
        .with_color(color)
        .with_width(1.8)
        .with_line_join(LineJoin::Round)
}

/// В экстремуме касательная горизонтальна, чтобы изгиб не создавал ложных пиков.
fn slope(points: &[Point], i: usize) -> f32 {
    if i == 0 || i + 1 == points.len() {
        return 0.0;
    }
    let left = points[i].y - points[i - 1].y;
    let right = points[i + 1].y - points[i].y;
    if left * right > 0.0 {
        2.0 * left * right / (left + right)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curves_do_not_overshoot_peaks_or_flat_sections() {
        for heights in [[0., 1., 0.], [1., 0., 1.], [0., 0., 1.], [1., 0., 0.]] {
            let points = heights.map(|y| Point::new(0.0, y));
            assert_eq!(slope(&points, 1), 0.0);
        }
    }

    #[test]
    fn control_points_stay_between_adjacent_measurements() {
        for heights in [[0., 0.01, 1.], [1., 0.99, 0.], [1., 0.01, 0.]] {
            let points = heights.map(|y| Point::new(0.0, y));
            let offset = slope(&points, 1) / 3.0;
            for (end, control) in [(heights[0], -offset), (heights[2], offset)] {
                let mid = heights[1];
                assert!((mid.min(end)..=mid.max(end)).contains(&(mid + control)));
            }
        }
    }
}
