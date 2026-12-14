//! Приложение iced: состояние, обновление, отрисовка, подписки.
//!
//! Размером окна владеет только [`uikit::window::Morph`]: окно без рамки меняет
//! размер командой мгновенно, `Morph` довозит его пружиной. `Resized` не
//! обрабатывается. Каждый контейнер от окна до содержимого объявляет размер
//! явно: растянутый ребёнок в группе «по содержимому» схлопывается в ноль.

use std::time::{Duration, Instant};

use iced::widget::{column, container, row};
use iced::{Element, Length, Point, Size, Subscription, Task, Theme, window};
use uikit::ThemeType;
use uikit::layout::gap;
use uikit::widgets::Tabs;
use uikit::window::{Anchor, Frame, Morph, WindowChrome, frame};

use super::{Message, Screen, State, message, placement, state, update};
use crate::screens;

/// Имя программы: заголовок окна, шапка и подсказка значка в лотке.
pub const TITLE: &str = "Pingwin";

/// Размер содержимого в покое; окно больше на поле тени ([`frame::outer`]).
pub const COMPACT: Size = Size::new(360.0, 400.0);

/// Размер содержимого с раскрытой панелью.
///
/// Высота — по самому высокому модальному окну (группа правил): в 600 его форма
/// не влезала, и нижний ряд кнопок сминало до высоты в несколько точек.
pub const EXPANDED: Size = Size::new(880.0, 660.0);

/// Отступ от края окна до содержимого.
pub const PAGE_PADDING: f32 = 16.0;

/// Зазор между вкладками и под полосой вкладок.
pub const TAB_GAP: f32 = 6.0;

/// Шаг кадра, пока окно едет: 60 к/с.
const FRAME: Duration = Duration::from_millis(16);

/// Окно клиента.
pub struct App {
    state: State,
    chrome: WindowChrome,
    morph: Morph,
    theme: ThemeType,
    /// Настоящий идентификатор приходит с `Opened`; до него стоит временный.
    window: window::Id,
    /// `None` — лотка нет, окно сворачивается на панель задач.
    tray: Option<uikit::tray::Tray>,
    /// Окно спрятано в лоток (не то же, что свёрнуто).
    hidden: bool,
}

impl App {
    /// Создаёт окно и первую команду; `hidden` — открыться сразу в лотке.
    pub fn new(theme: ThemeType, hidden: bool) -> (Self, Task<Message>) {
        let mut state = State {
            palette: theme.to_iced_theme().palette(),
            ..State::default()
        };
        // Не обвинять службу до первого вопроса к ней.
        state.connection.starting = true;
        // Заставка печатается только при открытии окна, не в `default`.
        state.boot = state::Boot::begin();

        let app = Self {
            state,
            chrome: WindowChrome::new().framed(),
            morph: Morph::new(frame::outer(COMPACT))
                .with_anchor(Anchor::Center)
                .with_bounds(frame::outer(COMPACT), frame::outer(EXPANDED)),
            theme,
            window: window::Id::unique(),
            tray: None,
            hidden,
        };

        (app, update::bootstrap())
    }

    #[cfg(test)]
    pub(crate) fn online_for_test() -> Self {
        let (mut app, _) = Self::new(ThemeType::Dark, false);
        app.state.connection.starting = false;
        app.state.connection.online = true;
        app
    }

    /// Заголовок окна.
    pub fn title(&self) -> String {
        TITLE.to_owned()
    }

    /// Разбирает сообщение.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        let previous = self.state.connection.unread_error;
        let retry = previous.is_some() && !self.state.busy();
        let task = update::handle(self, message);
        // Новая операция заменяет прошлый результат, но не ошибку из той же пачки.
        if retry && self.state.busy() && self.state.connection.unread_error == previous {
            self.state.connection.unread_error = None;
        }
        task
    }

    /// Собирает окно.
    pub fn view(&self) -> Element<'_, Message> {
        let header = uikit::window::header(self.window, TITLE)
            .on_close(Message::Window(message::WindowMessage::Close))
            .on_minimize(Message::Window(message::WindowMessage::Minimize))
            .without_maximize()
            .rounded(frame::RADIUS)
            .extra(
                row![
                    uikit::window::dot_button(Message::PanelToggled),
                    uikit::window::theme_switch(Message::ThemeToggle),
                    super::status::indicator(&self.state),
                ]
                .spacing(gap::SM),
            )
            .build();

        // Предложение обновиться — поверх любого вида, компактного тоже.
        let body = container(if let Some(dialog) = screens::update::view(&self.state) {
            padded(dialog)
        } else if self.state.expanded {
            self.expanded()
        } else {
            self.compact()
        })
        .width(Length::Fill)
        .height(Length::Fill);

        let root = column![header, body]
            .width(Length::Fill)
            .height(Length::Fill);

        Frame::new(root).into()
    }

    /// Тема окна.
    pub fn theme(&self) -> Theme {
        self.theme.to_iced_theme()
    }

    /// Подписки окна.
    pub fn subscription(&self) -> Subscription<Message> {
        let mut streams = vec![
            iced::event::listen_with(|event, status, window_id| match event {
                iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => Some(
                    Message::Window(message::WindowMessage::CursorMoved(position)),
                ),
                // Нажатие, взятое виджетом, окну не достаётся.
                iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
                    iced::mouse::Button::Left,
                )) if status == iced::event::Status::Ignored => {
                    Some(Message::Window(message::WindowMessage::DragStarted))
                }
                iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                    iced::mouse::Button::Left,
                )) => Some(Message::Window(message::WindowMessage::DragStopped)),
                iced::Event::Window(iced::window::Event::Opened { position, size }) => Some(
                    Message::Window(message::WindowMessage::Opened(window_id, position, size)),
                ),
                iced::Event::Window(iced::window::Event::CloseRequested) => {
                    Some(Message::Window(message::WindowMessage::Close))
                }
                iced::Event::Window(iced::window::Event::Moved(point)) => Some(Message::Window(
                    message::WindowMessage::Moved(point.x as i32, point.y as i32),
                )),
                iced::Event::Window(iced::window::Event::Rescaled(_)) => {
                    Some(Message::Window(message::WindowMessage::WorkAreaRequested))
                }
                _ => None,
            }),
            uikit::tray::events().map(|event| {
                Message::Window(match event {
                    uikit::tray::Event::Item(id) if id == crate::tray::QUIT => {
                        message::WindowMessage::Close
                    }
                    uikit::tray::Event::Item(_) => message::WindowMessage::Show,
                    uikit::tray::Event::Activated => message::WindowMessage::Toggle,
                })
            }),
        ];

        // Пока окно возится со службой, опрашивать её нельзя: каждый отказ
        // показывается как «Служба не отвечает» поверх запроса пароля.
        if !self.state.connection.is_busy_with_service() {
            streams.push(crate::ipc::subscription::events());
        }
        if self.state.connection.online && !self.state.config.subscriptions.is_empty() {
            streams.push(
                iced::time::every(Duration::from_secs(60))
                    .map(|_| Message::Servers(message::ServersMessage::SubscriptionTick)),
            );
        }

        let split = &self.state.split_tunnel;
        if split.dragging.is_some() && split.edge.is_some() {
            streams.push(
                iced::time::every(update::rules::AUTO_SCROLL_TICK)
                    .map(|_| Message::SplitTunnel(message::SplitTunnelMessage::AutoScroll)),
            );
        }

        // Таймер кадров — только пока что-то движется.
        if !self.morph.settled() || self.state.boot.typing() {
            streams.push(iced::time::every(FRAME).map(Message::Frame));
        }

        Subscription::batch(streams)
    }

    /// Идентификатор главного окна.
    pub fn window(&self) -> window::Id {
        self.window
    }

    /// Запоминает открытое окно и заводит значок: до цикла событий его не бывает.
    ///
    /// Без значка окно, открытое спрятанным, приходится показать.
    pub fn window_opened(
        &mut self,
        id: window::Id,
        position: Option<Point>,
        size: Size,
    ) -> Task<Message> {
        self.window = id;
        self.morph.on_opened(position, size);
        #[cfg(windows)]
        let light = penguin_platform::appearance::light_taskbar();
        self.tray = crate::tray::create(
            #[cfg(windows)]
            light,
        );

        if self.hidden && self.tray.is_none() {
            return self.show();
        }
        self.sync_dock();
        #[cfg(windows)]
        if self.tray.is_some() {
            return Task::batch([self.refresh_work_area(), super::taskbar::watch(id, light)]);
        }
        self.refresh_work_area()
    }

    /// Меняет только картинку, сохраняя значок и его меню.
    #[cfg(windows)]
    pub(super) fn refresh_tray(&self) {
        if let Some(tray) = &self.tray {
            crate::tray::refresh(tray);
        }
    }

    /// Пересобирает значок лотка, например на новом языке.
    pub fn rebuild_tray(&mut self) {
        if self.tray.is_some() {
            // Сначала убрать прежний: два значка рядом мигнут.
            self.tray = None;
            self.tray = crate::tray::create(
                #[cfg(windows)]
                penguin_platform::appearance::light_taskbar(),
            );
        }
    }

    /// Значок в Dock: только у открытого окна и если его не убрали в настройках.
    pub fn sync_dock(&self) {
        crate::tray::set_dock_visible(!self.hidden && self.state.config.app.dock_icon);
    }

    /// Прячет окно в лоток или сворачивает, если лотка нет.
    pub fn hide(&mut self) -> Task<Message> {
        if self.tray.is_none() {
            return window::minimize(self.window, true);
        }

        self.hidden = true;
        self.sync_dock();
        window::set_mode(self.window, window::Mode::Hidden)
    }

    /// Достаёт окно из лотка.
    pub fn show(&mut self) -> Task<Message> {
        self.hidden = false;
        self.sync_dock();
        Task::batch([
            window::set_mode(self.window, window::Mode::Windowed),
            window::gain_focus(self.window),
            self.refresh_work_area(),
        ])
    }

    /// Щелчок по значку: спрятать или показать.
    pub fn toggle_visibility(&mut self) -> Task<Message> {
        if self.hidden {
            self.show()
        } else {
            self.hide()
        }
    }

    /// Состояние окна.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Видна консоль компактного экрана.
    pub(super) fn compact_visible(&self) -> bool {
        !self.hidden && !self.state.expanded && !self.state.updates.dialog
    }

    /// Изменяемое состояние.
    pub fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }

    /// Рамка окна.
    pub fn chrome_mut(&mut self) -> &mut WindowChrome {
        &mut self.chrome
    }

    /// Размер окна.
    pub fn morph_mut(&mut self) -> &mut Morph {
        &mut self.morph
    }

    /// Обновляет границы текущего монитора.
    pub fn refresh_work_area(&self) -> Task<Message> {
        placement::refresh(self.window)
    }

    /// Кадр движения окна.
    pub fn tick(&mut self, now: Instant) -> Task<Message> {
        self.morph.tick(self.window, now)
    }

    /// Раскрывает или сворачивает панель.
    pub fn toggle_panel(&mut self) {
        self.state.expanded = !self.state.expanded;
        self.morph.aim(frame::outer(if self.state.expanded {
            EXPANDED
        } else {
            COMPACT
        }));
    }

    /// Переключает тему; палитра в состоянии обновляется здесь же.
    pub fn next_theme(&mut self) -> Task<Message> {
        self.theme = self.theme.next();
        self.state.palette = self.theme.to_iced_theme().palette();
        if self.state.saving_theme {
            return Task::none();
        }
        self.save_theme()
    }

    /// При быстрых щелчках за текущей записью следует только последняя тема.
    pub fn theme_saved(&mut self, theme: ThemeType, saved: bool) -> Task<Message> {
        self.state.saving_theme = false;
        if !saved {
            self.state.connection.push_log(
                penguin_ipc::schema::LogLevel::Error,
                crate::i18n::s().theme_failed.into(),
            );
        }
        if theme == self.theme {
            return Task::none();
        }
        self.save_theme()
    }

    fn save_theme(&mut self) -> Task<Message> {
        self.state.saving_theme = true;
        let theme = self.theme;
        Task::perform(
            async move { tokio::task::spawn_blocking(move || crate::theme::save(theme)).await },
            move |result| {
                if result.is_err() {
                    tracing::warn!("задача записи темы прервана");
                }
                Message::ThemeSaved(theme, matches!(result, Ok(true)))
            },
        )
    }

    fn compact(&self) -> Element<'_, Message> {
        padded(screens::compact::view(&self.state))
    }

    fn expanded(&self) -> Element<'_, Message> {
        let tabs = container(
            Tabs::new(crate::i18n::s().screens, self.state.screen.index())
                .spacing(TAB_GAP)
                .on_select(|index| Message::Screen(Screen::from_index(index)))
                .build()
                .extend(screens::rules::mode::view(&self.state))
                .align_y(iced::Alignment::Center),
        )
        .padding(iced::Padding {
            top: gap::MD,
            right: PAGE_PADDING,
            bottom: TAB_GAP,
            left: PAGE_PADDING,
        })
        .width(Length::Fill);

        let page = container(screens::view(&self.state))
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(iced::Padding {
                top: 0.0,
                right: PAGE_PADDING,
                bottom: PAGE_PADDING,
                left: PAGE_PADDING,
            });

        column![tabs, page]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

/// Страница компактного вида: на всё окно с отступом.
fn padded(content: Element<'_, Message>) -> Element<'_, Message> {
    container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(PAGE_PADDING)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_opens_the_log_even_from_the_compact_window() {
        let mut app = App::online_for_test();
        app.state.updates.dialog = true;
        app.state.connection.push_log(
            penguin_ipc::schema::LogLevel::Error,
            "ошибка подписки".into(),
        );
        let _ = app.update(Message::Screen(Screen::Logs));
        assert!(app.state.expanded);
        assert!(!app.state.updates.dialog);
        assert_eq!(app.state.screen, Screen::Logs);
        assert_eq!(app.state.connection.log.len(), 1);
    }

    #[test]
    fn the_compact_window_is_a_square_within_reason() {
        const { assert!(COMPACT.width >= 300.0 && COMPACT.width <= 400.0) };
        const { assert!(COMPACT.height >= 300.0 && COMPACT.height <= 440.0) };
    }

    #[test]
    fn the_panel_is_bigger_in_both_directions() {
        const { assert!(EXPANDED.width > COMPACT.width) };
        const { assert!(EXPANDED.height > COMPACT.height) };
    }

    #[test]
    fn tab_labels_match_the_screens() {
        assert_eq!(crate::i18n::s().screens.len(), Screen::ALL.len());
    }

    #[test]
    fn quick_theme_changes_keep_only_the_last_pending_write() {
        let (mut app, _) = App::new(ThemeType::Dark, false);
        assert_eq!(app.next_theme().units(), 1);
        let first = app.theme;
        assert_eq!(app.next_theme().units(), 0);
        assert_eq!(app.theme_saved(first, true).units(), 1);
        assert_eq!(app.theme_saved(app.theme, true).units(), 0);
        assert!(!app.state.saving_theme);
    }
}
