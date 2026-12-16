//! Разбор сообщений по областям; работа — в файлах рядом.

use uikit::{Task, window};

use super::{connection, logs, profiles, release, rules, service, settings};
use crate::app::message::{
    HomeMessage, IpcMessage, Message, ServersMessage, UpdateMessage, WindowMessage,
};
use crate::app::{App, Screen};

/// Разбирает сообщение.
pub fn handle(app: &mut App, message: Message) -> Task<Message> {
    if app.state().connection.stopping
        && !matches!(
            message,
            Message::Window(_)
                | Message::Frame(_)
                | Message::Ipc(IpcMessage::Saved(_))
                | Message::Servers(ServersMessage::SubscriptionForgotten(_))
                | Message::Home(HomeMessage::ServiceChecked(_))
                | Message::Update(UpdateMessage::Installed(_))
        )
    {
        return Task::none();
    }
    match message {
        Message::Window(window_message) => handle_window(app, window_message),
        Message::Screen(screen) => {
            let state = app.state_mut();
            state.screen = screen;
            if screen == Screen::Logs {
                state.connection.unread_error = None;
                state.updates.dialog = false;
                if !state.expanded {
                    app.toggle_panel();
                    return app.refresh_work_area();
                }
            }
            Task::none()
        }
        Message::ThemeToggle => app.next_theme(),
        Message::ThemeSaved(theme, saved) => app.theme_saved(theme, saved),
        Message::PanelToggled => {
            app.toggle_panel();
            app.refresh_work_area()
        }
        Message::Frame(now) => app.tick(now),

        Message::Ipc(ipc) => connection::handle(app, ipc),
        Message::Home(home) => connection::handle_home(app, home),
        Message::Servers(servers) => profiles::handle(app, servers),
        Message::SplitTunnel(split) => rules::handle(app, split),
        Message::Logs(logs) => logs::handle(app, logs),
        Message::Settings(settings) => settings::handle(app, settings),
        Message::Update(update) => release::handle(app, update),
    }
}

fn handle_window(app: &mut App, message: WindowMessage) -> Task<Message> {
    match message {
        WindowMessage::Opened(id, position, size) => app.window_opened(id, position, size),
        // Только заряжаем: тащить начнёт `on_cursor_moved`, иначе щелчок по
        // кружку в шапке утащил бы окно.
        WindowMessage::DragStarted => {
            let id = app.window();
            app.chrome_mut().arm_drag(id);
            Task::none()
        }
        WindowMessage::CursorMoved(position) => app.chrome_mut().on_cursor_moved(position),
        WindowMessage::Minimize => app.hide(),
        WindowMessage::Show => app.show(),
        WindowMessage::Toggle => app.toggle_visibility(),
        #[cfg(windows)]
        WindowMessage::TaskbarChanged => {
            app.refresh_tray();
            Task::none()
        }
        WindowMessage::Close => service::close(app),
        WindowMessage::Stopped => window::close(app.window()),
        WindowMessage::Moved(x, y) => {
            app.morph_mut().on_moved(x, y);
            if app.morph_mut().settled() {
                return crate::app::placement::moved(x, y);
            }
            Task::none()
        }
        WindowMessage::WorkAreaRequested => app.refresh_work_area(),
        #[cfg(windows)]
        WindowMessage::MoveSettled(x, y) => {
            let morph = app.morph_mut();
            if morph.settled() && morph.origin() == Some(uikit::Point::new(x as f32, y as f32)) {
                return app.refresh_work_area();
            }
            Task::none()
        }
        #[cfg(windows)]
        WindowMessage::WorkArea(Some(area)) => {
            let id = app.window();
            app.morph_mut().constrain_to(id, area)
        }
        #[cfg(windows)]
        WindowMessage::WorkArea(None) => Task::none(),
        WindowMessage::DragStopped => {
            app.chrome_mut().disarm_drag();
            app.state_mut().split_tunnel.dragging = None;
            app.refresh_work_area()
        }
    }
}
