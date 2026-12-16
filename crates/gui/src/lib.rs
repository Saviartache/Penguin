//! Окно клиента без системной рамки: шапку и «светофор» рисует кит.
//!
//! Библиотека: исполняемый файл один, кем ему быть — решает `crates/app`.

#![allow(unreachable_pub)]

mod app;
mod deploy;
mod flags;
mod forms;
mod geoip;
mod i18n;
mod i2pd;
mod ipc;
mod screens;
mod self_exec;
mod subscription;
mod theme;
mod tray;

use penguin_config::schema::app::Language;

/// Переменная окружения окна, запущенного после обновления: прежнее окно ещё
/// закрывается, и новое ждёт его места, а не уступает.
pub const RESTARTED: &str = "PENGUIN_RESTARTED";

/// Открывает окно и работает, пока его не закроют.
///
/// `hidden` — открыться сразу в лотке (автозапуск); без значка окно покажется.
pub fn run(hidden: bool) -> uikit::Result {
    // Остаток прошлого обновления: на Windows прежний exe уходит в `.old`.
    penguin_update::remove_leftovers();

    let settings = penguin_config::ConfigStore::discover()
        .ok()
        .and_then(|store| store.load().ok());

    // Язык до первой отрисовки, иначе окно мигнёт чужим.
    i18n::set_language(settings.map_or(Language::Ru, |config| config.app.language));

    let theme = theme::load();

    uikit::window::Settings::new(uikit::window::frame::outer(app::COMPACT))
        .icon(window_icon())
        .visible(!hidden)
        .exit_on_close_request(false)
        // На Wayland фиксированные размеры мешают Morph раскрывать панель.
        .resizable(cfg!(target_os = "linux"))
        .application_id("penguin")
        .run(
            move || app::App::new(theme, hidden),
            app::App::update,
            app::App::view,
            app::App::title,
            app::App::theme,
            app::App::subscription,
        )
}

/// Иконка окна; `None`, если не разобралась, — окно открывается и так.
pub(crate) fn window_icon() -> Option<uikit::window::Icon> {
    uikit::window::icon::from_file_data(include_bytes!("../../../assets/icon.ico"), None).ok()
}
