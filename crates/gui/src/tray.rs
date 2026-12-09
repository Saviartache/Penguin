//! Значок в лотке: единственный способ достать скрытое окно, тоннель при этом
//! держит служба. Значок, меню и события — забота кита ([`uikit::tray`]).

use uikit::tray::{Item, Tray};

/// Пункт «показать окно»: на Linux щелчок по значку событием не приходит.
pub const SHOW: &str = "show";

/// Пункт «выход» — как красный кружок: с остановкой службы.
pub const QUIT: &str = "quit";

/// Заводит значок; `None` — лотка нет или значок не создался (не сбой).
pub fn create() -> Option<Tray> {
    let strings = crate::i18n::s();
    let menu = vec![
        Item::new(SHOW, strings.tray_show),
        Item::separator(),
        Item::new(QUIT, strings.tray_quit),
    ];

    match Tray::monochrome(icon()?, crate::app::TITLE, menu) {
        Ok(tray) => Some(tray),
        Err(err) => {
            tracing::warn!(%err, "значка в лотке не будет");
            None
        }
    }
}

/// На macOS спрятанное в лоток окно не держит значок в Dock.
pub fn set_dock_visible(visible: bool) {
    #[cfg(target_os = "macos")]
    if let Err(err) = penguin_platform::dock::set_visible(visible) {
        tracing::warn!(%err, "значок в Dock не переключился");
    }
    #[cfg(not(target_os = "macos"))]
    let _ = visible;
}

// Linux не сообщает тему панели. Кант виден на светлой, белые клетки — на тёмной.
#[cfg(target_os = "linux")]
const ICON: &[u8] = include_bytes!("../../../assets/tray-linux.png");
#[cfg(not(target_os = "linux"))]
const ICON: &[u8] = include_bytes!("../../../assets/tray.png");

/// macOS красит шаблон сама, на Windows выбираем цвет под панель задач.
fn icon() -> Option<iced::window::Icon> {
    let mask = match iced::window::icon::from_file_data(ICON, None) {
        Ok(mask) => mask,
        Err(_) => {
            tracing::warn!("значок лотка не разобрался");
            return None;
        }
    };

    #[cfg(windows)]
    if !penguin_platform::appearance::light_taskbar() {
        let (mut rgba, size) = mask.into_raw();
        for pixel in rgba.as_chunks_mut::<4>().0 {
            pixel[..3].fill(u8::MAX);
        }
        return iced::window::icon::from_rgba(rgba, size.width, size.height).ok();
    }
    Some(mask)
}
