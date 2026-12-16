//! Значок в лотке: единственный способ достать скрытое окно, тоннель при этом
//! держит служба. Значок, меню и события — забота кита ([`uikit::tray`]).

use uikit::tray::{Item, Tray};
use uikit::window::{Icon, icon};

/// Пункт «показать окно»: на Linux щелчок по значку событием не приходит.
pub const SHOW: &str = "show";

/// Пункт «выход» — как красный кружок: с остановкой службы.
pub const QUIT: &str = "quit";

/// Заводит значок; `None` — лотка нет или значок не создался (не сбой).
pub fn create(#[cfg(windows)] light: bool) -> Option<Tray> {
    let strings = crate::i18n::s();
    let menu = vec![
        Item::new(SHOW, strings.tray_show),
        Item::separator(),
        Item::new(QUIT, strings.tray_quit),
    ];

    #[cfg(target_os = "linux")]
    let result = {
        let light = mask()?;
        let dark = inverted(light.clone())?;
        Tray::themed(light, dark, crate::app::TITLE, menu)
    };
    #[cfg(windows)]
    let result = Tray::monochrome(taskbar_icon(light)?, crate::app::TITLE, menu);
    #[cfg(not(any(windows, target_os = "linux")))]
    let result = Tray::monochrome(mask()?, crate::app::TITLE, menu);

    match result {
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

/// При смене темы сохраняем меню и положение значка на панели задач.
#[cfg(windows)]
pub fn refresh(tray: &Tray) {
    if let Some(icon) = taskbar_icon(penguin_platform::appearance::light_taskbar())
        && tray.set_icon(icon).is_err()
    {
        tracing::warn!("не удалось обновить значок лотка");
    }
}

// В Linux панель может иметь собственную тему. Кромка сохраняет контраст.
#[cfg(target_os = "linux")]
const ICON: &[u8] = include_bytes!("../../../assets/tray-linux.png");
#[cfg(not(target_os = "linux"))]
const ICON: &[u8] = include_bytes!("../../../assets/tray.png");

fn mask() -> Option<Icon> {
    icon::from_file_data(ICON, None)
        .inspect_err(|_| tracing::warn!("значок лотка не разобрался"))
        .ok()
}

#[cfg(windows)]
fn taskbar_icon(light: bool) -> Option<Icon> {
    if light { mask() } else { inverted(mask()?) }
}

#[cfg(any(windows, target_os = "linux", test))]
fn inverted(mask: Icon) -> Option<Icon> {
    let (mut rgba, size) = mask.into_raw();
    for [red, green, blue, _] in rgba.as_chunks_mut::<4>().0 {
        *red = !*red;
        *green = !*green;
        *blue = !*blue;
    }
    icon::from_rgba(rgba, size.width, size.height).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_panel_inverts_the_mark_and_its_edge_without_changing_alpha() {
        let light =
            icon::from_file_data(include_bytes!("../../../assets/tray-linux.png"), None).unwrap();
        let (dark, size) = inverted(light.clone()).unwrap().into_raw();
        let (light, original) = light.into_raw();
        assert_eq!(size, original);
        for (src, dst) in light.as_chunks::<4>().0.iter().zip(dark.as_chunks::<4>().0) {
            assert_eq!(dst, &[255 - src[0], 255 - src[1], 255 - src[2], src[3]]);
        }
    }
}
