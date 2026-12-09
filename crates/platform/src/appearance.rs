//! Windows: тема панели задач — по ней выбирается цвет значка в лотке.

#![allow(unsafe_code, reason = "чтение реестра и уведомления окна Win32")]

use std::cell::RefCell;
use std::rc::Rc;

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{WM_NCDESTROY, WM_SETTINGCHANGE, WM_THEMECHANGED};
use windows::core::w;

/// Светлая ли панель задач. Нет значения — тёмная: так у Windows 10 по умолчанию.
pub fn light_taskbar() -> bool {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: строки завершены нулём, `value` вмещает DWORD, `size` — его размер.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("SystemUsesLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    result.is_ok() && value != 0
}

/// Следит за темой панели до уничтожения окна. Вызывать в потоке окна.
/// `light` — тема при создании значка, до установки обработчика.
pub fn watch_taskbar(window: isize, mut light: bool, mut changed: impl FnMut() + 'static) -> bool {
    let update = move || {
        let current = light_taskbar();
        if current != light {
            light = current;
            changed();
        }
    };
    subscribe(HWND(window as *mut _), update)
}

fn subscribe<F: FnMut() + 'static>(window: HWND, update: F) -> bool {
    let callback = Rc::new(RefCell::new(update));
    let id = Rc::into_raw(callback.clone()) as usize;
    // SAFETY: адрес уникален до WM_NCDESTROY; Win32 не ставит обработчик на чужой поток.
    if !unsafe { SetWindowSubclass(window, Some(on_message::<F>), id, 0) }.as_bool() {
        // SAFETY: при отказе окно не владеет переданной ссылкой.
        unsafe { drop(Rc::from_raw(id as *const RefCell<F>)) };
        return false;
    }
    // Закрываем промежуток между созданием значка и подпиской.
    callback.borrow_mut()();
    true
}

unsafe extern "system" fn on_message<F: FnMut()>(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    let ptr = id as *const RefCell<F>;
    match message {
        WM_SETTINGCHANGE | WM_THEMECHANGED => {
            // SAFETY: обработчик ещё установлен. Свою ссылку держим на случай,
            // если вызов сам закроет окно и вложенный WM_NCDESTROY снимет его.
            let callback = unsafe {
                Rc::increment_strong_count(ptr);
                Rc::from_raw(ptr)
            };
            if let Ok(mut update) = callback.try_borrow_mut() {
                update();
            }
        }
        WM_NCDESTROY => {
            // SAFETY: возвращаем ссылку из subscribe ровно при снятии обработчика.
            unsafe {
                if RemoveWindowSubclass(window, Some(on_message::<F>), id).as_bool() {
                    drop(Rc::from_raw(ptr));
                }
            }
        }
        _ => {}
    }
    // SAFETY: все сообщения без изменений идут остальным обработчикам окна.
    unsafe { DefSubclassProc(window, message, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HWND_MESSAGE, SendMessageW, WM_NULL,
    };

    use super::*;

    #[test]
    fn hidden_window_forwards_theme_events_and_releases_listener() -> windows::core::Result<()> {
        // SAFETY: системный класс без видимого окна, все вызовы из одного потока.
        let window = unsafe {
            CreateWindowExW(
                Default::default(),
                w!("STATIC"),
                None,
                Default::default(),
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                None,
                None,
                None,
            )?
        };
        let calls = Rc::new(Cell::new(0));
        let counter = calls.clone();
        let installed = subscribe(window, move || counter.set(counter.get() + 1));
        // SAFETY: окно ещё существует, параметры сообщений не содержат указателей.
        unsafe {
            for message in [WM_NULL, WM_SETTINGCHANGE, WM_THEMECHANGED] {
                SendMessageW(window, message, WPARAM(0), LPARAM(0));
            }
            DestroyWindow(window)?;
        }
        assert!(installed);
        assert_eq!(calls.get(), 3); // При подписке и на оба изменения темы.
        assert_eq!(Rc::strong_count(&calls), 1);
        Ok(())
    }
}
