//! У переносимого приложения нет пакета с именем отправителя уведомлений.

use std::io;

use windows::UI::Notifications::{
    NotificationSetting, ToastNotification, ToastNotificationManager, ToastTemplateType,
};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
use windows::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegGetValueW, RegSetKeyValueW,
};
use windows::core::{HSTRING, h, w};

pub(super) fn show(message: &str) -> io::Result<()> {
    let _apartment = crate::com::Apartment::enter();
    register_sender()
        .and_then(|()| toast(message))
        .map_err(io::Error::other)
}

fn toast(message: &str) -> windows::core::Result<()> {
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(h!("Saviartache.Penguin"))?;
    if notifier.Setting()? != NotificationSetting::Enabled {
        return Err(windows::Win32::Foundation::E_ACCESSDENIED.into());
    }
    let template = ToastNotificationManager::GetTemplateContent(ToastTemplateType::ToastText02)?;
    let lines = template.GetElementsByTagName(h!("text"))?;
    lines.Item(0)?.SetInnerText(h!("Penguin"))?;
    lines.Item(1)?.SetInnerText(&HSTRING::from(message))?;
    let toast = ToastNotification::CreateToastNotification(&template)?;
    notifier.Show(&toast)
}

// Только отображаемое имя в HKCU. Обработчик активации и команда запуска не нужны.
#[allow(unsafe_code, reason = "регистрация имени отправителя через Win32")]
fn register_sender() -> windows::core::Result<()> {
    let key = w!(r"Software\Classes\AppUserModelId\Saviartache.Penguin");
    let name = w!("DisplayName");
    let mut size = 0;
    // SAFETY: статические строки с нулём, читаем только размер.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key,
            name,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if !matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
        return status.ok();
    }

    let value = h!("Penguin");
    // SAFETY: HSTRING содержит завершающий ноль, длина для REG_SZ включает его в байтах.
    unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key,
            name,
            REG_SZ.0,
            Some(value.as_ptr().cast()),
            ((value.len() + 1) * size_of::<u16>()) as u32,
        )
    }
    .ok()
}
