//! Перезапуск себя с правами администратора: UAC на Windows, polkit на Linux, окно системы на
//! macOS. Просить только там, где права нужны (служба); лишний запрос приучает соглашаться вслепую.

#[cfg(any(windows, test))]
mod arguments;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Код выхода помощника при отказе пользователя в повышении прав.
pub const ELEVATION_REFUSED: i32 = 3;

#[cfg(target_os = "linux")]
pub use linux::run_elevated;
#[cfg(target_os = "macos")]
pub use macos::run_elevated;
#[cfg(windows)]
pub use windows::run_elevated;
