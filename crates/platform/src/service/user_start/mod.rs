//! Запуск службы правами пользователя окна. Разрешение даётся один раз, при установке с правами
//! администратора, и хранит его сама система: DACL службы (Windows), правило polkit (Linux),
//! каталог запроса launchd (macOS). Пароль после этого не спрашивается.

#[cfg(any(windows, test))]
mod acl;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", test))]
mod polkit;
#[cfg(windows)]
mod windows;

#[cfg(not(target_os = "macos"))]
mod withdraw;

#[cfg(windows)]
pub use crate::service::windows::start as request;
#[cfg(target_os = "linux")]
pub(super) use linux::revoke;
#[cfg(target_os = "linux")]
pub use linux::{allow, request};
#[cfg(target_os = "macos")]
pub use macos::{allow, request, withdraw};
#[cfg(windows)]
pub use windows::allow_sid;
#[cfg(not(target_os = "macos"))]
pub use withdraw::withdraw;
