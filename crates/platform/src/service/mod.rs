//! Регистрация и управление системной службой тоннеля.

#[cfg(any(target_os = "macos", test))]
mod launchd;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
mod stage;
mod status;
#[cfg(any(target_os = "linux", test))]
mod systemd;
pub mod user_start;
#[cfg(windows)]
pub mod windows;
#[cfg(any(windows, test))]
mod windows_image;
#[cfg(any(windows, test))]
mod windows_transition;

#[cfg(target_os = "linux")]
use linux as backend;
#[cfg(target_os = "macos")]
use macos as backend;
#[cfg(windows)]
use windows as backend;

pub use backend::{
    install, registered_executable, runs_current_build as matches_current_executable,
    runs_current_build as registered_verbatim, start, status, stop, uninstall,
};
pub use status::{SERVICE_DISPLAY_NAME, SERVICE_NAME, ServiceStatus};
