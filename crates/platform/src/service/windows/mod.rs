//! Диспетчер служб Windows.

mod lifecycle;
mod manager;
mod registration;

pub use lifecycle::{start, status, stop};
pub use registration::{install, registered_executable, runs_current_build, uninstall};
