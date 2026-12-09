//! Интеграция со службой операционной системы.
//!
//! Главный поток вызывает диспетчер; остальное общее с обычным запуском
//! ([`crate::runtime`]).

mod paths;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

#[cfg(unix)]
pub use unix::run as run_as_service;
#[cfg(windows)]
pub use windows::run as run_as_service;
