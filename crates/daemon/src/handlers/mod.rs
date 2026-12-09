//! Обработчики запросов канала управления.

pub mod diagnostics;
mod dispatch;
mod events;
pub mod geoip;
pub mod i2pd;
pub mod processes;
pub mod profiles;
pub mod rules;
pub mod tunnel;
mod upload;

pub use dispatch::{DaemonHandler, VERSION};
