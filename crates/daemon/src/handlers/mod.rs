//! Обработчики запросов канала управления.

mod connectivity;
mod dispatch;
mod events;
mod geoip;
mod i2pd;
mod processes;
mod profiles;
mod rules;
mod tunnel;
mod upload;

pub(crate) use dispatch::DaemonHandler;
