//! Обработка сообщений по областям.

mod commands;
mod connection;
pub mod deploy;
mod dispatch;
mod logs;
pub mod profiles;
pub mod release;
pub mod rules;
mod service;
pub mod settings;
mod subscriptions;

pub use commands::{request, save, save_rules};
pub use dispatch::handle;
pub use service::bootstrap;
