//! Схема настроек Penguin.

pub mod app;
pub mod dns;
pub mod network;
pub mod outbound;
pub mod profile;
mod root;
pub mod routing;
pub mod rule;
mod subscriptions;

pub use root::{RootConfig, SCHEMA_VERSION};
