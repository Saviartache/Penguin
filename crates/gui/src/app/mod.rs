//! Окно, состояние и обработка сообщений.

mod application;
pub mod countries;
mod jitter;
pub mod message;
mod placement;
pub mod probe_queue;
pub(crate) mod schedule;
pub mod state;
mod status;
pub mod subscription_list;
#[cfg(windows)]
mod taskbar;
pub mod update;

#[cfg(test)]
pub use application::EXPANDED;
pub use application::{App, COMPACT, TAB_GAP, TITLE};
pub use message::{Message, Screen};
pub use state::State;
