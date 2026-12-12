//! Общие доменные типы. Чистые данные: ни ввода-вывода, ни tokio, ни платформы.

pub mod address;
pub mod base64;
pub mod browser;
pub mod dpi;
pub mod endpoint;
pub mod error;
pub mod id;
pub mod identity;
pub mod network;
pub mod path;
pub mod public_ip;
pub mod state;
pub mod stats;
pub mod time;
pub mod uuid;
#[cfg(feature = "wintun")]
pub mod wintun;
