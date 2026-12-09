//! HTTPS-подписки с привязкой к устройству.

mod client;
mod error;
mod request;
mod resolver;
mod response;

pub use client::fetch;
pub use error::RemoteError;
pub use request::{Client, DeviceInfo};
pub use resolver::TunnelDns;
pub use response::Response;

#[cfg(test)]
mod tests;
