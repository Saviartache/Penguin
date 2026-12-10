//! HTTPS-подписки с привязкой к устройству.

mod client;
mod error;
mod request;
mod resolver;
mod response;
mod routing;

pub use client::fetch;
pub use error::RemoteError;
pub use penguin_config::schema::SubscriptionUserAgent as Client;
pub use request::DeviceInfo;
pub use resolver::TunnelDns;
pub use response::Response;
pub use routing::RoutingError;

#[cfg(test)]
mod tests;
