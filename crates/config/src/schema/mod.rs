//! Схема настроек Penguin.

pub mod app;
pub mod dns;
pub mod network;
pub mod outbound;
pub mod profile;
mod profile_dpi;
mod root;
pub mod routing;
pub mod rule;
mod subscription_routing;
mod subscription_settings;
mod subscriptions;

pub use profile_dpi::DpiSupport;
pub use root::{RootConfig, SCHEMA_VERSION};
pub use subscription_routing::{DomainStrategy, SubscriptionRouting, SubscriptionRule};
pub use subscription_settings::{
    SubscriptionBatch, SubscriptionSettings, SubscriptionSort, SubscriptionUserAgent,
};
