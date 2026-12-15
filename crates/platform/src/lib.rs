//! Маршруты, брандмауэр, DNS и служба ОС.
//!
//! Всё, что здесь меняется в системе, надо уметь отменить, в том числе по аварийному пути;
//! неудавшаяся отмена — громкая [`error::PlatformError::RollbackFailed`].

#[cfg(windows)]
pub mod appearance;
pub mod autostart;
pub mod bind;
mod build;
mod checksum;
#[cfg(windows)]
mod com;
// Внутренний модуль: системные программы там, где нативного интерфейса нет.
#[cfg(unix)]
mod command;
pub mod dialog;
pub mod dns_settings;
#[cfg(target_os = "macos")]
pub mod dock;
pub mod elevate;
pub mod error;
pub mod firewall;
mod hwid;
pub mod instance;
pub mod interface;
pub mod leftovers;
#[cfg(windows)]
pub mod machine_directory;
pub mod network_name;
mod notification;
pub mod privilege;
pub mod route;
pub mod service;
pub mod sockets;
#[cfg(windows)]
pub mod window;

pub use build::stamp as build_stamp;
pub use checksum::file_sha256;
pub use dns_settings::DnsOverride as DnsOverrideHandle;
pub use elevate::run_elevated;
pub use error::{PlatformError, PlatformResult};
pub use hwid::{SubscriptionDevice, subscription_device, subscription_hwid};
pub use interface::default_route;
pub use notification::notify_subscription_updated;
pub use privilege::is_elevated;
pub use service::ServiceStatus;
