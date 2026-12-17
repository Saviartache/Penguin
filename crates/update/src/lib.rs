//! Обновление с GitHub: проверка последнего релиза, сверка SHA-256, замена программы,
//! а также база стран по адресу ([`geoip`]) — тоже с GitHub.
//!
//! Без сети (`default-features = false`) крейт — чистая логика: версии, разбор ответа API,
//! выбор поставки, `SHA256SUMS`, чтение архивов. Такую часть берёт окно:
//! в сеть оно не ходит, это делает `penguin update` (фича `net`).

mod archive;
#[cfg(target_os = "macos")]
mod bundle;
mod checksum;
mod error;
mod flow;
pub mod geoip;
#[cfg(feature = "net")]
mod net;
#[cfg(feature = "net")]
mod online;
mod release;
mod replace;
mod target;
mod version;

pub use error::{UpdateError, UpdateResult};
pub use flow::install_archive;
#[cfg(feature = "net")]
pub use online::{check, download_release_asset, install, repository_url};
pub use release::{Available, CheckReport, find_update};
pub use replace::{remove_leftovers, replace_executable};
pub use target::{Format, Target};
pub use version::Version;
