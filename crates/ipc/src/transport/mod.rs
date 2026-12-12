//! Системный канал управления и локальный транспорт разработки.

mod endpoint;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

use endpoint::classify;
pub use endpoint::{CHANNEL_NAME, connect, listen};
#[cfg(unix)]
pub(crate) use unix::peer_pid;
#[cfg(unix)]
pub use unix::{Listener, Stream, connect_at, connect_service, listen_at};
#[cfg(windows)]
pub(crate) use windows::peer_pid;
#[cfg(windows)]
pub use windows::{Listener, Stream, connect_service};
