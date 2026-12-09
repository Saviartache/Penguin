//! Системное уведомление пользователя об обновлении подписки.

mod notify;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use notify::notify_subscription_updated;
