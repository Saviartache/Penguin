//! Оповещение о завершённой синхронизации, без данных поставщика.

use std::io;
use std::time::Instant;

#[cfg(unix)]
use super::unix as sys;
#[cfg(windows)]
use super::windows as sys;

/// Показывает статический перевод в центре уведомлений. Вызывать вне потока окна.
pub fn notify_subscription_updated(message: &'static str) -> io::Result<()> {
    let start = Instant::now();
    let result = sys::show(message);
    tracing::info!(
        stage = "subscription_notification",
        elapsed_ms = start.elapsed().as_millis() as u64,
        success = result.is_ok(),
        error_kind = ?result.as_ref().err().map(io::Error::kind),
        "запрос системного уведомления завершён"
    );
    result
}
