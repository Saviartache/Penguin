//! Закрытие вне замка пула. Фоновые задачи протокола могут пережить сам Arc.

use std::sync::Arc;
use std::time::Duration;

use penguin_proto::outbound::Outbound;

pub(crate) fn retire(outbound: Arc<dyn Outbound>) {
    tokio::spawn(async move {
        let started = tokio::time::Instant::now();
        let closed = tokio::time::timeout(Duration::from_secs(5), outbound.close()).await;
        if !matches!(closed, Ok(Ok(()))) {
            tracing::warn!(
                stage = "outbound_close",
                elapsed_ms = started.elapsed().as_millis() as u64,
                success = false,
                code = if closed.is_err() { "timeout" } else { "close" },
                "ошибка закрытия прежнего направления"
            );
        }
    });
}

/// Отмена проверки или ожидания замка тоже должна закрыть пробное соединение.
pub(super) struct Candidate(pub(super) Option<Arc<dyn Outbound>>);

impl Drop for Candidate {
    fn drop(&mut self) {
        if let Some(outbound) = self.0.take() {
            retire(outbound);
        }
    }
}
