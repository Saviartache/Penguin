//! Готовность подтверждается ответом системной службы текущей сборки.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};

const READY_WAIT: Duration = Duration::from_secs(30);

/// Одна проверка через системный канал, без пользовательского демона.
pub fn current_service_ready() -> Result<bool> {
    let expected = penguin_platform::build_stamp();
    runtime()?.block_on(async {
        let ready = penguin_ipc::client::current_service_answers(&expected).await;
        tracing::info!(ready, "проверка сборки службы");
        Ok(ready)
    })
}

/// Ждёт ответа текущей сборки, включая задержку перезапуска launchd.
pub fn wait_until_ready() -> Result<()> {
    let started = Instant::now();
    let expected = penguin_platform::build_stamp();
    let mut attempts = 0u32;
    let result = runtime()?.block_on(async {
        tokio::time::timeout(READY_WAIT, async {
            loop {
                attempts += 1;
                if penguin_ipc::client::current_service_answers(&expected).await {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
    });
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if result.is_err() {
        tracing::error!(attempts, elapsed_ms, "служба не подтвердила готовность");
    } else {
        tracing::info!(attempts, elapsed_ms, "служба готова");
    }
    result.context("текущая сборка службы не ответила за 30 с, проверьте журнал службы")
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("не удалось создать среду проверки службы")
}
