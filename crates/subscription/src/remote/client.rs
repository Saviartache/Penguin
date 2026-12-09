//! Запрос к одному поставщику. Переносить HWID на адрес перенаправления нельзя.

use std::time::{Duration, Instant};

use ureq::Agent;
use ureq::unversioned::transport::DefaultConnector;

use super::resolver::PublicResolver;
use super::{RemoteError, Response, request, response};

/// Получает подписку с проверкой TLS. В режиме Cookie HWID передаётся только в нём.
pub fn fetch(
    url: &str,
    hwid: Option<&str>,
    cookie: bool,
    timeout_secs: u16,
) -> Result<Response, RemoteError> {
    let start = Instant::now();
    let result = send(url, hwid, cookie, timeout_secs);
    tracing::info!(
        stage = "subscription_https",
        elapsed_ms = start.elapsed().as_millis() as u64,
        success = result.is_ok(),
        error_kind = ?result.as_ref().err(),
        "запрос подписки завершён"
    );
    result
}

fn send(
    url: &str,
    hwid: Option<&str>,
    cookie: bool,
    timeout_secs: u16,
) -> Result<Response, RemoteError> {
    if !(1..=60).contains(&timeout_secs) {
        return Err(RemoteError::TimeoutRange);
    }
    let request = request::build(url, hwid, cookie)?;
    let config = Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(u64::from(timeout_secs))))
        .build();
    let agent = Agent::with_parts(config, DefaultConnector::new(), PublicResolver);
    response::read(agent.run(request)?)
}
