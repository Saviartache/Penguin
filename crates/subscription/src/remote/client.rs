//! Запрос к одному поставщику. Переносить HWID на адрес перенаправления нельзя.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ureq::http::Response as HttpResponse;
use ureq::unversioned::transport::DefaultConnector;
use ureq::{Agent, Body};

use super::resolver::{PublicResolver, TunnelDns};
use super::{Client, DeviceInfo, RemoteError, Response, request, response};

const RETRY_DELAY: Duration = Duration::from_millis(500);
const MIN_RETRY_TIME: Duration = Duration::from_secs(1);

/// Получает подписку с проверкой TLS. В режиме Cookie HWID передаётся только в нём.
pub fn fetch(
    client: Client,
    url: &str,
    device: Option<DeviceInfo<'_>>,
    cookie: bool,
    timeout_secs: u16,
    dns: Option<Arc<dyn TunnelDns>>,
) -> Result<Response, RemoteError> {
    if !(1..=60).contains(&timeout_secs) {
        return Err(RemoteError::TimeoutRange);
    }
    let timeout = Duration::from_secs(u64::from(timeout_secs));
    let resolver = PublicResolver(dns);
    download(timeout, RETRY_DELAY, |remaining| {
        send(client, url, device, cookie, remaining, resolver.clone())
    })
}

fn download(
    timeout: Duration,
    delay: Duration,
    mut send: impl FnMut(Duration) -> Result<HttpResponse<Body>, RemoteError>,
) -> Result<Response, RemoteError> {
    let start = Instant::now();
    let mut previous = None;
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if let Some(status) = previous
            && remaining < MIN_RETRY_TIME
        {
            return Err(RemoteError::Status(status));
        }
        let attempt = Instant::now();
        let reply = send(remaining);
        let http = reply.as_ref().ok();
        let status = http.map(|r| r.status().as_u16());
        let retry_after = http.is_some_and(|r| r.headers().contains_key("retry-after"));
        let result = reply.and_then(response::read);
        tracing::info!(
            stage = "subscription_https",
            attempt = if previous.is_some() { 2 } else { 1 },
            timeout_ms = remaining.as_millis() as u64,
            elapsed_ms = attempt.elapsed().as_millis() as u64,
            status,
            success = result.is_ok(),
            error_kind = ?result.as_ref().err(),
            "запрос подписки завершён"
        );
        let available = timeout.saturating_sub(start.elapsed());
        match (previous, result) {
            (None, Err(RemoteError::Status(code @ (502..=504))))
                if !retry_after && available >= delay + MIN_RETRY_TIME =>
            {
                previous = Some(code);
                std::thread::sleep(delay);
            }
            (Some(code), Err(RemoteError::Timeout)) => return Err(RemoteError::RetryTimeout(code)),
            (_, result) => return result,
        }
    }
}

fn send(
    client: Client,
    url: &str,
    device: Option<DeviceInfo<'_>>,
    cookie: bool,
    timeout: Duration,
    resolver: PublicResolver,
) -> Result<HttpResponse<Body>, RemoteError> {
    let request = request::build(client, url, device, cookie)?;
    Ok(agent(timeout, resolver).run(request)?)
}

pub(super) fn geofile(url: &str, resolver: PublicResolver) -> Result<Vec<u8>, RemoteError> {
    let request = request::geofile(url)?;
    let response = agent(Duration::from_secs(30), resolver).run(request)?;
    response::geofile(response)
}

fn agent(timeout: Duration, resolver: PublicResolver) -> Agent {
    let config = Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build();
    Agent::with_parts(config, DefaultConnector::new(), resolver)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16) -> HttpResponse<Body> {
        HttpResponse::builder()
            .status(status)
            .body(Body::builder().data("proxies: []"))
            .unwrap()
    }

    #[test]
    fn transient_gateway_failure_gets_only_one_retry_within_the_original_timeout() {
        for status in 502..=504 {
            let mut attempts = 0;
            let result = download(Duration::from_secs(20), Duration::ZERO, |remaining| {
                assert!(remaining <= Duration::from_secs(20));
                attempts += 1;
                Ok(reply(if attempts == 1 { status } else { 200 }))
            });
            assert!(result.is_ok());
            assert_eq!(attempts, 2);
        }
        let mut attempts = 0;
        let result = download(Duration::from_secs(20), Duration::ZERO, |_| {
            attempts += 1;
            Ok(reply(502))
        });
        assert!(matches!(result, Err(RemoteError::Status(502))));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn no_retry_on_device_limit_retry_after_or_short_deadline() {
        for (status, header, value, seconds) in [
            (200, "x-hwid-max-devices-reached", "true", 20),
            (502, "x-hwid-limit", "true", 20),
            (503, "retry-after", "5", 20),
            (502, "x-hwid-active", "true", 1),
            (429, "x-hwid-active", "true", 20),
        ] {
            let mut attempts = 0;
            let result = download(Duration::from_secs(seconds), RETRY_DELAY, |_| {
                attempts += 1;
                let mut response = reply(status);
                response
                    .headers_mut()
                    .insert(header, value.parse().unwrap());
                Ok(response)
            });
            assert!(result.is_err());
            assert_eq!(attempts, 1);
        }
    }
}
