//! Системный резолвер: годится только в режиме прокси и до подключения. Когда
//! TUN стал маршрутом по умолчанию, запрос уходит в ещё не поднятый тоннель;
//! тогда нужны [`super::udp`] или [`super::dot`].

use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;

use crate::error::{DnsError, DnsResult};
use crate::resolver::Resolver;

/// Разрешение средствами системы.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemUpstream;

#[async_trait]
impl Resolver for SystemUpstream {
    async fn resolve(&self, host: &str) -> DnsResult<Vec<IpAddr>> {
        // Порт формальный: `lookup_host` принимает только пару.
        addresses(host, tokio::net::lookup_host((host, 0)).await)
    }
}

fn addresses(
    host: &str,
    lookup: std::io::Result<impl Iterator<Item = SocketAddr>>,
) -> DnsResult<Vec<IpAddr>> {
    let addresses: Vec<IpAddr> = lookup
        .map_err(|e| DnsError::Upstream(format!("{host}: {e}")))?
        .map(|addr| addr.ip())
        .collect();
    if addresses.is_empty() {
        return Err(DnsError::NotFound(host.to_owned()));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_a_numeric_host_without_network() {
        let addresses = SystemUpstream
            .resolve("127.0.0.1")
            .await
            .expect("разбирается");
        assert_eq!(addresses, vec![IpAddr::from([127, 0, 0, 1])]);
    }

    #[test]
    fn missing_name_is_not_found_rather_than_empty() {
        let result = addresses("missing.invalid", Ok(std::iter::empty()));
        assert!(matches!(result, Err(DnsError::NotFound(name)) if name == "missing.invalid"));
    }

    #[test]
    fn system_lookup_failure_is_an_upstream_error() {
        let failure = Err::<std::iter::Empty<SocketAddr>, _>(std::io::ErrorKind::NotFound.into());
        let result = addresses("missing.invalid", failure);
        assert!(matches!(result, Err(DnsError::Upstream(_))));
    }
}
