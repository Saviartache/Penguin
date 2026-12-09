//! Проверяем именно те адреса, с которыми будет соединяться HTTP-клиент.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

use super::RemoteError;

/// Разрешение имён при перехвате системного DNS тоннелем.
pub trait TunnelDns: Send + Sync {
    /// Принадлежит ли адрес подставной подсети тоннеля.
    fn is_fake(&self, ip: IpAddr) -> bool;

    /// Запрашивает реальные адреса по имени без пути и ключа подписки.
    fn lookup(&self, host: &str, timeout: Duration) -> Vec<IpAddr>;
}

#[derive(Clone)]
pub(super) struct PublicResolver(pub(super) Option<Arc<dyn TunnelDns>>);

impl std::fmt::Debug for PublicResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicResolver")
    }
}

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let started = Instant::now();
        let addresses = DefaultResolver::default()
            .resolve(uri, config, timeout)
            .map_err(|error| match error {
                ureq::Error::Io(ref err) if err.kind() == std::io::ErrorKind::TimedOut => error,
                ureq::Error::Io(_) => ureq::Error::HostNotFound,
                other => other,
            })?;
        let remaining = timeout.after.saturating_sub(started.elapsed());
        self.checked(uri, addresses, remaining)
            .map_err(|error| ureq::Error::Other(Box::new(error)))
    }
}

impl PublicResolver {
    fn checked(
        &self,
        uri: &Uri,
        addresses: ResolvedSocketAddrs,
        remaining: Duration,
    ) -> Result<ResolvedSocketAddrs, RemoteError> {
        let Some(first) = addresses.first() else {
            return Err(RemoteError::Dns);
        };
        let tunnel = self.0.as_deref();
        let fake = |ip| tunnel.is_some_and(|dns| dns.is_fake(ip));
        if addresses.iter().all(|a| public(a.ip()) && !fake(a.ip())) {
            return Ok(addresses);
        }
        let Some(dns) = tunnel.filter(|_| addresses.iter().all(|a| fake(a.ip()))) else {
            return Err(RemoteError::NonPublic);
        };
        let host = uri.host().ok_or(RemoteError::Url)?;
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
            return Err(RemoteError::NonPublic);
        }
        if remaining.is_zero() {
            return Err(RemoteError::Timeout);
        }
        let started = Instant::now();
        let ips = dns.lookup(host, remaining);
        let valid = !ips.is_empty() && ips.iter().all(|&ip| public(ip) && !fake(ip));
        tracing::info!(
            stage = "subscription_dns",
            elapsed_ms = started.elapsed().as_millis() as u64,
            success = valid,
            "разрешение имени подписки после FakeIP"
        );
        if ips.is_empty() {
            return Err(RemoteError::FakeIp);
        }
        if !valid {
            return Err(RemoteError::NonPublic);
        }
        let mut result = self.empty();
        for ip in ips {
            if result.try_push(SocketAddr::new(ip, first.port())).is_err() {
                break;
            }
        }
        Ok(result)
    }
}

pub(super) fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a >= 224
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (198, 18..=19, _) | (192, 0, 0) | (192, 88, 99)
                ))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            // Только глобальный unicast, кроме специальных сетей и 6to4.
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

#[cfg(test)]
mod tunnel_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_special_destinations_are_blocked_after_dns() {
        for address in [
            "0.0.0.0",
            "127.1.1.1",
            "10.1.2.3",
            "100.64.1.1",
            "169.254.169.254",
            "172.20.1.1",
            "192.168.3.4",
            "198.18.1.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "fe80::a",
            "fd00::1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
        ] {
            assert!(!public(address.parse().expect("address")), "{address}");
        }
        for address in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(public(address.parse().expect("address")));
        }
    }
}
