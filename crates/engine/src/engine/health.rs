//! Открытый поток ещё не подтверждает, что сервер принял реквизиты VLESS.

use std::time::Duration;

use penguin_core::address::SocketAddress;
use penguin_proto::outbound::Outbound;
use penguin_proto::stream::ProxyStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(8);
const PRIMARY: &str = "cp.cloudflare.com";
const SECONDARY: &str = "connectivitycheck.gstatic.com";

#[derive(Default)]
pub(super) struct Health {
    downloaded: u64,
    misses: u8,
}

impl Health {
    pub(super) fn delay(&self) -> Duration {
        Duration::from_secs(if self.misses == 1 { 10 } else { 30 })
    }

    pub(super) fn observe(&mut self, downloaded: u64, answered: bool) -> bool {
        self.misses = if downloaded != self.downloaded || answered {
            0
        } else {
            (self.misses + 1).min(2)
        };
        self.downloaded = downloaded;
        self.misses == 2
    }

    pub(super) async fn check(&self, downloaded: u64, outbound: &dyn Outbound) -> bool {
        if downloaded != self.downloaded {
            return true;
        }
        let host = if self.misses == 1 { SECONDARY } else { PRIMARY };
        probe(outbound, host).await
    }
}

pub(crate) async fn confirm(outbound: &dyn Outbound) -> bool {
    probe(outbound, PRIMARY).await || probe(outbound, SECONDARY).await
}

async fn probe(outbound: &dyn Outbound, host: &str) -> bool {
    timeout(TIMEOUT, async {
        let target = SocketAddress::domain(host, 80);
        let Ok(mut stream) = outbound.connect_tcp(&target).await else {
            return false;
        };
        exchange(&mut *stream, host).await.is_ok()
    })
    .await
    .unwrap_or(false)
}

async fn exchange(stream: &mut dyn ProxyStream, host: &str) -> std::io::Result<()> {
    let request =
        format!("HEAD /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut prefix = [0; 5];
    stream.read_exact(&mut prefix).await?;
    if &prefix != b"HTTP/" {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_misses_are_required_and_traffic_during_a_probe_wins() {
        let mut health = Health::default();
        assert!(!health.observe(0, false));
        assert!(!health.observe(1, false));
        assert!(!health.observe(1, false));
        assert!(health.observe(1, false));
        assert!(!health.observe(1, true));
        assert!(!health.observe(1, false));
    }

    #[tokio::test]
    async fn accepts_a_response_but_not_just_an_open_stream() {
        for reply in [b"HTTP/1.1 204".as_slice(), b"", b"error"] {
            let (mut client, mut peer) = tokio::io::duplex(128);
            peer.write_all(reply).await.unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(
                exchange(&mut client, PRIMARY).await.is_ok(),
                reply.starts_with(b"HTTP/")
            );
        }
    }
}
