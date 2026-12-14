//! Открытый поток ещё не подтверждает, что сервер принял реквизиты VLESS.

use std::sync::Arc;
use std::time::Duration;

use penguin_core::address::SocketAddress;
use penguin_core::id::{OutboundId, ProfileId};
use penguin_core::state::TunnelState;
use penguin_core::stats::Rtt;
use penguin_proto::outbound::Outbound;
use penguin_proto::stream::ProxyStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};

use super::Engine;

const TIMEOUT: Duration = Duration::from_secs(8);
const PRIMARY: &str = "cp.cloudflare.com";
const SECONDARY: &str = "connectivitycheck.gstatic.com";

impl Engine {
    /// Время до ответа HTTP через действующий тоннель, включая открытие потока.
    pub async fn tunnel_rtt(&self) -> Option<(ProfileId, Rtt)> {
        let (profile, outbound) = self.active_tunnel()?;
        let started = Instant::now();
        if !probe(outbound.as_ref(), PRIMARY).await {
            return None;
        }
        let millis = u32::try_from(started.elapsed().as_millis()).ok()?;
        // Подписка может заменить направление, сохранив идентификатор профиля.
        let (current, active) = self.active_tunnel()?;
        (profile == current && Arc::ptr_eq(&outbound, &active))
            .then_some((profile, Rtt::from_millis(millis)))
    }

    fn active_tunnel(&self) -> Option<(ProfileId, Arc<dyn Outbound>)> {
        let TunnelState::Connected { profile, .. } = self.state() else {
            return None;
        };
        let id = self.router.active();
        if id.is_direct() || id.as_str() != profile.as_str() {
            return None;
        }
        let outbound = self.outbounds.get(&id)?;
        (outbound.protocol() != OutboundId::DIRECT && outbound.is_alive())
            .then_some((profile, outbound))
    }
}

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
    use penguin_proto::capabilities::Capabilities;
    use penguin_proto::datagram::ProxyDatagram;
    use penguin_proto::error::ProtocolError;

    use super::*;

    struct Reply(&'static str, Duration);

    #[async_trait::async_trait]
    impl Outbound for Reply {
        fn id(&self) -> OutboundId {
            OutboundId::new("home")
        }

        fn protocol(&self) -> &'static str {
            self.0
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        async fn connect_tcp(
            &self,
            target: &SocketAddress,
        ) -> Result<Box<dyn ProxyStream>, ProtocolError> {
            assert_ne!(self.0, OutboundId::DIRECT);
            assert_eq!(target, &SocketAddress::domain(PRIMARY, 80));
            tokio::time::sleep(self.1).await;
            Ok(Box::new(tokio::io::join(
                b"HTTP/".as_slice(),
                tokio::io::sink(),
            )))
        }

        async fn bind_udp(&self) -> Result<Box<dyn ProxyDatagram>, ProtocolError> {
            Err(ProtocolError::Unsupported("UDP"))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rtt_requires_a_reply_from_the_same_live_tunnel() {
        let engine = Engine::new(Default::default()).unwrap();
        let profile = ProfileId::new("home");
        engine.router.set_active(profile.clone().into());
        assert_eq!(engine.tunnel_rtt().await, None);
        engine.state.connected(profile.clone());
        assert_eq!(engine.tunnel_rtt().await, None);
        let install = |protocol, delay| engine.outbounds.insert(Arc::new(Reply(protocol, delay)));
        install(OutboundId::DIRECT, Duration::ZERO);
        assert_eq!(engine.tunnel_rtt().await, None);
        install("test", TIMEOUT * 2);
        assert_eq!(engine.tunnel_rtt().await, None);

        let delay = Duration::from_millis(42);
        install("test", delay);
        let started = Instant::now();
        let (measured, rtt) = engine.tunnel_rtt().await.unwrap();
        assert_eq!(measured, profile);
        assert!(started.elapsed() >= delay);
        assert_eq!(u128::from(rtt.millis), started.elapsed().as_millis());
        let (stale, ()) = tokio::join!(engine.tunnel_rtt(), async {
            tokio::task::yield_now().await;
            install("test", delay);
        });
        assert_eq!(stale, None);
    }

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
