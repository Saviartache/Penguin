//! Настоящее рукопожатие TLS и опознание Pingwin после разреза SNI.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use penguin_core::dpi::{DpiSettings, DpiStrategy};
use penguin_proto::dialer::ServerStream;
use penguin_transport::desync::write::TtlStream;
use penguin_transport::desync::{Desync, FirstFlight, Strategy};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;

struct TestDialer {
    plan: Arc<Desync>,
    observed: Arc<AtomicUsize>,
}

#[async_trait]
impl Dialer for TestDialer {
    async fn dial_tcp(&self, addr: SocketAddr) -> Result<TcpStream, ProtocolError> {
        let socket = Direct.dial_tcp(addr).await?;
        socket.set_ttl(64)?;
        Ok(socket)
    }

    fn wrap_tcp(&self, stream: TcpStream) -> ServerStream {
        let socket = Observed {
            stream,
            strategy: self.plan.strategy(),
            first_write: Some(Arc::clone(&self.observed)),
        };
        ServerStream::Right(Box::new(FirstFlight::sniffed(
            socket,
            Arc::clone(&self.plan),
            |hello| {
                let name = hello.windows(9).find(|bytes| *bytes == b"localhost")?;
                std::str::from_utf8(name).ok()
            },
        )))
    }

    async fn bind_udp(&self, _local: SocketAddr) -> Result<UdpSocket, ProtocolError> {
        Err(ProtocolError::Unsupported("UDP"))
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ProtocolError> {
        Direct.resolve(host).await
    }
}

/// Проверяем запись в сокет, чтобы прозрачный пропуск без обхода не дал ложного успеха.
struct Observed {
    stream: TcpStream,
    strategy: Strategy,
    first_write: Option<Arc<AtomicUsize>>,
}

impl AsyncWrite for Observed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !buf.is_empty()
            && let Some(counter) = self.first_write.take()
        {
            let record_end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            let first = &buf[..buf.len().min(record_end)];
            assert!(first.ends_with(b"local"), "разрез внутри localhost");
            assert_eq!(
                record_end == first.len(),
                self.strategy == Strategy::TlsRecord
            );
            let ttl = if self.strategy == Strategy::Disorder {
                3
            } else {
                64
            };
            assert_eq!(self.stream.ttl()?, ttl);
            counter.fetch_add(1, Ordering::Relaxed);
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncRead for Observed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl TtlStream for Observed {
    fn ttl(&self) -> io::Result<u32> {
        self.stream.ttl()
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.stream.set_ttl(ttl)
    }

    fn set_nodelay(&self, on: bool) -> io::Result<()> {
        self.stream.set_nodelay(on)
    }
}

#[tokio::test]
async fn tcp_tls_keeps_authentication_and_payload_for_every_strategy() {
    let (server, key) = start_server().await;
    let echo = start_echo().await;
    for strategy in [
        DpiStrategy::Multisplit,
        DpiStrategy::Disorder,
        DpiStrategy::TlsRecord,
    ] {
        let plan = Desync::from_settings(&DpiSettings {
            enabled: true,
            strategy,
            split_pos: vec!["host+5".to_owned()],
            ..DpiSettings::default()
        })
        .expect("план");
        let dialer = Arc::new(TestDialer {
            plan: Arc::new(plan),
            observed: Arc::default(),
        });
        let mut settings = config(server, &key, "secret");
        settings.transport = Transport::Tcp;
        let client = PingwinOutbound::new(OutboundId::new("dpi"), settings, dialer.clone())
            .expect("профиль");
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut io = client.connect_tcp(&target(echo)).await.expect("поток");
            io.write_all(b"ping").await.expect("запись");
            let mut reply = [0; 4];
            io.read_exact(&mut reply).await.expect("ответ");
            assert_eq!(&reply, b"ping");
            assert!(dialer.observed.load(Ordering::Relaxed) > 0);
            client.close().await.expect("остановка");
        })
        .await
        .expect("срок обмена");
    }
}
