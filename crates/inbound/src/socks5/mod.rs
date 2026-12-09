//! Локальный SOCKS5-прокси: без прав и драйвера, приложение отдаёт имя хоста.
//! Работает только для приложений, настроенных на прокси; остальное — задача TUN.

pub mod address;
mod association;
pub mod auth;
pub mod handshake;
pub mod request;
pub mod udp;

#[cfg(test)]
mod association_tests;

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use penguin_core::address::SocketAddress;
use penguin_core::network::Network;
use penguin_proto::error::ProtocolError;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use self::association::associate;
use self::auth::Credentials;
use self::handshake::Chosen;
use self::request::Command;
use crate::error::{InboundError, InboundResult};
use crate::inbound::{Inbound, InboundHandler, InboundRequest};
use crate::relay::relay;

/// Локальный SOCKS5-прокси.
pub struct Socks5Inbound {
    listener: TcpListener,
    handler: Arc<dyn InboundHandler>,
    credentials: Option<Credentials>,
}

impl Socks5Inbound {
    /// Занимает адрес сразу, чтобы «порт занят» дошло до запускающего.
    pub async fn bind(
        listen: SocketAddr,
        handler: Arc<dyn InboundHandler>,
        credentials: Option<Credentials>,
    ) -> InboundResult<Self> {
        let listener = TcpListener::bind(listen).await?;
        tracing::info!(addr = %listener.local_addr()?, "SOCKS5 слушает");
        Ok(Self {
            listener,
            handler,
            credentials,
        })
    }
}

#[async_trait]
impl Inbound for Socks5Inbound {
    fn name(&self) -> &'static str {
        "socks5"
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.local_addr().ok()
    }

    async fn serve(self: Box<Self>, cancel: CancellationToken) {
        let credentials = self.credentials.map(Arc::new);
        loop {
            let accepted = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                accepted = self.listener.accept() => accepted,
            };

            let (stream, source) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    // Выходить нельзя: прокси перестал бы работать насовсем.
                    tracing::warn!(%err, "не удалось принять соединение");
                    continue;
                }
            };

            let handler = Arc::clone(&self.handler);
            let credentials = credentials.clone();
            let cancel = cancel.clone();

            tokio::spawn(async move {
                if let Err(err) =
                    serve_connection(stream, source, handler, credentials, cancel).await
                {
                    tracing::debug!(%source, %err, "соединение SOCKS5 завершилось с ошибкой");
                }
            });
        }

        tracing::info!("SOCKS5 остановлен");
    }
}

async fn serve_connection(
    mut stream: TcpStream,
    source: SocketAddr,
    handler: Arc<dyn InboundHandler>,
    credentials: Option<Arc<Credentials>>,
    cancel: CancellationToken,
) -> InboundResult<()> {
    // Nagle копит мелкие записи, а через прокси идут именно они.
    let _ = stream.set_nodelay(true);

    match handshake::negotiate(&mut stream, credentials.is_some()).await? {
        Chosen::NoAuth => {}
        Chosen::UserPass => {
            let expected = credentials.as_deref().ok_or(InboundError::AuthFailed)?;
            auth::verify(&mut stream, expected).await?;
        }
    }

    let command = match request::read(&mut stream).await {
        Ok(command) => command,
        Err(err) => {
            let _ = request::reply_failure(&mut stream, err.socks5_reply()).await;
            return Err(err);
        }
    };

    match command {
        Command::Connect(target) => connect(stream, source, target, handler).await,
        Command::UdpAssociate(_) => associate(stream, source, handler, cancel).await,
    }
}

async fn connect(
    mut stream: TcpStream,
    source: SocketAddr,
    target: SocketAddress,
    handler: Arc<dyn InboundHandler>,
) -> InboundResult<()> {
    let request = InboundRequest {
        source,
        target,
        sniffed: None,
        network: Network::Tcp,
    };

    let mut outbound = match handler.open_tcp(&request).await {
        Ok(outbound) => outbound,
        Err(err) => {
            tracing::debug!(target = %request.target, %err, "не удалось открыть соединение");
            let _ = request::reply_failure(&mut stream, protocol_error_to_reply(&err)).await;
            return Ok(());
        }
    };

    let bound = stream.local_addr()?;
    request::reply_success(&mut stream, bound).await?;

    relay(&mut stream, &mut outbound, &request.target).await;
    Ok(())
}

/// Переводит ошибку протокола в код ответа SOCKS5.
fn protocol_error_to_reply(err: &ProtocolError) -> u8 {
    match err {
        ProtocolError::Unreachable(_) => 0x04,
        ProtocolError::Unsupported(_) => 0x07,
        ProtocolError::Io(err) => InboundError::Io(std::io::Error::from(err.kind())).socks5_reply(),
        _ => 0x01,
    }
}

/// Читает и пишет — общий набор требований к соединению с приложением.
pub trait ClientStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> ClientStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_errors_map_to_meaningful_codes() {
        assert_eq!(
            protocol_error_to_reply(&ProtocolError::Unreachable("x".into())),
            0x04
        );
        assert_eq!(
            protocol_error_to_reply(&ProtocolError::Unsupported("UDP")),
            0x07
        );
        assert_eq!(protocol_error_to_reply(&ProtocolError::AuthRejected), 0x01);
    }
}
