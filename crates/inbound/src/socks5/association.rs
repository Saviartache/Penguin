//! Одна ассоциация принимает несколько назначений. Маршрут известен только из датаграммы.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use penguin_core::address::SocketAddress;
use penguin_core::network::Network;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{request, udp};
use crate::error::InboundResult;
use crate::inbound::{InboundHandler, InboundRequest};

const MAX_TARGETS: usize = 64;
const QUEUE: usize = 8;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const CLIENT_IDLE: Duration = Duration::from_secs(120);

pub(super) async fn associate(
    mut stream: TcpStream,
    source: SocketAddr,
    handler: Arc<dyn InboundHandler>,
    cancel: CancellationToken,
) -> InboundResult<()> {
    let bind = SocketAddr::new(stream.local_addr()?.ip(), 0);
    let socket = Arc::new(UdpSocket::bind(bind).await?);
    request::reply_success(&mut stream, socket.local_addr()?).await?;

    let stop = cancel.child_token();
    let mut tasks = JoinSet::new();
    let mut routes = HashMap::<SocketAddress, mpsc::Sender<Bytes>>::new();
    let mut client = None;
    let mut buffer = vec![0; 65_535];
    let mut control = [0; 1];
    let result = loop {
        let received = tokio::select! {
            biased;
            () = stop.cancelled() => break Ok(()),
            n = stream.read(&mut control) => match n {
                Ok(0) => break Ok(()),
                Err(e) => break Err(e.into()),
                Ok(_) => continue,
            },
            Some(finished) = tasks.join_next(), if !tasks.is_empty() => {
                if finished.is_err() {
                    tracing::warn!("задача канала SOCKS5 UDP прервана");
                }
                routes.retain(|_, channel| !channel.is_closed());
                continue;
            }
            packet = socket.recv_from(&mut buffer) => packet,
        };
        let (size, from) = match received {
            Ok(pair) => pair,
            Err(e) => break Err(e.into()),
        };
        if from.ip() != source.ip() || client.is_some_and(|peer| peer != from) {
            continue;
        }
        let Some(packet) = udp::decode(&buffer[..size]) else {
            continue;
        };
        client = Some(from);
        let queue = match routes.get(&packet.target) {
            Some(queue) if !queue.is_closed() => queue,
            _ if tasks.len() >= MAX_TARGETS => continue,
            _ => {
                let (queue, receiver) = mpsc::channel(QUEUE);
                let request = InboundRequest {
                    source: from,
                    target: packet.target.clone(),
                    sniffed: None,
                    network: Network::Udp,
                };
                tasks.spawn(route(
                    request,
                    Arc::clone(&handler),
                    Arc::clone(&socket),
                    receiver,
                    stop.clone(),
                ));
                routes.entry(packet.target).insert_entry(queue).into_mut()
            }
        };
        if let Ok(slot) = queue.try_reserve() {
            slot.send(Bytes::copy_from_slice(packet.payload));
        }
    };
    stop.cancel();
    while tasks.join_next().await.is_some() {}
    tracing::debug!("ассоциация SOCKS5 UDP завершена");
    result
}

async fn route(
    request: InboundRequest,
    handler: Arc<dyn InboundHandler>,
    socket: Arc<UdpSocket>,
    mut incoming: mpsc::Receiver<Bytes>,
    stop: CancellationToken,
) {
    let outbound = tokio::select! {
        () = stop.cancelled() => return,
        result = timeout(IO_TIMEOUT, handler.open_udp(&request)) => match result {
            Ok(Ok(channel)) => channel,
            _ => {
                tracing::debug!("канал SOCKS5 UDP не открылся");
                return;
            }
        }
    };
    let upload = async {
        while let Ok(Some(payload)) = timeout(CLIENT_IDLE, incoming.recv()).await {
            let send = outbound.send_to(payload, &request.target);
            if !matches!(timeout(IO_TIMEOUT, send).await, Ok(Ok(()))) {
                break;
            }
        }
    };
    let download = async {
        let mut response = BytesMut::new();
        while let Ok((payload, from)) = outbound.recv_from().await {
            udp::encode_into(&mut response, &from, &payload);
            if socket.send_to(&response, request.source).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        () = stop.cancelled() => {}
        () = upload => {}
        () = download => {}
    }
    incoming.close();
    if !matches!(
        timeout(Duration::from_secs(1), outbound.close()).await,
        Ok(Ok(()))
    ) {
        tracing::debug!("канал SOCKS5 UDP не закрылся штатно");
    }
}
