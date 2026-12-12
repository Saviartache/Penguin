//! Авторизация, команды и подписка одного клиента.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::sync::broadcast;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::Handler;
use crate::error::{IpcError, IpcResult};
use crate::schema::{Event, Request, Response};
use crate::transport::Stream;
use crate::{auth, codec, transport};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
const ROUTE_TIMEOUT: Duration = Duration::from_secs(65);

pub(super) async fn serve(
    mut stream: Stream,
    handler: Arc<dyn Handler>,
    cancel: CancellationToken,
) -> IpcResult<()> {
    auth::check_peer(&stream)?;

    let mut first = true;
    loop {
        let request = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            request = receive(&mut stream, first) => request?,
        };
        first = false;
        if matches!(request, Request::Subscribe) {
            let events = handler.subscribe();
            send(&mut stream, &Response::Ok).await?;
            return stream_events(&mut stream, events, cancel).await;
        }

        let operation = request.name();
        let started = request.is_mutating().then(Instant::now);
        if let Request::SubscriptionRoute { id, targets } = request {
            let route = transport::peer_pid(&stream)
                .filter(|&pid| pid != 0)
                .and_then(|pid| handler.subscription_route(pid, &id, targets));
            log_command(operation, started, route.is_some());
            let Some(_guard) = route else {
                let denied = Response::error("маршрут обновления подписки недоступен", false);
                return send(&mut stream, &denied).await;
            };
            return hold_route(&mut stream, cancel).await;
        }

        let response = handler.handle(request).await;
        log_command(operation, started, !response.is_error());
        send(&mut stream, &response).await?;
    }

    Ok(())
}

fn log_command(operation: &str, started: Option<Instant>, success: bool) {
    if let Some(started) = started {
        tracing::info!(
            operation,
            success,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "выполнена команда IPC"
        );
    }
}

async fn hold_route(stream: &mut Stream, cancel: CancellationToken) -> IpcResult<()> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        () = tokio::time::sleep(ROUTE_TIMEOUT) => Ok(()),
        result = async {
            send(stream, &Response::Ok).await?;
            // И закрытие канала, и первый лишний байт снимают маршрут.
            stream.read(&mut [0]).await.map(|_| ()).map_err(IpcError::Io)
        } => result,
    }
}

async fn receive(stream: &mut Stream, first: bool) -> IpcResult<Request> {
    let read = codec::read(stream);
    if first {
        timeout(CLIENT_TIMEOUT, read)
            .await
            .map_err(|_| IpcError::NoAnswer)?
    } else {
        read.await
    }
}

async fn send<W, T>(writer: &mut W, value: &T) -> IpcResult<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
    T: serde::Serialize,
{
    timeout(CLIENT_TIMEOUT, codec::write(writer, value))
        .await
        .map_err(|_| IpcError::NoAnswer)?
}

pub(super) async fn stream_events<W>(
    writer: &mut W,
    mut events: broadcast::Receiver<Event>,
    cancel: CancellationToken,
) -> IpcResult<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    loop {
        let event = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            event = events.recv() => event,
        };

        match event {
            Ok(event) => tokio::select! {
                () = cancel.cancelled() => break,
                result = send(writer, &event) => result?,
            },
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::debug!(skipped, "подписчик отстал");
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }

    Ok(())
}
