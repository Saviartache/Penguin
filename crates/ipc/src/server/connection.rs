//! Авторизация, команды и подписка одного клиента.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::Handler;
use crate::error::{IpcError, IpcResult};
use crate::schema::{Event, Request, Response};
use crate::transport::Stream;
use crate::{auth, codec};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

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
        let response = handler.handle(request).await;
        if let Some(started) = started {
            tracing::info!(
                operation,
                success = !response.is_error(),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "выполнена команда IPC"
            );
        }
        send(&mut stream, &response).await?;
    }

    Ok(())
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
