//! Первая непустая запись TCP. После неё поток прозрачен в обе стороны.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};

use penguin_core::dpi::HttpCase;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Sleep;

use super::write::TtlStream;
use super::{Desync, Step};
use collect::{Collector, Start};
use prefix::Prefix;

mod collect;
mod http;
mod prefix;
#[cfg(test)]
mod tests;

pub(super) async fn send_records(
    stream: &mut impl TtlStream,
    plan: &Desync,
    payload: &[u8],
    host: Option<&str>,
) -> io::Result<()> {
    let mut consumed = 0;
    if let Some(prefix) = Prefix::records(payload, plan, host) {
        consumed = prefix.consumed;
        let mut flight = Flight::new(prefix, plan.ttl());
        std::future::poll_fn(|cx| flight.drive(stream, cx)).await?;
    }
    stream.write_all(&payload[consumed..]).await?;
    stream.flush().await
}

/// Применяет план только к опознанному началу потока, без фоновых задач.
pub struct FirstFlight<S: TtlStream> {
    stream: S,
    state: State,
}

enum State {
    Waiting(Collector),
    Sending(Flight),
    Plain,
    Failed,
}

struct Flight {
    prefix: Prefix,
    ttl: u32,
    original: Option<u32>,
    sleep: Option<Pin<Box<Sleep>>>,
    reader: Option<Waker>,
}

impl<S: TtlStream> FirstFlight<S> {
    /// `sniff` возвращает имя внутри ClientHello или HTTP-запроса, иначе план пропускается.
    pub fn sniffed(stream: S, plan: Arc<Desync>, sniff: fn(&[u8]) -> Option<&str>) -> Self {
        Self {
            stream,
            state: State::Waiting(Collector {
                plan,
                sniff,
                http_case: HttpCase::Preserve,
                pending: Vec::new(),
            }),
        }
    }

    /// Разрешает смену регистра Host у первого открытого HTTP-запроса.
    pub fn with_http_case(mut self, mode: HttpCase) -> Self {
        if let State::Waiting(waiting) = &mut self.state {
            waiting.http_case = mode;
        }
        self
    }

    fn begin(&mut self, buf: &[u8]) -> io::Result<Option<usize>> {
        let State::Waiting(waiting) = &mut self.state else {
            return Ok(None);
        };
        let prefix = match waiting.push(buf) {
            Start::Collect => return Ok(Some(buf.len())),
            Start::Plain => {
                self.state = State::Plain;
                return Ok(None);
            }
            Start::Send(prefix) => prefix,
        };
        let consumed = prefix.consumed;
        let ttl = waiting.plan.ttl();
        self.state = State::Failed;
        self.stream.set_nodelay(true)?;
        self.state = State::Sending(Flight::new(prefix, ttl));
        Ok((consumed > 0).then_some(consumed))
    }

    fn drain(&mut self, cx: &mut Context<'_>, reading: bool) -> Poll<io::Result<()>> {
        if let State::Waiting(waiting) = &mut self.state
            && !waiting.pending.is_empty()
        {
            let mut plain = Flight::new(waiting.take_plain(), waiting.plan.ttl());
            if reading {
                plain.reader = Some(cx.waker().clone());
            }
            self.state = State::Sending(plain);
        }
        let flight = match &mut self.state {
            State::Sending(flight) => flight,
            State::Failed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => return Poll::Ready(Ok(())),
        };
        // Читатель сбрасывает только неполную запись. Если сокет был занят,
        // новый писатель заберёт пробуждение записи и разбудит читателя сам.
        if reading {
            let Some(reader) = &mut flight.reader else {
                return Poll::Ready(Ok(()));
            };
            reader.clone_from(cx.waker());
        } else if let Some(reader) = flight.reader.take() {
            reader.wake();
        }
        let result = ready!(flight.drive(&mut self.stream, cx));
        if result.is_err() {
            let restore = flight.restore(&self.stream);
            self.state = State::Failed;
            restore?;
        } else {
            self.state = State::Plain;
        }
        Poll::Ready(result)
    }
}

impl Flight {
    fn new(prefix: Prefix, ttl: u32) -> Self {
        Self {
            prefix,
            ttl,
            original: None,
            sleep: None,
            reader: None,
        }
    }

    fn restore(&mut self, stream: &impl TtlStream) -> io::Result<()> {
        if let Some(ttl) = self.original {
            stream.set_ttl(ttl)?;
            self.original = None;
        }
        Ok(())
    }

    fn drive(&mut self, stream: &mut impl TtlStream, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(step) = self.prefix.steps.front_mut() {
            match step {
                Step::Fool => {
                    if let Ok(original) = stream.ttl()
                        && stream.set_ttl(self.ttl).is_ok()
                    {
                        self.original = Some(original);
                    } else {
                        tracing::debug!("TTL недоступен, сохраняем обычный разрез TCP");
                    }
                }
                Step::Restore => self.restore(stream)?,
                Step::Decoy => return Poll::Ready(Err(io::ErrorKind::InvalidInput.into())),
                Step::Chunk(piece) => {
                    let tail = &self.prefix.bytes[piece.clone()];
                    let n = ready!(Pin::new(&mut *stream).poll_write(cx, tail))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    piece.start += n;
                    if piece.start < piece.end {
                        continue;
                    }
                }
                Step::Pause(pause) => {
                    let sleep = self
                        .sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(*pause)));
                    ready!(sleep.as_mut().poll(cx));
                    self.sleep = None;
                }
            }
            self.prefix.steps.pop_front();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: TtlStream> Drop for FirstFlight<S> {
    fn drop(&mut self) {
        if let State::Sending(flight) = &mut self.state
            && flight.restore(&self.stream).is_err()
        {
            tracing::debug!("не удалось вернуть TTL при закрытии потока");
        }
    }
}

impl<S: TtlStream> AsyncWrite for FirstFlight<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(consumed) = this.begin(buf)? {
            // Принят только префикс. Последний кусок передаст вызывающий после сброса.
            return Poll::Ready(Ok(consumed));
        }
        ready!(this.drain(cx, false))?;
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx, false))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx, false))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl<S: TtlStream + AsyncRead> AsyncRead for FirstFlight<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx, true))?;
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}
