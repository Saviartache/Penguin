//! Сокет для проверки границ записей и TTL без сети.

use std::cell::Cell;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::DEFAULT_TTL;
use super::write::TtlStream;

#[derive(Default)]
pub(super) struct Recorder {
    pub(super) ttl: Arc<AtomicU32>,
    pub(super) nodelay: Cell<bool>,
    pub(super) fail: bool,
    pub(super) no_ttl: bool,
    pub(super) unknown_ttl: bool,
    pub(super) fail_restore: bool,
    writes: Vec<(u32, Vec<u8>)>,
    chunk: usize,
}

impl Recorder {
    pub(super) fn new() -> Self {
        Self::slow(usize::MAX)
    }

    pub(super) fn slow(chunk: usize) -> Self {
        Self {
            chunk,
            ttl: Arc::new(AtomicU32::new(DEFAULT_TTL)),
            ..Self::default()
        }
    }

    pub(super) fn writes(&self) -> &[(u32, Vec<u8>)] {
        &self.writes
    }

    pub(super) fn payloads(&self) -> Vec<&[u8]> {
        self.writes
            .iter()
            .map(|(_, data)| data.as_slice())
            .collect()
    }

    pub(super) fn bytes(&self) -> Vec<u8> {
        self.payloads().concat()
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fail {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        let take = self.chunk.min(buf.len());
        let ttl = self.ttl.load(Ordering::Relaxed);
        self.writes.push((ttl, buf[..take].to_vec()));
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Recorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl TtlStream for Recorder {
    fn ttl(&self) -> io::Result<u32> {
        if self.unknown_ttl {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(self.ttl.load(Ordering::Relaxed))
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        if self.no_ttl || (self.fail_restore && ttl == DEFAULT_TTL) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.ttl.store(ttl, Ordering::Relaxed);
        Ok(())
    }

    fn set_nodelay(&self, on: bool) -> io::Result<()> {
        self.nodelay.set(on);
        Ok(())
    }
}
