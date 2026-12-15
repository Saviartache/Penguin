//! Ход запуска из stdout i2pd. Сырые строки остаются в памяти только до разбора.

use tokio::io::{self, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio_util::sync::CancellationToken;

use crate::error::{I2pdError, I2pdResult};
use crate::progress::{self, Line, Progress};

const MAX_LINE: usize = 4096;

/// После запуска продолжаем освобождать канал, пока живёт процесс.
pub(crate) async fn follow(
    stdout: impl AsyncRead + Unpin + Send + 'static,
    ready: impl Future<Output = I2pdResult<()>>,
    report: &(dyn Fn(Progress) + Send + Sync),
    cancel: CancellationToken,
) -> I2pdResult<usize> {
    let mut reader = BufReader::new(stdout);
    let mut routers = 0;
    tokio::pin!(ready);
    tokio::select! {
        biased;
        result = &mut ready => result?,
        result = collect(&mut reader, report, &mut routers) => {
            result.map_err(I2pdError::Process)?;
            ready.await?;
            return Ok(routers);
        }
    }

    let mut stdout = reader.into_inner();
    tokio::spawn(async move {
        let mut sink = io::sink();
        if let Some(Err(err)) = cancel
            .run_until_cancelled(io::copy(&mut stdout, &mut sink))
            .await
        {
            tracing::warn!(stage = "i2pd.stdout", kind = ?err.kind(), "чтение i2pd прервано");
        }
    });
    Ok(routers)
}

async fn collect(
    input: &mut (impl AsyncBufRead + Unpin),
    report: &(dyn Fn(Progress) + Send + Sync),
    routers: &mut usize,
) -> io::Result<()> {
    let mut line = Vec::with_capacity(MAX_LINE);
    let mut continued = false;
    loop {
        line.clear();
        let mut part = (&mut *input).take(MAX_LINE as u64);
        if part.read_until(b'\n', &mut line).await? == 0 {
            return Ok(());
        }
        // Пропускаем слишком длинную строку целиком, включая её последний фрагмент.
        let complete = line.ends_with(b"\n");
        let skip = continued || !complete;
        continued = !complete;
        if skip {
            continue;
        }
        match std::str::from_utf8(&line).ok().and_then(progress::parse) {
            Some(Line::Step(step)) => report(step),
            Some(Line::Router) => *routers = routers.saturating_add(1),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn malformed_and_oversized_lines_do_not_hide_the_next_step() {
        let mut bytes = vec![b'x'; MAX_LINE * 3];
        bytes.extend_from_slice(b"info - NetDb: RouterInfo added\n\xff\n");
        bytes.extend_from_slice(b"info - Reseed: SU3 download failed\r\n");
        bytes.extend_from_slice(b"\x1b[1;36minfo\x1b[0m - NetDb: RouterInfo added\n");
        bytes.extend_from_slice(b"info - NetDb: RouterInfo added");
        let mut input = BufReader::with_capacity(3, &bytes[..]);
        let steps = Mutex::new(Vec::new());
        let mut routers = 0;
        collect(
            &mut input,
            &|step| steps.lock().unwrap().push(step),
            &mut routers,
        )
        .await
        .expect("чтение");
        assert_eq!(routers, 1);
        assert_eq!(steps.into_inner().unwrap(), [Progress::DownloadFailed]);
    }

    #[tokio::test]
    async fn ready_drains_without_parsing_until_cancellation() {
        let (reader, mut writer) = io::duplex(128);
        let cancel = CancellationToken::new();
        let routers = follow(reader, async { Ok(()) }, &|_| panic!(), cancel.clone())
            .await
            .expect("запуск");
        assert_eq!(routers, 0);
        tokio::time::timeout(Duration::from_secs(2), async {
            writer.write_all(&[b'x'; 16384]).await.expect("чтение");
            cancel.cancel();
            assert!(writer.write_all(&[b'x'; 16384]).await.is_err());
        })
        .await
        .expect("канал не завис");
    }
}
