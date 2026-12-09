//! Последовательная отправка файла по одному каналу с ограничением памяти.

use std::path::Path;
use std::time::{Duration, Instant};

use penguin_ipc::schema::request::{GEOIP_CHUNK, MAX_UPLOAD_SIZE};
use penguin_ipc::schema::{Request, Response};
use tokio::io::{AsyncRead, AsyncReadExt};

const TIMEOUT: Duration = Duration::from_secs(60);

/// Назначение определяет тип запроса, служба сама выбирает путь записи.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Upload {
    GeoIp,
    I2pd,
}

impl Upload {
    pub(crate) async fn send(self, path: &Path) -> Result<(), String> {
        let started = Instant::now();
        let result = tokio::time::timeout(TIMEOUT, self.transfer(path)).await;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        match result {
            Ok(Ok(total)) => {
                tracing::info!(file = ?self, total, elapsed_ms, "файл передан службе");
                Ok(())
            }
            Ok(Err(reason)) => {
                tracing::warn!(file = ?self, elapsed_ms, "передача прервана");
                Err(reason)
            }
            Err(_) => {
                tracing::warn!(file = ?self, elapsed_ms, "истёк срок передачи");
                Err(penguin_ipc::IpcError::NoAnswer.to_string())
            }
        }
    }

    async fn transfer(self, path: &Path) -> Result<u64, String> {
        let mut file = tokio::fs::File::open(path).await.map_err(display)?;
        let metadata = file.metadata().await.map_err(display)?;
        let total = metadata.len();
        if !metadata.is_file() || !(1..=MAX_UPLOAD_SIZE).contains(&total) {
            return Err(format!("недопустимый размер файла: {total}"));
        }
        let mut client = super::client::connect().await.map_err(display)?;
        let mut offset = 0;
        while offset < total {
            let data = read_chunk(&mut file, total - offset)
                .await
                .map_err(display)?;
            let len = data.len() as u64;
            let request = match self {
                Self::GeoIp => Request::PutGeoIp {
                    offset,
                    total,
                    data,
                },
                Self::I2pd => Request::PutI2pd {
                    offset,
                    total,
                    data,
                },
            };
            match client.request(request).await.map_err(display)? {
                Response::Ok => offset += len,
                Response::Error { message, .. } => return Err(message),
                _ => return Err("нет подтверждения записи файла".to_owned()),
            }
        }
        Ok(total)
    }
}

async fn read_chunk(file: &mut (impl AsyncRead + Unpin), left: u64) -> std::io::Result<Vec<u8>> {
    let mut data = vec![0; left.min(GEOIP_CHUNK as u64) as usize];
    file.read_exact(&mut data).await?;
    Ok(data)
}

fn display(err: impl std::fmt::Display) -> String {
    err.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_one_bounded_chunk_then_the_tail_and_rejects_truncation() {
        let input = vec![7; GEOIP_CHUNK + 3];
        let mut file = input.as_slice();
        let first = read_chunk(&mut file, input.len() as u64)
            .await
            .expect("first");
        assert_eq!(first, input[..GEOIP_CHUNK]);
        assert_eq!(read_chunk(&mut file, 3).await.expect("tail"), [7; 3]);
        assert!(read_chunk(&mut file, 1).await.is_err());
    }
}
