//! Настройки работающей службы доступны только через системный IPC.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use penguin_config::{ConfigStore, Paths, RootConfig};
use penguin_ipc::client::Client;
use penguin_ipc::schema::{Request, Response};
use penguin_platform::ServiceStatus;

pub(crate) enum Settings {
    File(ConfigStore),
    Service,
}

impl Settings {
    pub(crate) fn open(directory: Option<&Path>) -> Result<Self> {
        if let Some(dir) = directory {
            return Ok(Self::File(ConfigStore::new(Paths::rooted(dir))));
        }
        let status = penguin_platform::service::status()?;
        if status == ServiceStatus::NotInstalled {
            return Ok(Self::File(ConfigStore::new(Paths::user()?)));
        }
        if status == ServiceStatus::Stopped && penguin_platform::is_elevated() {
            let paths = Paths::machine().context("нет системного каталога")?;
            return Ok(Self::File(ConfigStore::new(paths)));
        }
        Ok(Self::Service)
    }

    pub(crate) fn load(&self) -> Result<RootConfig> {
        match self {
            Self::File(store) => store.load().context("чтение файла настроек"),
            Self::Service => match exchange(Request::GetConfig)? {
                Response::Config(config) => Ok(*config),
                _ => bail!("служба не передала настройки"),
            },
        }
    }

    pub(crate) fn save(&self, config: RootConfig) -> Result<()> {
        match self {
            Self::File(store) => store.save(&config).context("запись файла настроек"),
            Self::Service => {
                let request = Request::SetConfig {
                    config: Box::new(config),
                };
                match exchange(request)? {
                    Response::Ok => Ok(()),
                    Response::Error { message, .. } => bail!("{message}"),
                    _ => bail!("служба не подтвердила запись"),
                }
            }
        }
    }
}

fn exchange(request: Request) -> Result<Response> {
    exchange_open(request, Duration::from_secs(10)).map(|(_, response)| response)
}

/// Возвращает также канал для операций, живущих до его закрытия.
pub(crate) fn exchange_open(request: Request, timeout: Duration) -> Result<(Client, Response)> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let operation = request.name();
    tracing::info!(operation, "обращение к службе");
    let response = runtime.block_on(async {
        tokio::time::timeout(timeout, async {
            let mut client = Client::connect_service().await?;
            let (version, build) = client.hello().await?;
            let expected = penguin_platform::build_stamp();
            if !penguin_ipc::client::matches_current(&version, &build, &expected) {
                return Err(penguin_ipc::IpcError::ServiceBuildMismatch(
                    "устаревшая сборка службы",
                ));
            }
            let response = client.request(request).await?;
            Ok((client, response))
        })
        .await
    });
    response
        .context("истекло время ожидания службы")?
        .context("проверьте доступ к службе командой penguin service ensure")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_directory_never_uses_ipc() {
        let dir = Path::new("portable");
        let Settings::File(store) = Settings::open(Some(dir)).expect("store") else {
            panic!("must be local");
        };
        assert_eq!(store.paths().config_dir(), dir);
    }
}
