//! Политика применяется к сокету конкретного профиля. DNS и UDP делегируются без изменений.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use penguin_config::schema::DpiSupport;
use penguin_core::dpi::DpiSettings;
use penguin_proto::dialer::{Dialer, ServerStream};
use penguin_proto::error::ProtocolError;
use penguin_transport::desync::{Desync, FirstFlight};
use tokio::net::{TcpStream, UdpSocket};

use crate::sniff::{http, tls};

#[derive(Default)]
pub(crate) struct DpiPolicy(ArcSwapOption<Plan>);

pub(crate) struct Plan {
    settings: DpiSettings,
    desync: Arc<Desync>,
}

impl Plan {
    pub(crate) fn prepare(settings: &DpiSettings) -> Result<Option<Arc<Self>>, ProtocolError> {
        let desync = Desync::from_settings(settings)?;
        Ok(settings.enabled.then(|| {
            Arc::new(Self {
                settings: settings.clone(),
                desync: Arc::new(desync),
            })
        }))
    }
}

impl DpiPolicy {
    pub(crate) fn install(&self, plan: Option<Arc<Plan>>) {
        self.0.store(plan);
    }

    pub(crate) fn dialer(
        self: &Arc<Self>,
        inner: &Arc<dyn Dialer>,
        support: DpiSupport,
    ) -> Arc<dyn Dialer> {
        if let Some(plan) = &*self.0.load() {
            tracing::info!(
                stage = "dpi.select",
                skipped = !support.allows(&plan.settings),
                "проверена совместимость обхода DPI"
            );
        }
        if support == DpiSupport::Unsupported {
            return Arc::clone(inner);
        }
        Arc::new(ProfileDialer {
            inner: Arc::clone(inner),
            policy: Arc::clone(self),
            support,
        })
    }
}

struct ProfileDialer {
    inner: Arc<dyn Dialer>,
    policy: Arc<DpiPolicy>,
    support: DpiSupport,
}

fn hostname(data: &[u8]) -> Option<&str> {
    tls::extract_sni(data).or_else(|| http::extract_host(data))
}

#[async_trait]
impl Dialer for ProfileDialer {
    fn wrap_tcp(&self, stream: TcpStream) -> ServerStream {
        let current = self.policy.0.load();
        let Some(plan) = current
            .as_ref()
            .filter(|p| self.support.allows(&p.settings))
        else {
            return self.inner.wrap_tcp(stream);
        };
        let mut flight = FirstFlight::sniffed(stream, Arc::clone(&plan.desync), hostname);
        if self.support == DpiSupport::Direct {
            flight = flight.with_http_case(plan.settings.http_case);
        }
        ServerStream::Right(Box::new(flight))
    }

    async fn dial_tcp(&self, addr: SocketAddr) -> Result<TcpStream, ProtocolError> {
        self.inner.dial_tcp(addr).await
    }

    async fn bind_udp(&self, local: SocketAddr) -> Result<UdpSocket, ProtocolError> {
        self.inner.bind_udp(local).await
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, ProtocolError> {
        self.inner.resolve(host).await
    }
}
