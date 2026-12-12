use std::net::SocketAddr;

use tokio::io::AsyncWriteExt;

use super::*;
use crate::transport::Stream;
use crate::{codec, transport};

struct Routes {
    released: CancellationToken,
}

#[async_trait]
impl Handler for Routes {
    async fn handle(&self, _: Request) -> Response {
        panic!("отдельный канал маршрута не принимает команды")
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        panic!("не подписка на события")
    }

    fn subscription_route(
        &self,
        pid: u32,
        id: &str,
        targets: Vec<SocketAddr>,
    ) -> Option<Box<dyn Send>> {
        assert_eq!(pid, std::process::id());
        assert_eq!(id, "active");
        assert_eq!(targets, [SocketAddr::from(([192, 0, 2, 1], 443))]);
        Some(Box::new(self.released.clone().drop_guard()))
    }
}

async fn pair(label: &str) -> (Stream, Stream) {
    let name = format!("pg-route-{label}-{}", std::process::id());
    #[cfg(unix)]
    let path = std::env::temp_dir().join(name).join("ipc");
    #[cfg(unix)]
    let (mut listener, connect) = (
        transport::listen_at(&path).unwrap(),
        transport::connect_at(&path),
    );
    #[cfg(windows)]
    let (mut listener, connect) = (
        transport::windows::Listener::bind(&name).unwrap(),
        transport::windows::connect_to(&name, false),
    );
    let (client, server) = tokio::join!(connect, listener.accept());
    drop(listener);
    #[cfg(unix)]
    std::fs::remove_dir(path.parent().unwrap()).unwrap();
    (client.unwrap(), server.unwrap())
}

async fn request(client: &mut Stream) -> Response {
    let request = serde_json::json!({
        "request": "subscription_route",
        "pid": 0,
        "id": "active",
        "targets": ["192.0.2.1:443"]
    });
    codec::write(client, &request).await.unwrap();
    codec::read(client).await.unwrap()
}

#[tokio::test]
async fn routes_are_denied_by_default_and_the_channel_closes() {
    let (mut client, server) = pair("deny").await;
    let (handler, _) = super::tests::handler();
    let serving = tokio::spawn(connection::serve(server, handler, CancellationToken::new()));
    assert!(request(&mut client).await.is_error());
    timeout(Duration::from_secs(2), serving)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn route_uses_peer_pid_and_lasts_until_the_first_stop_condition() {
    for stop in ["close", "cancel", "byte", "timeout"] {
        let (mut client, server) = pair(stop).await;
        let cancel = CancellationToken::new();
        let released = CancellationToken::new();
        let handler = Arc::new(Routes {
            released: released.clone(),
        });
        let serving = tokio::spawn(connection::serve(server, handler, cancel.clone()));
        assert_eq!(request(&mut client).await, Response::Ok);
        assert!(!released.is_cancelled());
        match stop {
            "close" => drop(client),
            "cancel" => cancel.cancel(),
            "byte" => client.write_all(&[0]).await.unwrap(),
            "timeout" => {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(65)).await;
            }
            _ => unreachable!(),
        }
        timeout(Duration::from_secs(2), serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(released.is_cancelled());
    }
}
