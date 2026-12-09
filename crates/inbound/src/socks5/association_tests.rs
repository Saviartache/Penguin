use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use penguin_proto::datagram::ProxyDatagram;
use penguin_proto::stream::ProxyStream;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc};

use super::*;

#[derive(Default)]
struct Routes {
    opened: AtomicUsize,
    closed: Arc<AtomicUsize>,
    blocked: Notify,
    pending: Notify,
}

struct Echo {
    destination: SocketAddress,
    tx: mpsc::Sender<Bytes>,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    closed: Arc<AtomicUsize>,
}

#[async_trait]
impl InboundHandler for Routes {
    async fn open_tcp(&self, _: &InboundRequest) -> Result<Box<dyn ProxyStream>, ProtocolError> {
        unreachable!()
    }

    async fn open_udp(
        &self,
        request: &InboundRequest,
    ) -> Result<Box<dyn ProxyDatagram>, ProtocolError> {
        assert_eq!(request.network, Network::Udp);
        if request.target.port == 25 {
            self.blocked.notify_one();
            return Err(ProtocolError::Unreachable("blocked".into()));
        }
        if request.target.port == 9 {
            self.pending.notify_one();
            return std::future::pending().await;
        }
        self.opened.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(2);
        Ok(Box::new(Echo {
            destination: request.target.clone(),
            tx,
            rx: Mutex::new(rx),
            closed: Arc::clone(&self.closed),
        }))
    }
}

#[async_trait]
impl ProxyDatagram for Echo {
    async fn send_to(&self, payload: Bytes, _: &SocketAddress) -> Result<(), ProtocolError> {
        self.tx.send(payload).await.unwrap();
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Bytes, SocketAddress), ProtocolError> {
        let payload = self.rx.lock().await.recv().await.unwrap();
        Ok((payload, self.destination.clone()))
    }

    async fn close(&self) -> Result<(), ProtocolError> {
        self.closed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn association_routes_each_target_and_closes_all_channels() {
    tokio::time::timeout(Duration::from_secs(3), exercise_association(false))
        .await
        .expect("ассоциация зависла");
}

#[tokio::test]
async fn cancellation_interrupts_route_open_and_closes_established_channels() {
    tokio::time::timeout(Duration::from_secs(3), exercise_association(true))
        .await
        .expect("остановка ждала открытия канала");
}

async fn exercise_association(cancel_pending: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut control = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, source) = listener.accept().await.unwrap();
    let routes = Arc::new(Routes::default());
    let cancel = CancellationToken::new();
    let task = tokio::spawn(associate(server, source, routes.clone(), cancel.clone()));
    let mut header = [0; 3];
    control.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [5, 0, 0]);
    let relay = address::read(&mut control)
        .await
        .unwrap()
        .as_socket_addr()
        .unwrap();
    let app = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    app.connect(relay).await.unwrap();
    let mut response = [0; 128];
    for destination in [
        "example.org:443",
        "192.0.2.1:53",
        "blocked.test:25",
        "example.org:443",
    ] {
        let target: SocketAddress = destination.parse().unwrap();
        app.send(&udp::encode(&target, destination.as_bytes()))
            .await
            .unwrap();
        if target.port == 25 {
            routes.blocked.notified().await;
            continue;
        }
        let len = app.recv(&mut response).await.unwrap();
        let reply = udp::decode(&response[..len]).unwrap();
        assert_eq!(reply.target, target);
        assert_eq!(reply.payload, destination.as_bytes());
    }
    assert_eq!(routes.opened.load(Ordering::SeqCst), 2);
    if cancel_pending {
        let target = SocketAddress::domain("pending.example", 9);
        app.send(&udp::encode(&target, b"wait")).await.unwrap();
        routes.pending.notified().await;
        cancel.cancel();
    } else {
        drop(control);
    }
    task.await.unwrap().unwrap();
    assert_eq!(routes.closed.load(Ordering::SeqCst), 2);
}
