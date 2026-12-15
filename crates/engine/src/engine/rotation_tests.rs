//! Настоящие соединения VLESS на петле, без системного адаптера и внешней сети.

use std::time::Duration;

use penguin_config::schema::outbound::RawOutbound;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::*;

fn managed(server: &TcpListener, uuid: &str) -> Profile {
    let params = json!({
        "server": server.local_addr().expect("адрес сервера").to_string(),
        "security": "none",
        "uuid": uuid,
    });
    let mut profile = Profile::new("de", "DE", RawOutbound::new("vless", params));
    profile.subscription = Some("https-test".into());
    profile
}

async fn request(server: &TcpListener, uuid: &str) -> TcpStream {
    let (mut socket, _) = server.accept().await.expect("запрос VLESS");
    let mut request = [0; 512];
    let mut len = 0;
    while !request[..len].ends_with(b"\r\n\r\n") {
        let n = socket.read(&mut request[len..]).await.expect("заголовок");
        assert!(n > 0);
        len += n;
    }
    let expected = uuid.parse::<penguin_core::uuid::Uuid>().expect("UUID");
    assert_eq!(&request[1..17], expected.as_bytes());
    socket
}

async fn answer(server: &TcpListener, uuid: &str, accept: bool) {
    let mut socket = request(server, uuid).await;
    if accept {
        socket
            .write_all(b"\0\0HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .expect("ответ через VLESS");
    }
}

// Виртуальные часы ускоряют паузы, но TCP на петле работает в реальном времени.
async fn unanswered_probe(server: &TcpListener, uuid: &str, delay: Duration) -> TcpStream {
    tokio::time::sleep(delay).await;
    tokio::time::resume();
    let socket = timeout(Duration::from_secs(2), request(server, uuid))
        .await
        .expect("проверка должна дойти до сервера");
    tokio::time::pause();
    socket
}

#[tokio::test]
async fn silent_manual_tunnel_recovers_without_reload_or_new_connections() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uuid = "11111111-1111-4111-8111-111111111111";
    let mut profile = managed(&server, uuid);
    profile.subscription = None;
    let engine = Engine::new(RootConfig {
        profiles: vec![profile.clone()],
        ..Default::default()
    })
    .unwrap();
    engine.connect(None).await.unwrap();
    let _verify = server.accept().await.unwrap();
    let id = OutboundId::from(profile.id.clone());
    let first = engine.outbounds.get(&id).unwrap();
    assert!(first.is_alive());
    let mut events = engine.events.subscribe();

    tokio::time::pause();
    let _primary = unanswered_probe(&server, uuid, Duration::from_secs(30)).await;
    let _secondary = unanswered_probe(&server, uuid, Duration::from_secs(18)).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    tokio::time::resume();
    timeout(Duration::from_secs(2), async {
        let _verify = server.accept().await.unwrap();
        answer(&server, uuid, true).await;
        while !matches!(events.recv().await.unwrap(), Event::ProfileChanged { .. }) {}
        assert!(!engine.outbounds.is_current(&first));
        let (measured, ()) = tokio::join!(engine.tunnel_rtt(), answer(&server, uuid, true));
        assert_eq!(measured.unwrap().0, profile.id);
    })
    .await
    .expect("тоннель должен восстановиться без участия окна");
    assert_eq!(engine.state().profile(), Some(&profile.id));
    engine.disconnect().await.unwrap();
}

#[tokio::test]
async fn committed_rotation_reaches_the_live_tunnel_without_a_second_connect() {
    let original = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let replacement = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old = managed(&original, "11111111-1111-4111-8111-111111111111");
    let mut config = RootConfig {
        profiles: vec![old.clone()],
        ..Default::default()
    };
    config.set_subscription("https-test".into(), Default::default());
    let engine = Engine::new(config.clone()).unwrap();
    let first = engine.outbounds.get_or_connect(&old).await.unwrap();
    engine.state.connected(old.id.clone());
    engine.release_probe(&old.id).await;
    let cancel = CancellationToken::new();
    engine.watch_session(&old, &Arc::default(), cancel.clone());

    let uuid = "22222222-2222-4222-8222-222222222222";
    let new = managed(&replacement, uuid);
    config.merge_subscription(vec![new], false);
    let pending = engine.prepare_reload(config).unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &engine.outbounds.get(&first.id()).unwrap()
    ));
    let mut events = engine.events.subscribe();
    pending.apply();
    timeout(Duration::from_secs(2), async {
        let _verify = replacement.accept().await.unwrap();
        answer(&replacement, uuid, true).await;
        while !matches!(events.recv().await.unwrap(), Event::ProfileChanged { .. }) {}
        let current = engine.outbounds.get(&first.id()).unwrap();
        assert!(!Arc::ptr_eq(&first, &current));
        let target = "example.test:80".parse().unwrap();
        let _stream = current.connect_tcp(&target).await.unwrap();
        let (mut socket, _) = replacement.accept().await.unwrap();
        let mut header = [0; 17];
        socket.read_exact(&mut header).await.unwrap();
        let expected = uuid.parse::<penguin_core::uuid::Uuid>().unwrap();
        assert_eq!(&header[1..], expected.as_bytes());
    })
    .await
    .expect("новые подключения должны идти на обновлённый сервер");
    assert!(engine.state().is_active());
    cancel.cancel();
    engine.outbounds.close_all().await;
}

#[tokio::test]
async fn a_tcp_handshake_without_a_vless_response_keeps_the_working_profile() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let engine = Engine::new(Default::default()).unwrap();
    let old = managed(&server, "11111111-1111-4111-8111-111111111111");
    let first = engine.outbounds.get_or_connect(&old).await.unwrap();
    let _original = server.accept().await.unwrap();
    let uuid = "22222222-2222-4222-8222-222222222222";
    let next = managed(&server, uuid);
    let reject = async {
        let _verify = server.accept().await.unwrap();
        answer(&server, uuid, false).await;
        answer(&server, uuid, false).await;
    };
    timeout(Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(engine.outbounds.replace_managed(&next, false), reject);
        assert!(result.is_err());
    })
    .await
    .unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &engine.outbounds.get(&first.id()).unwrap()
    ));
    engine.outbounds.close_all().await;
}

#[tokio::test]
async fn stalled_tunnel_recovers_even_when_refresh_returns_the_same_uuid() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uuid = "11111111-1111-4111-8111-111111111111";
    let profile = managed(&server, uuid);
    let mut config = RootConfig {
        profiles: vec![profile.clone()],
        ..Default::default()
    };
    config.set_subscription("https-test".into(), Default::default());
    let engine = Engine::new(config.clone()).unwrap();
    let first = engine.outbounds.get_or_connect(&profile).await.unwrap();
    let _verify = server.accept().await.unwrap();
    let cancel = CancellationToken::new();
    let recovery = Arc::default();
    let mut events = engine.events.subscribe();
    tokio::time::pause();
    engine.watch_session(&profile, &recovery, cancel.clone());
    timeout(Duration::from_secs(60), async {
        let _primary = unanswered_probe(&server, uuid, Duration::from_secs(30)).await;
        // 8 секунд на ответ и 10 секунд до повторной проверки.
        let _secondary = unanswered_probe(&server, uuid, Duration::from_secs(18)).await;
        while !matches!(
            events.recv().await.unwrap(),
            Event::SubscriptionStalled { .. }
        ) {}
    })
    .await
    .expect("две проверки остались без ответа");
    tokio::time::resume();
    assert!(recovery.stalled());
    config
        .subscriptions
        .get_mut("https-test")
        .unwrap()
        .updated_at = 42;
    engine.reload(config).unwrap();
    timeout(Duration::from_secs(2), async {
        let _verify = server.accept().await.unwrap();
        answer(&server, uuid, true).await;
        while !matches!(events.recv().await.unwrap(), Event::ProfileChanged { .. }) {}
    })
    .await
    .expect("после обновления должен ответить новый экземпляр направления");
    assert!(!recovery.stalled());
    assert!(!Arc::ptr_eq(
        &first,
        &engine.outbounds.get(&first.id()).unwrap()
    ));
    cancel.cancel();
    engine.outbounds.close_all().await;
}
