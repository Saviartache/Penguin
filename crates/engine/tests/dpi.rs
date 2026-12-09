//! Настройки применяются до первой записи на новом сокете, включая уже поднятый профиль.

use std::time::Duration;

use penguin_config::RootConfig;
use penguin_config::schema::outbound::RawOutbound;
use penguin_config::schema::profile::Profile;
use penguin_core::address::SocketAddress;
use penguin_core::dpi::DpiStrategy;
use penguin_core::id::OutboundId;
use penguin_engine::Engine;
use penguin_proto::outbound::Outbound;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: api.example.org\r\n\r\n";

fn direct() -> Profile {
    Profile::new("local", "Без VPN", RawOutbound::new("direct", json!({})))
}

#[cfg(test)]
async fn transfer(outbound: &dyn Outbound, first: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("слушатель");
        let target = SocketAddress::from(listener.local_addr().expect("адрес"));
        let mut io = outbound.connect_tcp(&target).await.expect("открыт сокет");
        let (mut peer, _) = listener.accept().await.expect("соединение");
        let n = io.write(REQUEST).await.expect("первая запись");
        assert_eq!(n, first);
        io.write_all(&REQUEST[n..]).await.expect("остаток");
        io.shutdown().await.expect("закрытие");
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.expect("чтение");
        assert_eq!(received, REQUEST);
    })
    .await
    .expect("обмен завершён");
}

#[cfg(feature = "trojan")]
#[tokio::test]
async fn outer_tls_is_split_only_when_allowed_and_a_failed_vpn_stays_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("слушатель");
    let params = json!({
        "server": listener.local_addr().expect("адрес").to_string(),
        "password": "test", "tls": {"sni": "vpn.example.org"}
    });
    let profile = Profile::new("vpn", "VPN", RawOutbound::new("trojan", params));
    let mut config = RootConfig::default();
    config.profiles.push(profile.clone());
    config.network.dpi.enabled = true;
    config.network.dpi.strategy = DpiStrategy::TlsRecord;
    config.network.dpi.split_pos = vec!["host+4".into()];
    let engine = Engine::new(config.clone()).expect("движок");
    let pool = engine.outbounds();
    for direct_only in [false, true, false] {
        config.network.dpi.direct_only = direct_only;
        engine.reload(config.clone()).expect("смена настройки");
        let observe = async {
            let (mut peer, _) = listener.accept().await.expect("соединение");
            let mut header = [0; 5];
            peer.read_exact(&mut header).await.expect("заголовок");
            assert_eq!(header[0], 22);
            let mut body = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            peer.read_exact(&mut body).await.expect("запись TLS");
            if direct_only {
                assert!(body.windows(15).any(|s| s == b"vpn.example.org"));
            } else {
                assert!(body.ends_with(b"vpn."));
            }
            // Закрываем сокет до ServerHello, чтобы проверить отказ без Direct.
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(pool.get_or_connect(&profile), observe)
        })
        .await
        .expect("срок рукопожатия");
        assert!(result.is_err());
        assert!(pool.get(&OutboundId::new("vpn")).is_none());
    }
}

#[tokio::test]
async fn reload_affects_new_sockets_only_after_publication() {
    let mut config = RootConfig::default();
    config.profiles.push(direct());
    let engine = Engine::new(config.clone()).expect("движок");
    let pool = engine.outbounds();
    assert!(!pool.protocols().contains(&"dpi"));
    let local = pool.get_or_connect(&direct()).await.expect("прямой выход");
    assert_eq!(local.id(), OutboundId::new("local"));
    config.network.dpi.enabled = true;
    config.network.dpi.split_pos = vec!["1".into()];
    let prepared = engine.prepare_reload(config.clone()).expect("план");
    transfer(&*local, REQUEST.len()).await;
    prepared.apply();
    transfer(&*local, 1).await;
    // Служебные сокеты и исключения VPN используют обычный прямой выход.
    transfer(&*pool.direct(), REQUEST.len()).await;
    config.network.dpi.delay_ms = 101;
    assert!(engine.reload(config.clone()).is_err());
    transfer(&*local, 1).await;
    config.network.dpi.delay_ms = 0;
    config.network.dpi.strategy = DpiStrategy::TlsRecord;
    engine.reload(config.clone()).expect("записи TLS");
    transfer(&*local, REQUEST.len()).await;
    config.network.dpi.strategy = DpiStrategy::Multisplit;
    config.network.dpi.enabled = false;
    engine.reload(config).expect("отключение");
    transfer(&*local, REQUEST.len()).await;
    pool.close_all().await;
    assert!(pool.get(&local.id()).is_none());
    assert!(pool.get(&OutboundId::direct()).is_some());
}

#[tokio::test]
async fn a_subscription_or_server_cannot_silently_become_a_direct_exit() {
    let engine = Engine::new(RootConfig::default()).expect("движок");
    let pool = engine.outbounds();
    let mut profile = direct();
    profile.subscription = Some("untrusted".into());
    assert!(pool.get_or_connect(&profile).await.is_err());
    profile.subscription = None;
    profile.outbound.params = json!({"server": "vpn.example.org:443"});
    assert!(pool.validate(&profile).is_err());
    assert!(pool.get_or_connect(&profile).await.is_err());
    profile.outbound = RawOutbound::new("unknown", json!({}));
    assert!(pool.get_or_connect(&profile).await.is_err());
    assert!(pool.get(&OutboundId::new("local")).is_none());
    pool.get_or_connect(&direct()).await.expect("в пуле Direct");
    assert!(pool.get_or_connect(&profile).await.is_err());
    profile.outbound = RawOutbound::new("wireguard", json!({}));
    assert!(pool.get_or_connect(&profile).await.is_err());
    profile = direct();
    profile.subscription = Some("untrusted".into());
    assert!(pool.get_or_connect(&profile).await.is_err());
}
