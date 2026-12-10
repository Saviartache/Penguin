//! Только TCP-рукопожатие, без DNS, HTTP и данных пользователя.

use std::io::ErrorKind;
use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::Engine;

const TIMEOUT: Duration = Duration::from_secs(2);

impl Engine {
    /// Проверяет доступ в интернет вне тоннеля. Если прямой путь нельзя
    /// проверить, возвращает `None` вместо ложного сообщения об обрыве.
    pub async fn internet_reachable(&self) -> Option<bool> {
        check(|target| self.reachable(target)).await
    }

    async fn reachable(&self, target: SocketAddr) -> Option<bool> {
        // Пока ждём сервер, TUN ещё нет. При запуске без сети система
        // может не знать интерфейс до следующей попытки подключения.
        let require_interface =
            self.state.is_active() || (self.state.is_busy() && self.connecting.lock().is_none());
        let socket = self
            .dialer
            .probe_socket(target.is_ipv6(), require_interface)?;
        match tokio::time::timeout(TIMEOUT, socket.connect(target)).await {
            Ok(Ok(_)) => Some(true),
            Err(_) => Some(false),
            Ok(Err(err)) => classify(err.kind()),
        }
    }
}

fn classify(kind: ErrorKind) -> Option<bool> {
    match kind {
        ErrorKind::NetworkDown
        | ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable
        | ErrorKind::AddrNotAvailable
        | ErrorKind::TimedOut => Some(false),
        _ => None,
    }
}

async fn check<F: Future<Output = Option<bool>>>(probe: impl Fn(SocketAddr) -> F) -> Option<bool> {
    let first = probe(([1, 1, 1, 1], 443).into()).await;
    if first == Some(true) {
        return first;
    }
    // IPv6 может работать и при отсутствии IPv4. Отсутствие поддержки
    // IPv6 не отменяет результат двух независимых проверок IPv4.
    let v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    let (second, ipv6) = tokio::join!(probe(([8, 8, 8, 8], 443).into()), probe((v6, 443).into()));
    if second == Some(true) || ipv6 == Some(true) {
        Some(true)
    } else {
        first.and(second)
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::*;

    #[tokio::test]
    async fn early_connection_can_probe_without_a_route_but_tun_setup_cannot() {
        let engine = Engine::new(Default::default()).expect("движок");
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("порт");
        let target = peer.local_addr().expect("адрес");
        *engine.connecting.lock() = Some(tokio_util::sync::CancellationToken::new());
        engine.state.reconnecting("de".into(), 1, "сеть");
        assert_eq!(engine.reachable(target).await, Some(true));
        engine.connecting.lock().take();
        assert_eq!(engine.reachable(target).await, None);
        engine.state.connected("de".into());
        assert_eq!(engine.reachable(target).await, None);
    }

    #[tokio::test]
    async fn one_success_is_enough_and_local_errors_are_inconclusive() {
        for (answers, expected) in [
            ([Some(false), Some(true), None], Some(true)),
            ([Some(false), Some(false), Some(true)], Some(true)),
            ([Some(false), Some(false), None], Some(false)),
            ([Some(false), None, Some(false)], None),
            ([None, Some(false), Some(false)], None),
        ] {
            let result = check(|target| {
                let index = match target {
                    SocketAddr::V6(_) => 2,
                    SocketAddr::V4(v4) if v4.ip().octets()[0] == 1 => 0,
                    _ => 1,
                };
                ready(answers[index])
            })
            .await;
            assert_eq!(result, expected);
        }
        assert_eq!(classify(ErrorKind::NetworkUnreachable), Some(false));
        assert_eq!(classify(ErrorKind::PermissionDenied), None);
        assert_eq!(classify(ErrorKind::ConnectionRefused), None);
    }
}
