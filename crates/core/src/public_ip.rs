//! Единая проверка внешних адресов HTTPS-подписки в клиенте и службе.

use std::net::IpAddr;

/// Публичный unicast без локальных, служебных и документационных сетей.
pub fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a >= 224
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (198, 18..=19, _) | (192, 0, 0) | (192, 88, 99)
                ))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            // Только глобальный unicast, кроме специальных сетей и 6to4.
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}
