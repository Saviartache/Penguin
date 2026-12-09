//! Каталог протоколов: описание формы и куда в JSON настроек ложится набранное.
//!
//! Схему параметров знает и проверяет сам протокол, но `protocols/*` подключает
//! только `engine` (AGENTS §1), поэтому окно ловит лишь видимое без сети.
//!
//! Новый протокол: файл рядом со своим [`ProtocolSpec`] и строка в разделе
//! [`catalog::GROUPS`].

pub mod anytls;
pub mod carrier;
pub mod catalog;
pub mod direct;
pub mod hysteria2;
pub mod i2p;
pub mod juicity;
pub mod masque;
pub mod masque_ip;
pub mod naive;
pub mod pingwin;
pub mod shadowsocks;
pub mod socks5;
pub mod spec;
#[cfg(test)]
mod testing;
pub mod trojan;
pub mod trusttunnel;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod wireguard;

#[cfg(test)]
pub use catalog::ALL;
pub use catalog::{DEFAULT, GROUPS, Group, by_id, by_scheme};
pub use spec::{FieldSpec, ProtocolSpec};
