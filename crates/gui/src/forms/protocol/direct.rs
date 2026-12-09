//! Прямое подключение без сервера. Обход DPI настраивается для всего клиента.

use super::ProtocolSpec;

/// Профиль без удалённого сервера и без параметров протокола.
pub static SPEC: ProtocolSpec = ProtocolSpec {
    id: "direct",
    label: "Direct",
    fields: &[],
    schemes: &[],
    from_link: None,
};
