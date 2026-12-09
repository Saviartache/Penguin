//! Обработка начала потока TCP. [`FirstFlight`] разделяет записи TCP, понижает TTL
//! первого фрагмента по запросу либо разбивает ClientHello на несколько записей TLS.
//! Границы сегментов TCP определяет ОС. При недоступном TTL остаётся обычный разрез.
//!
//! Низкоуровневый [`write::send_first_flight`] также принимает ложную посылку
//! от протокола, способного её распознать. Для обычного TLS она недопустима:
//! малый TTL не гарантирует, что сервер её не получит.

mod flight;
pub mod plan;
#[cfg(test)]
mod recorder;
pub mod write;

pub use flight::FirstFlight;
pub use plan::{
    DEFAULT_TTL, Desync, DesyncConfig, FOOLING_PAUSE, Marker, Position, Step, Strategy,
};
