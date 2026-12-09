//! Импорт управляемых профилей из ответов HTTPS-подписки.

mod link;
mod mihomo;
mod node;
mod parse;
mod xray;

pub(crate) use parse::hash;
pub use parse::{FeedError, MAX_BODY_BYTES, parse, parse_with_format, source_id};

#[cfg(test)]
mod tests;
