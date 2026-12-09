//! Формат ответа, пределы и привязка одинаковых имён к одной подписке.

use std::collections::HashMap;

use penguin_config::schema::profile::Profile;
use penguin_core::base64;
use sha2::{Digest, Sha256};

use super::node::Node;
use super::{link, mihomo, xray};

/// Предел сетевого ответа до разбора и декодирования base64.
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROFILES: usize = 512;

/// Ошибки ответа не содержат исходных данных подписки.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FeedError {
    /// Превышен размер тела, поля или списка.
    #[error("превышен лимит размера подписки или числа серверов")]
    Limit,
    /// Повреждён документ или один из поддерживаемых профилей.
    #[error("некорректные данные подписки VLESS Reality")]
    Invalid,
    /// Нет совместимых серверов.
    #[error("в подписке нет поддерживаемых серверов VLESS TCP Reality")]
    Unsupported,
}

/// Идентификатор источника без адреса и ключа доступа.
pub fn source_id(url: &str) -> String {
    format!("https-{:032x}", hash(url))
}

pub(crate) fn hash(text: &str) -> u128 {
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&Sha256::digest(text)[..16]);
    u128::from_be_bytes(bytes)
}

/// Разбирает JSON Xray, YAML Mihomo или список ссылок, в том числе в обёртке base64.
/// Пустой и повреждённый ответы не заменяют предыдущий набор серверов.
pub fn parse(body: &[u8], id: &str) -> Result<Vec<Profile>, FeedError> {
    parse_with_format(body, id).map(|(profiles, _)| profiles)
}

/// Возвращает также признак JSON после снятия возможной обёртки base64.
pub fn parse_with_format(body: &[u8], id: &str) -> Result<(Vec<Profile>, bool), FeedError> {
    if body.len() > MAX_BODY_BYTES || id.len() > 128 {
        return Err(FeedError::Limit);
    }
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(FeedError::Invalid);
    }
    let mut text = utf8(body)?;
    let decoded;
    if !text.starts_with(['[', '{']) && !text.contains(':') {
        let compact: String = text.split_ascii_whitespace().collect();
        decoded = base64::decode(&compact).map_err(|_| FeedError::Invalid)?;
        text = utf8(&decoded)?;
    }

    let mut feed = Feed {
        id,
        profiles: Vec::new(),
        counts: HashMap::new(),
    };
    let is_json = text.starts_with(['[', '{']);
    if is_json {
        xray::read(text, &mut feed)?;
    } else if mihomo::has_proxies(text) {
        mihomo::read(text, &mut feed)?;
    } else {
        link::read(text, &mut feed)?;
    }
    if feed.profiles.is_empty() {
        return Err(FeedError::Unsupported);
    }
    Ok((feed.profiles, is_json))
}

fn utf8(bytes: &[u8]) -> Result<&str, FeedError> {
    let text = std::str::from_utf8(bytes).map_err(|_| FeedError::Invalid)?;
    Ok(text.trim_start_matches('\u{feff}').trim())
}

pub(super) struct Feed<'a> {
    id: &'a str,
    profiles: Vec<Profile>,
    counts: HashMap<u128, usize>,
}

impl Feed<'_> {
    pub(super) fn push(&mut self, node: Node<'_>) -> Result<(), FeedError> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(FeedError::Limit);
        }
        let outbound = node.outbound()?;
        // Адрес и UUID могут смениться при ротации. Нумеруем только тёзок.
        let label = node.label.trim();
        if label.len() > 256 || label.chars().any(char::is_control) {
            return Err(FeedError::Invalid);
        }
        let (mut name, country) = split_flag(label);
        let key = hash(&format!(
            "{}:{name}",
            country.as_deref().unwrap_or_default()
        ));
        let index = self.counts.entry(key).or_default();
        *index += 1;
        if name.is_empty() {
            name = format!("VLESS {index}");
        }
        let id = format!("{}-{key:032x}-{index}", self.id);
        let mut profile = Profile::new(id, name, outbound);
        profile.subscription = Some(self.id.to_owned());
        profile.country = country;
        self.profiles.push(profile);
        Ok(())
    }
}

fn split_flag(label: &str) -> (String, Option<String>) {
    let mut chars = label.char_indices().peekable();
    while let Some((start, first)) = chars.next() {
        let Some(&(_, second)) = chars.peek() else {
            break;
        };
        let region = '🇦'..='🇿';
        if region.contains(&first) && region.contains(&second) {
            let code = [first, second]
                .map(|c| char::from(b'A' + (c as u32 - '🇦' as u32) as u8))
                .iter()
                .collect();
            let mut name = label.to_owned();
            name.replace_range(start..start + first.len_utf8() + second.len_utf8(), "");
            return (name.trim().to_owned(), Some(code));
        }
    }
    (label.to_owned(), None)
}
