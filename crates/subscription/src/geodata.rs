//! Выборка именованных списков из GeoSiteList и GeoIPList Xray.
//! Схема: `XTLS/Xray-core/common/geodata/geodat.proto`.

use std::collections::BTreeMap;

use penguin_config::schema::rule::Condition;

mod entry;
mod wire;

use wire::Fields;

#[cfg(test)]
mod tests;

/// Предел загрузки и разбора одного файла.
pub const MAX_DAT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SETS: usize = 128;
const MAX_RECORDS: usize = 100_000;

/// Ошибки разбора геоданных без фрагментов ответа поставщика.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GeoError {
    /// Повреждённое сообщение или неподдерживаемый тип.
    #[error("неверный формат базы GeoIP или GeoSite")]
    Invalid,
    /// В файле нет хотя бы одного из нужных списков.
    #[error("в базе GeoIP или GeoSite нет нужной категории")]
    Missing,
    /// Превышены ограничения объёма или числа элементов.
    #[error("превышен лимит размера базы или числа записей GeoIP или GeoSite")]
    Limit,
}

/// Переводит один список GeoSite в обычное доменное условие Penguin.
pub fn sites(bytes: &[u8], tag: &str) -> Result<Condition, GeoError> {
    site_sets(bytes, &[tag])?
        .remove(tag)
        .ok_or(GeoError::Missing)
}

/// Переводит один список GeoIP в обычное условие по IP-адресу.
pub fn ips(bytes: &[u8], tag: &str) -> Result<Condition, GeoError> {
    ip_sets(bytes, &[tag])?.remove(tag).ok_or(GeoError::Missing)
}

/// Извлекает выбранные категории GeoSite за один проход. Ключи сохраняют регистр запроса.
pub fn site_sets(bytes: &[u8], tags: &[&str]) -> Result<BTreeMap<String, Condition>, GeoError> {
    select(bytes, tags, entry::sites)
}

/// Извлекает выбранные категории GeoIP за один проход. Ключи сохраняют регистр запроса.
pub fn ip_sets(bytes: &[u8], tags: &[&str]) -> Result<BTreeMap<String, Condition>, GeoError> {
    select(bytes, tags, entry::ips)
}

fn select(
    bytes: &[u8],
    tags: &[&str],
    parse: fn(&[u8], &mut usize) -> Result<Condition, GeoError>,
) -> Result<BTreeMap<String, Condition>, GeoError> {
    if bytes.len() > MAX_DAT_BYTES || tags.len() > MAX_SETS {
        return Err(GeoError::Limit);
    }
    let mut wanted = BTreeMap::new();
    for &tag in tags {
        if tag.is_empty() || tag.len() > 128 || !tag.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(GeoError::Invalid);
        }
        if let Some(previous) = wanted.insert(tag.to_ascii_uppercase(), tag)
            && previous != tag
        {
            return Err(GeoError::Invalid);
        }
    }
    let mut found = BTreeMap::new();
    let mut remaining = MAX_RECORDS;
    let mut file = Fields(bytes);
    while let Some((id, value)) = file.next()? {
        if id != 1 {
            continue;
        }
        let group = value.bytes()?;
        let code = code(group)?;
        let Some(&tag) = wanted.get(&code.to_ascii_uppercase()) else {
            continue;
        };
        if found.contains_key(tag) {
            return Err(GeoError::Invalid);
        }
        found.insert(tag.to_owned(), parse(group, &mut remaining)?);
    }
    if found.len() != wanted.len() {
        return Err(GeoError::Missing);
    }
    Ok(found)
}

fn code(group: &[u8]) -> Result<&str, GeoError> {
    let mut fields = Fields(group);
    while let Some((id, value)) = fields.next()? {
        if id == 1 {
            return value.text(128);
        }
    }
    Err(GeoError::Invalid)
}
