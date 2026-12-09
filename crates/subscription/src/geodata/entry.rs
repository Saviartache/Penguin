//! Условия для одной выбранной категории без разбора чужих категорий.

use std::net::{Ipv4Addr, Ipv6Addr};

use penguin_config::schema::rule::{Condition, Leaf};

use super::{Fields, GeoError};

pub(super) fn sites(group: &[u8], remaining: &mut usize) -> Result<Condition, GeoError> {
    let mut records: [Vec<String>; 4] = Default::default();
    visit(group, remaining, false, |data| {
        let (kind, value) = domain(data)?;
        records[kind].push(value.to_owned());
        Ok(())
    })?;
    let [keywords, regexes, suffixes, domains] = records;
    let mut any = Vec::new();
    for (values, leaf) in [
        (keywords, Leaf::DomainKeyword as fn(Vec<String>) -> Leaf),
        (regexes, Leaf::DomainRegex),
        (suffixes, Leaf::DomainSuffix),
        (domains, Leaf::Domain),
    ] {
        if !values.is_empty() {
            any.push(Condition::Leaf(leaf(values)));
        }
    }
    if any.len() == 1 {
        return Ok(any.remove(0));
    }
    Ok(Condition::Any { any })
}

pub(super) fn ips(group: &[u8], remaining: &mut usize) -> Result<Condition, GeoError> {
    let mut networks = Vec::new();
    visit(group, remaining, true, |data| {
        networks.push(cidr(data)?);
        Ok(())
    })?;
    Ok(Condition::Leaf(Leaf::DestIp(networks)))
}

fn visit(
    group: &[u8],
    remaining: &mut usize,
    ip: bool,
    mut add: impl FnMut(&[u8]) -> Result<(), GeoError>,
) -> Result<(), GeoError> {
    let initial = *remaining;
    let mut fields = Fields(group);
    let mut code = false;
    while let Some((id, v)) = fields.next()? {
        match id {
            1 if code => return Err(GeoError::Invalid),
            1 => code = true,
            2 => {
                *remaining = remaining.checked_sub(1).ok_or(GeoError::Limit)?;
                add(v.bytes()?)?;
            }
            // Схема условий подписки не допускает отрицания. Не расширяем совпадение.
            3 if ip && v.number()? != 0 => return Err(GeoError::Invalid),
            _ => {}
        }
    }
    if *remaining == initial {
        return Err(GeoError::Missing);
    }
    Ok(())
}

fn domain(data: &[u8]) -> Result<(usize, &str), GeoError> {
    let mut fields = Fields(data);
    let mut kind = 0;
    let mut value = None;
    while let Some((id, v)) = fields.next()? {
        match id {
            1 => kind = v.number()?,
            2 => value = Some(v.text(1024)?),
            _ => {}
        }
    }
    let value = value.ok_or(GeoError::Invalid)?;
    if kind > 3 || (kind >= 2 && value.trim_matches('.').is_empty()) {
        return Err(GeoError::Invalid);
    }
    Ok((kind as usize, value))
}

fn cidr(data: &[u8]) -> Result<String, GeoError> {
    let mut fields = Fields(data);
    let mut ip = None;
    let mut prefix = 0;
    while let Some((id, v)) = fields.next()? {
        match id {
            1 => ip = Some(v.bytes()?),
            2 => prefix = v.number()?,
            _ => {}
        }
    }
    let ip = ip.ok_or(GeoError::Invalid)?;
    if let Ok(octets) = <[u8; 4]>::try_from(ip)
        && prefix <= 32
    {
        return Ok(format!("{}/{prefix}", Ipv4Addr::from(octets)));
    }
    if let Ok(octets) = <[u8; 16]>::try_from(ip)
        && prefix <= 128
    {
        return Ok(format!("{}/{prefix}", Ipv6Addr::from(octets)));
    }
    Err(GeoError::Invalid)
}
