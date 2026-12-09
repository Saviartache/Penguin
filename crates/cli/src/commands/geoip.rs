//! Страна серверов по базе GeoIP: имя → адрес → код страны.
//!
//! Окно рисует по коду флаг и спрашивает об этом себя же (`AGENTS.md` §1.7):
//! база качается с GitHub, а имя сервера резолвится системным резолвером.
//! База лежит в каталоге пользователя: в общий каталог службы окну не писать.

use std::collections::BTreeMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result};
use penguin_config::Paths;
use penguin_core::address::SocketAddress;
use penguin_match::address::GeoIpDatabase;

use crate::output::{Format, emit, table};

/// Выполняет команду: печатает страну каждого сервера, который удалось найти.
pub fn run(servers: &[String], paths: &Paths, format: Format) -> Result<()> {
    let path = paths.geoip_file();
    ensure_database(&path)?;
    let database = GeoIpDatabase::open(&path).map_err(anyhow::Error::msg)?;

    let countries = locate(&database, servers);
    emit(format, &countries, render);
    Ok(())
}

/// Качает базу, если её нет или она устарела; устаревшая годится, пока сеть недоступна.
fn ensure_database(path: &Path) -> Result<()> {
    if !penguin_update::geoip::is_stale(path, SystemTime::now()) {
        return Ok(());
    }
    let update = penguin_update::geoip::download()
        .context("загрузка GeoIP")
        .and_then(|bytes| {
            penguin_config::write_private(path, &bytes).context("сохранение GeoIP")?;
            tracing::info!(bytes = bytes.len(), "пользовательская база GeoIP обновлена");
            Ok(())
        });
    if update.is_err() && path.is_file() {
        tracing::warn!("не удалось обновить GeoIP, используется прежняя база");
        return Ok(());
    }
    update
}

const MAX_WORKERS: usize = 8;

/// Размер пула ограничен даже для большой подписки.
fn locate(database: &GeoIpDatabase, servers: &[String]) -> BTreeMap<String, String> {
    lookup(servers, |server| database.country_of(address_of(server)?))
}

fn lookup(
    servers: &[String],
    resolve: impl Fn(&str) -> Option<String> + Sync,
) -> BTreeMap<String, String> {
    let mut unique: Vec<_> = servers.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    let workers = unique.len().min(MAX_WORKERS);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let batch = || {
        let mut results = Vec::new();
        loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(&server) = unique.get(i) else {
                return results;
            };
            if let Some(country) = resolve(server) {
                results.push((server.to_owned(), country));
            }
        }
    };
    tracing::debug!(workers, count = unique.len(), "определение стран серверов");
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 1..workers {
            match std::thread::Builder::new().spawn_scoped(scope, batch) {
                Ok(handle) => handles.push(handle),
                Err(_) => {
                    tracing::warn!("не удалось создать дополнительный поток GeoIP");
                    break;
                }
            }
        }
        let mut results = BTreeMap::from_iter(batch());
        for handle in handles {
            match handle.join() {
                Ok(rows) => results.extend(rows),
                Err(_) => tracing::error!("прерван поток GeoIP"),
            }
        }
        results
    })
}

/// Первый адрес сервера `хост:порт`; адрес без порта тоже годится.
fn address_of(server: &str) -> Option<IpAddr> {
    let address = SocketAddress::parse_or_port(server, 443).ok()?;
    if let Some(ip) = address.host.as_ip() {
        return Some(ip);
    }
    let host = address.host.as_domain()?;
    (host, address.port)
        .to_socket_addrs()
        .ok()?
        .next()
        .map(|socket| socket.ip())
}

fn render(countries: &BTreeMap<String, String>) -> String {
    let rows: Vec<Vec<String>> = countries
        .iter()
        .map(|(server, country)| vec![server.clone(), country.clone()])
        .collect();
    table(&["СЕРВЕР", "СТРАНА"], &rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_literal_needs_no_resolver() {
        assert_eq!(
            address_of("203.0.113.5:51820"),
            Some("203.0.113.5".parse().expect("адрес"))
        );
        assert_eq!(
            address_of("[2001:db8::1]:443"),
            Some("2001:db8::1".parse().expect("адрес"))
        );
        assert_eq!(
            address_of("203.0.113.5"),
            Some("203.0.113.5".parse().expect("адрес"))
        );
    }

    #[test]
    fn garbage_is_not_located() {
        assert_eq!(address_of(""), None);
        assert_eq!(address_of("host:notaport"), None);
    }

    #[test]
    fn duplicate_servers_are_resolved_once_across_a_bounded_pool() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let inputs: Vec<_> = (0..4096).map(|i| (i % 32).to_string()).collect();
        let result = lookup(&inputs, |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Some("US".to_owned())
        });
        assert_eq!(result.len(), 32);
        assert_eq!(calls.load(Ordering::Relaxed), 32);
        assert!(lookup(&[], |_| panic!("empty")).is_empty());
    }
}
