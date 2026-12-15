//! Общий маршрут IPv4 из основной таблицы ядра.

use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;

use nix::net::if_::{InterfaceFlags, if_nametoindex};

use super::{DefaultRoute, PlatformResult};

pub(crate) fn lookup(tunnel_index: u32) -> PlatformResult<Option<DefaultRoute>> {
    let active = InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING;
    let addresses: Vec<_> = nix::ifaddrs::getifaddrs()
        .map_err(std::io::Error::from)?
        .filter(|entry| entry.flags.contains(active))
        .filter_map(|entry| {
            let ip = entry.address?.as_sockaddr_in()?.ip();
            (!ip.is_unspecified() && !ip.is_loopback()).then_some((entry.interface_name, ip))
        })
        .collect();
    let table = BufReader::new(std::fs::File::open("/proc/net/route")?);
    select(table, tunnel_index, |name| {
        let (_, ip) = addresses.iter().find(|(device, _)| device == name)?;
        Some((if_nametoindex(name).ok()?, *ip))
    })
}

fn select(
    mut table: impl BufRead,
    tunnel_index: u32,
    interface: impl Fn(&str) -> Option<(u32, Ipv4Addr)>,
) -> PlatformResult<Option<DefaultRoute>> {
    let mut best: Option<DefaultRoute> = None;
    let mut line = String::new();
    while table.read_line(&mut line)? != 0 {
        if let Some((device, gateway, metric)) = default_row(&line)
            && best.as_ref().is_none_or(|old| metric < old.metric)
            && let Some((interface_index, address)) = interface(device)
            && interface_index != tunnel_index
        {
            best = Some(DefaultRoute {
                interface_index,
                address: address.into(),
                gateway: gateway.unwrap_or(address).into(),
                metric,
            });
        }
        line.clear();
    }
    Ok(best)
}

fn default_row(line: &str) -> Option<(&str, Option<Ipv4Addr>, u32)> {
    let mut fields = line.split_ascii_whitespace();
    let device = fields.next()?;
    if fields.next()? != "00000000" {
        return None;
    }
    let gateway = u32::from_str_radix(fields.next()?, 16).ok()?;
    let flags = u16::from_str_radix(fields.next()?, 16).ok()?;
    let metric = fields.nth(2)?.parse().ok()?;
    if fields.next()? != "00000000" || flags & (libc::RTF_UP | libc::RTF_REJECT) != libc::RTF_UP {
        return None;
    }
    // Ядро печатает сетевые байты IPv4 как машинное целое.
    let gateway = (gateway != 0).then(|| Ipv4Addr::from(gateway.to_ne_bytes()));
    Some((device, gateway, metric))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_a_live_default_and_ignores_host_routes_and_both_halves() {
        let table = b"Iface Destination Gateway Flags RefCnt Use Metric Mask
            tun0 00000000 00000000 0001 0 0   0 00000080
            tun0 00000080 00000000 0001 0 0   0 00000080
            tun0 00000000 00000000 0001 0 0   0 00000000
            eth0 010200C0 0101A8C0 0007 0 0   1 FFFFFFFF
            eth0 00000000 0101A8C0 0003 0 0 200 00000000
            wlan0 00000000 0102A8C0 0003 0 0 100 00000000
            eth0 00000000 0101A8C0 0201 0 0   1 00000000
            off0 00000000 0101A8C0 0003 0 0   1 00000000";
        let route = select(&table[..], 5, |name| {
            let index = match name {
                "tun0" => 5,
                "eth0" => 6,
                "wlan0" => 7,
                _ => return None,
            };
            Some((index, Ipv4Addr::new(192, 168, 2, 10)))
        })
        .unwrap()
        .unwrap();
        assert_eq!(route.interface_index, 7);
        assert_eq!(route.metric, 100);
        assert_eq!(route.gateway, Ipv4Addr::from(0x0102_A8C0_u32.to_ne_bytes()));
        assert!(select(&table[..], 5, |_| None).unwrap().is_none());
    }
}
