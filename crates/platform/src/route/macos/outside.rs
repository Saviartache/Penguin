//! Запрос общего маршрута IPv4 при работающем перехвате.

use std::net::{IpAddr, Ipv4Addr};
use std::ptr::null_mut;

use super::{DefaultRoute, PlatformError, PlatformResult, pfroute};

// RTM_GET может выбрать привязанный к интерфейсу маршрут самого Penguin даже
// при точном запросе /0. В снимке таблицы ищем только общий маршрут.
pub(crate) fn lookup(tunnel_index: u32) -> PlatformResult<Option<DefaultRoute>> {
    let size = dump(None)?;
    if size > 4 * 1024 * 1024 {
        return Err(PlatformError::Interface("таблица маршрутов велика".into()));
    }
    let mut buffer = vec![0; size];
    let used = dump(Some(&mut buffer))?;
    buffer.truncate(used);
    Ok(select(&buffer, tunnel_index))
}

#[allow(unsafe_code, reason = "снимок таблицы ядра через sysctl")]
fn dump(buffer: Option<&mut [u8]>) -> std::io::Result<usize> {
    let mut name = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_DUMP,
        0,
    ];
    let (ptr, mut size) = buffer.map_or((null_mut(), 0), |b| (b.as_mut_ptr().cast(), b.len()));
    // SAFETY: имя содержит шесть чисел, размер равен длине буфера. При
    // нулевом указателе ядро возвращает только требуемый размер.
    let result = unsafe { libc::sysctl(name.as_mut_ptr(), 6, ptr, &mut size, null_mut(), 0) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(size)
}

fn select(mut table: &[u8], tunnel_index: u32) -> Option<DefaultRoute> {
    while table.len() >= size_of::<libc::rt_msghdr>() {
        let size = usize::from(u16::from_ne_bytes([table[0], table[1]]));
        if size < size_of::<libc::rt_msghdr>() {
            return None;
        }
        let (row, rest) = table.split_at_checked(size)?;
        if let Some(route) = parse(row, tunnel_index) {
            return Some(route);
        }
        table = rest;
    }
    None
}

fn parse(reply: &[u8], tunnel_index: u32) -> Option<DefaultRoute> {
    let interface_index = pfroute::interface_index(reply);
    let offset = std::mem::offset_of!(libc::rt_msghdr, rtm_flags);
    let flags = i32::from_ne_bytes(reply.get(offset..offset + 4)?.try_into().ok()?);
    let excluded = libc::RTF_IFSCOPE | libc::RTF_REJECT | libc::RTF_BLACKHOLE | libc::RTF_HOST;
    if interface_index == 0
        || interface_index == tunnel_index
        || flags & (excluded | libc::RTF_UP) != libc::RTF_UP
    {
        return None;
    }
    let fields = pfroute::addresses(reply);
    let get = |kind| {
        fields
            .iter()
            .find(|(slot, _)| *slot == kind)
            .map(|(_, bytes)| *bytes)
    };
    let zero = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    // В BSD у нулевой маски sockaddr может быть пустым.
    let mask = get(libc::RTA_NETMASK)?;
    if pfroute::to_address(get(libc::RTA_DST)?)? != zero || mask.iter().skip(4).any(|b| *b != 0) {
        return None;
    }
    let address = pfroute::to_address(get(libc::RTA_IFA)?)?;
    let gateway = pfroute::to_address(get(libc::RTA_GATEWAY)?).unwrap_or(address);
    (address.is_ipv4() && !address.is_unspecified() && gateway.is_ipv4()).then_some(DefaultRoute {
        interface_index,
        address,
        gateway,
        metric: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{kind_byte, pfroute::Message};
    use super::*;

    fn reply(flags: i32, mask: Ipv4Addr) -> Vec<u8> {
        let mut message = Message::new(kind_byte(libc::RTM_GET), libc::RTF_UP | flags);
        message.scope_to(7);
        for (slot, address) in [
            (libc::RTA_DST, Ipv4Addr::UNSPECIFIED),
            (libc::RTA_GATEWAY, Ipv4Addr::new(192, 168, 1, 1)),
            (libc::RTA_NETMASK, mask),
            (libc::RTA_IFA, Ipv4Addr::new(192, 168, 1, 10)),
        ] {
            message.address(slot, &pfroute::sockaddr(address.into()));
        }
        message.finish(1)
    }

    #[test]
    fn only_a_global_default_outside_the_tunnel_qualifies() {
        let default = reply(0, Ipv4Addr::UNSPECIFIED);
        let route = parse(&default, 12).unwrap();
        assert_eq!(route.interface_index, 7);
        assert_eq!(route.address, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(route.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert!(parse(&default, 7).is_none());
        let scoped = reply(libc::RTF_IFSCOPE, Ipv4Addr::UNSPECIFIED);
        assert!(parse(&scoped, 12).is_none());
        assert!(parse(&reply(0, Ipv4Addr::new(128, 0, 0, 0)), 12).is_none());
        assert!(parse(&default[..20], 12).is_none());
        assert_eq!(select(&[scoped, default].concat(), 12), Some(route));
        assert!(select(&[0; 128], 12).is_none());
    }
}
