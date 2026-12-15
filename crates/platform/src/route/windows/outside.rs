//! Поиск маршрута 0.0.0.0/0 с учётом метрики интерфейса.

use std::net::IpAddr;

use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};

use super::{AF_INET, NO_ERROR, PlatformError, PlatformResult, from_sockaddr};
use crate::interface::{DefaultRoute, PROBE, route_on};

struct Table(*mut MIB_IPFORWARD_TABLE2);

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: единственный владелец таблицы, выделенной GetIpForwardTable2.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

pub(crate) fn lookup(tunnel_index: u32) -> PlatformResult<Option<DefaultRoute>> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: указатель на результат живёт до конца вызова.
    let code = unsafe { GetIpForwardTable2(AF_INET, &mut raw) };
    if code != NO_ERROR || raw.is_null() {
        return Err(PlatformError::Interface(format!(
            "не получена таблица маршрутов IPv4 (код {})",
            code.0
        )));
    }
    let table = Table(raw);
    // SAFETY: IP Helper возвращает NumEntries записей в гибком массиве
    // Table. Срез не переживает владеющий таблицей объект.
    let rows = unsafe {
        let first = std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>();
        std::slice::from_raw_parts(first, (*table.0).NumEntries as usize)
    };
    Ok(select(rows, tunnel_index, interface))
}

fn interface(index: u32) -> Option<(u32, IpAddr)> {
    let mut data = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: ключ задан, структура остаётся доступной на время вызова.
    if unsafe { GetIpInterfaceEntry(&mut data) } != NO_ERROR
        || !data.Connected.as_bool()
        || data.DisableDefaultRoutes.as_bool()
    {
        return None;
    }
    let route = route_on(PROBE, index).ok()?;
    (route.interface_index == index && !route.address.is_unspecified())
        .then_some((data.Metric, route.address))
}

fn select(
    rows: &[MIB_IPFORWARD_ROW2],
    tunnel_index: u32,
    interface: impl Fn(u32) -> Option<(u32, IpAddr)>,
) -> Option<DefaultRoute> {
    rows.iter()
        .filter(|row| {
            row.DestinationPrefix.PrefixLength == 0
                && row.InterfaceIndex != 0
                && row.InterfaceIndex != tunnel_index
                && !row.Loopback.as_bool()
        })
        .filter_map(|row| {
            let gateway = from_sockaddr(&row.NextHop)?;
            let (metric, address) = interface(row.InterfaceIndex)?;
            let route = DefaultRoute {
                interface_index: row.InterfaceIndex,
                address,
                gateway,
                metric: row.Metric,
            };
            Some((u64::from(row.Metric) + u64::from(metric), route))
        })
        .min_by_key(|(total, route)| (*total, route.interface_index))
        .map(|(_, route)| route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_the_tunnel_and_compares_the_total_metric_of_connected_interfaces() {
        let row = |index, prefix, metric| {
            let mut row = MIB_IPFORWARD_ROW2 {
                InterfaceIndex: index,
                Metric: metric,
                NextHop: super::super::sockaddr_v4([192, 168, 1, 1].into()),
                ..Default::default()
            };
            row.DestinationPrefix.PrefixLength = prefix;
            row
        };
        let rows = [
            row(1, 0, 0),
            row(2, 0, 1),
            row(3, 0, 10),
            row(4, 0, 0),
            row(5, 1, 0),
            row(6, 32, 0),
        ];
        let route = select(&rows, 1, |index| {
            let metric = match index {
                2 => 50,
                3 => 5,
                4 => return None,
                _ => panic!("не нужен запрос интерфейса"),
            };
            Some((metric, [192, 168, 1, 10].into()))
        })
        .unwrap();
        assert_eq!(route.interface_index, 3);
        assert_eq!(route.metric, 10);
        assert!(select(&rows, 1, |_| None).is_none());
    }
}
