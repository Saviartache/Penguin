//! Маршруты до сервера меняются независимо от перехвата трафика в TUN.

use std::net::IpAddr;

use penguin_platform::PlatformResult;
use penguin_platform::interface::DefaultRoute;
use penguin_platform::route::RouteGuard;

#[derive(Default)]
pub(crate) struct Uplink {
    pub(crate) tunnel: Option<u32>,
    pub(crate) routes: RouteGuard,
    servers: Vec<IpAddr>,
    outside: Option<DefaultRoute>,
}

impl Uplink {
    pub(crate) fn interface(&self) -> Option<u32> {
        self.outside.as_ref().map(|route| route.interface_index)
    }

    pub(super) fn start(
        &mut self,
        tunnel: Option<u32>,
        servers: Vec<IpAddr>,
        outside: Option<DefaultRoute>,
    ) -> PlatformResult<()> {
        self.tunnel = tunnel;
        self.servers = servers;
        self.update(outside, false).map(|_| ())
    }

    /// При пропаже маршрута сохраняем защиту сокетов. Когда он вернётся,
    /// ОС могла удалить даже маршруты с тем же шлюзом и номером интерфейса.
    pub(crate) fn update(
        &mut self,
        outside: Option<DefaultRoute>,
        repair: bool,
    ) -> PlatformResult<Option<u32>> {
        let Some(next) = outside else {
            self.outside = None;
            return Ok(None);
        };
        let unchanged = self.outside.as_ref().is_some_and(|old| {
            old.interface_index == next.interface_index
                && old.gateway == next.gateway
                && old.address == next.address
        });
        if unchanged && !repair {
            return Ok(None);
        }
        self.outside = None;
        if self.tunnel.is_some() {
            // При отключении интерфейса система может сама снять прежние маршруты.
            if self.routes.restore().is_err() {
                tracing::warn!(
                    stage = "uplink",
                    code = "restore",
                    "прежний маршрут не снят"
                );
            }
            self.routes.pin_outside(&self.servers, &next)?;
            self.routes.keep_outside_default(&next)?;
        }
        let index = next.interface_index;
        self.outside = Some(next);
        // Если пропустили краткий обрыв или сон, ОС могла забыть маршруты.
        // Их возврат сам по себе не подтверждает смену сети.
        Ok((!unchanged).then_some(index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> DefaultRoute {
        DefaultRoute {
            interface_index: 2,
            address: [192, 168, 0, 7].into(),
            gateway: [192, 168, 0, 1].into(),
            metric: 10,
        }
    }

    #[test]
    fn restored_link_and_new_paths_each_require_a_single_reconnect() {
        let mut uplink = Uplink::default();
        let mut next = route();
        uplink.start(None, vec![], Some(next.clone())).unwrap();
        next.metric += 1;
        assert_eq!(uplink.update(Some(next.clone()), false).unwrap(), None);
        assert_eq!(uplink.update(Some(next.clone()), true).unwrap(), None);
        for _ in 0..2 {
            assert_eq!(uplink.update(None, false).unwrap(), None);
            assert_eq!(uplink.update(None, false).unwrap(), None);
            assert_eq!(uplink.update(Some(next.clone()), false).unwrap(), Some(2));
            assert_eq!(uplink.update(Some(next.clone()), false).unwrap(), None);
        }
        next.address = [192, 168, 0, 8].into();
        assert_eq!(uplink.update(Some(next.clone()), false).unwrap(), Some(2));
        next.gateway = [192, 168, 0, 2].into();
        assert_eq!(uplink.update(Some(next.clone()), false).unwrap(), Some(2));
        next.interface_index += 1;
        assert_eq!(uplink.update(Some(next), false).unwrap(), Some(3));
        assert!(uplink.routes.is_empty());
    }
}
