//! Пул активных исходящих: по одному на профиль, общие для всех соединений.
//!
//! Единственное место, где перечислены протоколы (AGENTS §8).

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;
use penguin_config::schema::profile::Profile;
use penguin_core::dpi::DpiSettings;
use penguin_core::id::OutboundId;
use penguin_proto::dialer::Dialer;
use penguin_proto::error::ProtocolError;
use penguin_proto::factory::BuildContext;
use penguin_proto::outbound::Outbound;
use penguin_proto::registry::ProtocolRegistry;
use tokio::sync::Mutex;

use crate::direct::DirectOutbound;
use crate::dpi::{DpiPolicy, Plan};
use crate::packet_tunnel::PacketTunnel;

mod retire;
pub(crate) use retire::retire;

/// Пул исходящих направлений.
pub struct OutboundPool {
    registry: ProtocolRegistry,
    dialer: Arc<dyn Dialer>,
    active: RwLock<HashMap<OutboundId, Arc<dyn Outbound>>>,
    /// Профили поднятых направлений: по ним пересоздаётся умершее.
    profiles: RwLock<HashMap<OutboundId, Profile>>,
    pub(crate) dpi: Arc<DpiPolicy>,
    /// Не даёт двум соединениям к одному профилю поднять два QUIC.
    building: Mutex<()>,
}

impl std::fmt::Debug for OutboundPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundPool")
            .field("protocols", &self.registry.protocols().collect::<Vec<_>>())
            .field("active", &self.active.read().len())
            .finish()
    }
}

impl OutboundPool {
    /// Создаёт пул со всеми протоколами, включёнными в сборку.
    pub fn new(dialer: Arc<dyn Dialer>) -> Self {
        let mut registry = ProtocolRegistry::new();
        register_protocols(&mut registry);

        // Прямой выход — обычное направление: отдельной ветки в движке нет.
        let direct: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(Arc::clone(&dialer)));
        Self {
            registry,
            dialer,
            active: RwLock::new(HashMap::from([(OutboundId::direct(), direct)])),
            profiles: RwLock::default(),
            dpi: Arc::default(),
            building: Mutex::new(()),
        }
    }

    /// Создаёт пул с общей политикой обработки первой посылки.
    pub fn with_dpi(dialer: Arc<dyn Dialer>, dpi: &DpiSettings) -> Result<Self, ProtocolError> {
        let pool = Self::new(dialer);
        pool.dpi.install(Plan::prepare(dpi)?);
        Ok(pool)
    }

    /// Имена протоколов, доступных в этой сборке.
    pub fn protocols(&self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = self.registry.protocols().collect();
        names.sort_unstable();
        names
    }

    /// Проверяет параметры профиля, не подключаясь.
    pub fn validate(&self, profile: &Profile) -> Result<(), ProtocolError> {
        if profile.outbound.protocol == OutboundId::DIRECT {
            return validate_direct(profile);
        }
        self.registry
            .validate(&profile.outbound.protocol, &profile.outbound.params)
    }

    /// Направление профиля: из пула или свежесозданное.
    pub async fn get_or_connect(
        &self,
        profile: &Profile,
    ) -> Result<Arc<dyn Outbound>, ProtocolError> {
        let id = OutboundId::from(profile.id.clone());
        if let Some(existing) = self.get(&id) {
            return reuse(existing, profile);
        }

        let _guard = self.building.lock().await;
        // Пока ждали замок, направление мог создать другой.
        if let Some(existing) = self.get(&id) {
            return reuse(existing, profile);
        }

        self.build(profile).await
    }

    /// Меняет работающее направление подписки и отдаёт прежнее для закрытия вне замка.
    /// После подтверждённого обрыва `force` позволяет заново открыть тот же сервер.
    pub(crate) async fn replace_managed(
        &self,
        profile: &Profile,
        force: bool,
    ) -> Result<Option<Arc<dyn Outbound>>, ProtocolError> {
        let id = OutboundId::from(profile.id.clone());
        let guard = self.building.lock().await;
        let Some(old) = self.get(&id) else {
            return Ok(None);
        };
        if id.is_direct() || old.protocol() == OutboundId::DIRECT {
            return Ok(None);
        }
        let replace = self.profiles.read().get(&id).is_some_and(|current| {
            current
                .subscription
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && current.subscription == profile.subscription
                && (force || current.outbound != profile.outbound)
        });
        if !replace {
            return Ok(None);
        }

        self.validate(profile)?;
        // Рукопожатие транспорта не проверяет UUID.
        self.replace(profile, old, profile.outbound.protocol == "vless", guard)
            .await
    }

    /// Повторяет именно действующее подключение, даже если в настройках уже выбран другой профиль.
    pub(crate) async fn reconnect(
        &self,
        old: Arc<dyn Outbound>,
        confirm: bool,
    ) -> Result<Option<Arc<dyn Outbound>>, ProtocolError> {
        let id = old.id();
        let guard = self.building.lock().await;
        if id.is_direct() || old.protocol() == OutboundId::DIRECT || !self.is_current(&old) {
            return Ok(None);
        }
        let Some(profile) = self.profiles.read().get(&id).cloned() else {
            return Ok(None);
        };
        self.replace(&profile, old, confirm, guard).await
    }

    async fn replace(
        &self,
        profile: &Profile,
        old: Arc<dyn Outbound>,
        confirm: bool,
        guard: tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<Option<Arc<dyn Outbound>>, ProtocolError> {
        let candidate = self.create(profile).await?;
        if !confirm {
            self.publish(profile, candidate);
            return Ok(Some(old));
        }
        // Пока ждём ответ, другие направления и отключение не должны ждать замка.
        drop(guard);
        let mut pending = retire::Candidate(Some(Arc::clone(&candidate)));
        if !crate::engine::health::confirm(candidate.as_ref()).await {
            return Err(ProtocolError::Connect(
                "нет ответа через новый сервер".into(),
            ));
        }
        let _guard = self.building.lock().await;
        if !self.is_current(&old) {
            return Err(ProtocolError::Disconnected("направление сменилось".into()));
        }
        self.publish(profile, candidate);
        pending.0 = None;
        Ok(Some(old))
    }

    /// Живое направление: умершее соединение пересоздаётся по тому же профилю.
    ///
    /// Без этого после обрыва (сон, смена сети, перезапуск сервера) тоннель
    /// оставался «подключённым», но не пропускал ни одного соединения.
    pub async fn revive(
        &self,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<dyn Outbound>, ProtocolError> {
        if outbound.is_alive() {
            return Ok(outbound);
        }

        let id = outbound.id();
        let _guard = self.building.lock().await;
        // Пока ждали замок, направление мог пересоздать другой.
        if let Some(current) = self.get(&id)
            && current.is_alive()
        {
            return Ok(current);
        }

        let Some(profile) = self.profiles.read().get(&id).cloned() else {
            return Err(ProtocolError::Disconnected(format!(
                "направление `{id}` закрыто"
            )));
        };

        tracing::info!(%id, "соединение с сервером потеряно — поднимаю заново");
        let fresh = self.build(&profile).await.inspect_err(|err| {
            tracing::warn!(%id, %err, "направление не поднялось заново");
        })?;
        // Не под замком: закрытие QUIC ждёт прощания с сервером, а соединения ждали бы его.
        retire(outbound);
        Ok(fresh)
    }

    /// Строит направление и кладёт в пул; вызывается под замком `building`.
    async fn build(&self, profile: &Profile) -> Result<Arc<dyn Outbound>, ProtocolError> {
        let outbound = self.create(profile).await?;
        self.publish(profile, Arc::clone(&outbound));
        Ok(outbound)
    }

    async fn create(&self, profile: &Profile) -> Result<Arc<dyn Outbound>, ProtocolError> {
        let ctx = BuildContext {
            id: profile.id.clone().into(),
            dialer: self.dpi.dialer(&self.dialer, profile.dpi_support()),
        };
        tracing::debug!(id = %ctx.id, protocol = profile.outbound.protocol, "направление поднимается");

        // Пакетный протокол приезжает в мосте и неотличим от обычного.
        let outbound: Arc<dyn Outbound> = if profile.outbound.protocol == OutboundId::DIRECT {
            validate_direct(profile)?;
            Arc::new(DirectOutbound::named(ctx.id, ctx.dialer))
        } else if let Some(packets) = self.registry.get_packet(&profile.outbound.protocol) {
            let tunnel = packets.build(ctx, &profile.outbound.params).await?;
            Arc::new(PacketTunnel::new(tunnel))
        } else {
            let factory = self.registry.get(&profile.outbound.protocol)?;
            factory.build(ctx, &profile.outbound.params).await?
        };

        Ok(outbound)
    }

    fn publish(&self, profile: &Profile, outbound: Arc<dyn Outbound>) {
        let id = OutboundId::from(profile.id.clone());
        tracing::info!(
            profile = %profile.id,
            protocol = profile.outbound.protocol,
            "направление поднято"
        );
        self.profiles.write().insert(id.clone(), profile.clone());
        self.active.write().insert(id, outbound);
    }

    /// Направление по идентификатору, если оно уже поднято.
    pub fn get(&self, id: &OutboundId) -> Option<Arc<dyn Outbound>> {
        self.active.read().get(id).cloned()
    }

    pub(crate) fn is_current(&self, outbound: &Arc<dyn Outbound>) -> bool {
        self.active
            .read()
            .get(&outbound.id())
            .is_some_and(|now| Arc::ptr_eq(now, outbound))
    }

    /// Кладёт готовое направление в пул мимо реестра.
    #[cfg(test)]
    pub(crate) fn insert(&self, outbound: Arc<dyn Outbound>) {
        self.active.write().insert(outbound.id(), outbound);
    }

    /// Прямой выход: есть всегда.
    pub fn direct(&self) -> Arc<dyn Outbound> {
        self.get(&OutboundId::direct())
            .unwrap_or_else(|| Arc::new(DirectOutbound::new(Arc::clone(&self.dialer))))
    }

    /// Исключения VPN идут как прежде. В прямом режиме сохраняем настройки профиля.
    pub(crate) fn direct_for(&self, active: &OutboundId) -> Arc<dyn Outbound> {
        let pool = self.active.read();
        if let Some(current) = pool.get(active)
            && current.protocol() == OutboundId::DIRECT
        {
            return Arc::clone(current);
        }
        drop(pool);
        self.direct()
    }

    /// Закрывает направление профиля.
    pub async fn close(&self, id: &OutboundId) {
        self.close_if(id, || true).await;
    }

    pub(crate) async fn close_if(&self, id: &OutboundId, can_close: impl FnOnce() -> bool) {
        if id.is_direct() {
            return;
        }
        // Ждёт идущую сборку: иначе пересозданное направление пережило бы отключение.
        let _guard = self.building.lock().await;
        // Connect публикует Connecting перед чтением active. До удаления запись
        // не должна попасть в начавшееся одновременно подключение.
        let removed = {
            let mut active = self.active.write();
            if !can_close() {
                return;
            }
            active.remove(id)
        };
        self.profiles.write().remove(id);
        let Some(outbound) = removed else { return };
        match outbound.close().await {
            Ok(()) => tracing::debug!(%id, "направление закрыто"),
            Err(err) => tracing::debug!(%id, %err, "направление закрылось с ошибкой"),
        }
    }

    /// Закрывает все направления, кроме прямого выхода.
    pub async fn close_all(&self) {
        let ids: Vec<OutboundId> = self
            .active
            .read()
            .keys()
            .filter(|id| !id.is_direct())
            .cloned()
            .collect();
        for id in ids {
            self.close(&id).await;
        }
    }
}

fn reuse(
    existing: Arc<dyn Outbound>,
    profile: &Profile,
) -> Result<Arc<dyn Outbound>, ProtocolError> {
    let direct = profile.outbound.protocol == OutboundId::DIRECT;
    if direct != (existing.protocol() == OutboundId::DIRECT) {
        return Err(ProtocolError::InvalidConfig(
            "тип подключения изменился — переподключитесь".into(),
        ));
    }
    if direct {
        validate_direct(profile)?;
    }
    Ok(existing)
}

fn validate_direct(profile: &Profile) -> Result<(), ProtocolError> {
    let empty = profile
        .outbound
        .params
        .as_object()
        .is_some_and(|p| p.is_empty());
    if profile.is_managed() || !empty {
        return Err(ProtocolError::InvalidConfig(
            "прямое подключение не принимает параметры сервера или подписки".into(),
        ));
    }
    Ok(())
}

/// Фичи, включённые в эту сборку, через запятую (считает `build.rs`).
pub const FEATURES: &str = env!("PENGUIN_FEATURES");

/// Что каждая фича обязана положить в реестр; `None` — фича не описана.
#[cfg(test)]
fn protocols_of(feature: &str) -> Option<&'static [&'static str]> {
    Some(match feature {
        "default" => &[],
        "pingwin" => &["pingwin"],
        "hysteria2" => &["hysteria2"],
        "trojan" => &["trojan"],
        "shadowsocks" => &["shadowsocks"],
        "vless" => &["vless"],
        "vmess" => &["vmess"],
        "tuic" => &["tuic"],
        "anytls" => &["anytls"],
        "juicity" => &["juicity"],
        "naive" => &["http2", "http3"],
        "masque" => &["masque", "masque-ip"],
        "wireguard" => &["wireguard"],
        "trusttunnel" => &["trusttunnel"],
        "socks5" => &["socks5", "socks5-tls"],
        "i2p" => &["i2p"],
        _ => return None,
    })
}

/// Регистрирует протоколы, включённые в сборку: строка здесь, фича в
/// `Cargo.toml`, строка в [`protocols_of`].
fn register_protocols(registry: &mut ProtocolRegistry) {
    #[cfg(feature = "pingwin")]
    registry.register(Arc::new(penguin_pingwin::PingwinFactory::new()));

    #[cfg(feature = "hysteria2")]
    registry.register(Arc::new(penguin_hysteria2::Hysteria2Factory::new()));

    #[cfg(feature = "trojan")]
    registry.register(Arc::new(penguin_trojan::TrojanFactory::new()));

    #[cfg(feature = "shadowsocks")]
    registry.register(Arc::new(penguin_shadowsocks::ShadowsocksFactory::new()));

    #[cfg(feature = "vless")]
    registry.register(Arc::new(penguin_vless::VlessFactory::new()));

    #[cfg(feature = "vmess")]
    registry.register(Arc::new(penguin_vmess::VmessFactory::new()));

    #[cfg(feature = "tuic")]
    registry.register(Arc::new(penguin_tuic::TuicFactory::new()));

    #[cfg(feature = "anytls")]
    registry.register(Arc::new(penguin_anytls::AnyTlsFactory::new()));

    #[cfg(feature = "juicity")]
    registry.register(Arc::new(penguin_juicity::JuicityFactory::new()));

    // Пакетные протоколы — вторая таблица реестра.
    #[cfg(feature = "wireguard")]
    registry.register_packet(Arc::new(penguin_wireguard::WireguardFactory::new()));

    #[cfg(feature = "trusttunnel")]
    registry.register(Arc::new(penguin_trusttunnel::TrustTunnelFactory::new()));

    #[cfg(feature = "masque")]
    registry.register(Arc::new(penguin_masque::MasqueFactory::new()));
    // RFC 9484 (`CONNECT-IP`): пакеты, а не датаграммы.
    #[cfg(feature = "masque")]
    registry.register_packet(Arc::new(penguin_masque::MasqueIpFactory::new()));

    #[cfg(feature = "naive")]
    {
        registry.register(Arc::new(penguin_naive::NaiveFactory::http2()));
        registry.register(Arc::new(penguin_naive::NaiveFactory::http3()));
    }

    #[cfg(feature = "socks5")]
    {
        registry.register(Arc::new(penguin_socks5::Socks5Factory::new()));
        registry.register(Arc::new(penguin_socks5::Socks5Factory::tls()));
    }

    // i2pd под него поднимает движок (`crate::i2pd`), не протокол.
    #[cfg(feature = "i2p")]
    registry.register(Arc::new(penguin_i2p::I2pFactory::new()));

    let _ = registry;
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use penguin_config::schema::outbound::RawOutbound;
    use penguin_core::address::SocketAddress;
    use penguin_core::id::ProfileId;
    use penguin_dns::resolver::SystemResolver;
    use penguin_proto::capabilities::Capabilities;
    use penguin_proto::datagram::ProxyDatagram;
    use penguin_proto::factory::ProtocolFactory;
    use penguin_proto::stream::ProxyStream;
    use serde_json::json;

    use super::*;
    use crate::direct::SystemDialer;

    fn pool() -> OutboundPool {
        OutboundPool::new(Arc::new(SystemDialer::new(Arc::new(SystemResolver))))
    }

    fn profile(protocol: &str, params: serde_json::Value) -> Profile {
        Profile::new("home", "Домашний", RawOutbound::new(protocol, params))
    }

    #[test]
    fn direct_is_always_available() {
        let pool = pool();
        assert_eq!(pool.direct().protocol(), "direct");
        assert!(pool.get(&OutboundId::direct()).is_some());
    }

    #[cfg(feature = "socks5")]
    #[test]
    fn a_proxy_profile_is_checked_without_network() {
        let pool = pool();
        assert!(
            pool.validate(&profile("socks5", json!({ "server": "127.0.0.1" })))
                .is_err(),
            "адрес без порта обязан быть отвергнут"
        );
        pool.validate(&profile("socks5", json!({ "server": "127.0.0.1:1080" })))
            .expect("настройки верны");
    }

    fn enabled_features() -> Vec<&'static str> {
        FEATURES
            .split(',')
            .filter(|name| !name.is_empty())
            .collect()
    }

    // Два теста ниже покрывают все протоколы сразу и не отстают от списка.
    #[test]
    fn every_enabled_feature_brings_its_protocols() {
        let registered = pool().protocols();

        for feature in enabled_features() {
            let expected = protocols_of(feature).unwrap_or_else(|| {
                panic!(
                    "фича `{feature}` включена, а что она даёт — нигде не сказано:                      допишите её в `protocols_of`"
                )
            });
            for protocol in expected {
                assert!(
                    registered.contains(protocol),
                    "фича `{feature}` включена, а протокола `{protocol}` в реестре нет"
                );
            }
        }
    }

    #[test]
    fn every_registered_protocol_comes_from_an_enabled_feature() {
        let announced: Vec<&str> = enabled_features()
            .into_iter()
            .filter_map(protocols_of)
            .flatten()
            .copied()
            .collect();

        for protocol in pool().protocols() {
            assert!(
                announced.contains(&protocol),
                "`{protocol}` в реестре есть, а фичи, которая его даёт, нет"
            );
        }
    }

    #[test]
    fn unknown_protocol_is_rejected_by_name() {
        let err = pool()
            .validate(&profile("телепатия", json!({})))
            .expect_err("такого протокола нет");
        assert!(err.to_string().contains("телепатия"));
    }

    #[cfg(feature = "hysteria2")]
    #[test]
    fn validation_happens_without_network() {
        let pool = pool();
        assert!(
            pool.validate(&profile(
                "hysteria2",
                json!({ "server": "example.com:443" })
            ))
            .is_err()
        );
        pool.validate(&profile(
            "hysteria2",
            json!({ "server": "example.com:443", "auth": "secret" }),
        ))
        .expect("настройки верны");
    }

    /// Протокол, чьё соединение умирает по команде теста.
    pub(crate) struct Mortal {
        pub(crate) builds: AtomicUsize,
        closed: Arc<AtomicUsize>,
        pub(crate) alive: Arc<AtomicBool>,
        pub(crate) offline: AtomicBool,
        pub(crate) hang: AtomicBool,
        pub(crate) rejected: AtomicBool,
        fail_once: AtomicBool,
    }

    struct MortalOutbound {
        alive: Arc<AtomicBool>,
        closed: Arc<AtomicUsize>,
        silent: bool,
    }

    #[async_trait::async_trait]
    impl ProtocolFactory for Mortal {
        fn protocol(&self) -> &'static str {
            "mortal"
        }

        fn validate(&self, _params: &serde_json::Value) -> Result<(), ProtocolError> {
            Ok(())
        }

        async fn build(
            &self,
            _ctx: BuildContext,
            params: &serde_json::Value,
        ) -> Result<Arc<dyn Outbound>, ProtocolError> {
            self.builds.fetch_add(1, Ordering::SeqCst);
            if params["stall"] == true || self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.rejected.load(Ordering::SeqCst) {
                return Err(ProtocolError::AuthRejected);
            }
            if self.offline.load(Ordering::SeqCst) || self.fail_once.swap(false, Ordering::SeqCst) {
                return Err(ProtocolError::Connect("сбой подключения".into()));
            }
            self.alive.store(true, Ordering::SeqCst);
            Ok(Arc::new(MortalOutbound {
                alive: Arc::clone(&self.alive),
                closed: Arc::clone(&self.closed),
                silent: params["silent"] == true,
            }))
        }
    }

    #[async_trait::async_trait]
    impl Outbound for MortalOutbound {
        fn id(&self) -> OutboundId {
            OutboundId::from(ProfileId::new("home"))
        }

        fn protocol(&self) -> &'static str {
            "mortal"
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }

        async fn connect_tcp(
            &self,
            _target: &SocketAddress,
        ) -> Result<Box<dyn ProxyStream>, ProtocolError> {
            if self.silent {
                return std::future::pending().await;
            }
            Err(ProtocolError::Unsupported("TCP"))
        }

        async fn bind_udp(&self) -> Result<Box<dyn ProxyDatagram>, ProtocolError> {
            Err(ProtocolError::Unsupported("UDP"))
        }

        fn is_alive(&self) -> bool {
            self.alive.load(Ordering::SeqCst)
        }

        async fn close(&self) -> Result<(), ProtocolError> {
            self.closed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    pub(crate) fn mortal_pool() -> (OutboundPool, Arc<Mortal>) {
        let mut pool = pool();
        let mortal = Arc::new(Mortal {
            builds: AtomicUsize::new(0),
            closed: Arc::new(AtomicUsize::new(0)),
            alive: Arc::new(AtomicBool::new(true)),
            offline: AtomicBool::new(false),
            hang: AtomicBool::new(false),
            rejected: AtomicBool::new(false),
            fail_once: AtomicBool::new(false),
        });
        pool.registry.register(Arc::clone(&mortal) as _);
        (pool, mortal)
    }

    pub(crate) fn managed() -> Profile {
        let mut profile = profile("mortal", json!({ "server": "first.example:443" }));
        profile.subscription = Some("https-a".into());
        profile
    }

    #[tokio::test]
    async fn stale_network_recovery_cannot_undo_rotation_or_disconnect() {
        let (pool, factory) = mortal_pool();
        let profile = managed();
        let old = pool.get_or_connect(&profile).await.unwrap();
        pool.replace_managed(&profile, true).await.unwrap();
        let current = pool.get(&old.id()).unwrap();
        assert!(pool.reconnect(old, false).await.unwrap().is_none());
        assert!(pool.is_current(&current));
        pool.close_all().await;
        assert!(pool.reconnect(current, false).await.unwrap().is_none());
        assert!(pool.get(&"home".into()).is_none());
        assert_eq!(factory.builds.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_confirmation_closes_only_the_candidate() {
        let (pool, factory) = mortal_pool();
        let profile = profile("mortal", json!({ "silent": true }));
        let old = pool.get_or_connect(&profile).await.unwrap();
        let confirm = pool.reconnect(Arc::clone(&old), true);
        let limit = std::time::Duration::from_secs(1);
        assert!(tokio::time::timeout(limit, confirm).await.is_err());
        tokio::task::yield_now().await;
        assert_eq!(factory.builds.load(Ordering::SeqCst), 2);
        assert_eq!(factory.closed.load(Ordering::SeqCst), 1);
        assert!(pool.is_current(&old));
        pool.close_all().await;
        assert_eq!(factory.closed.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rotation_with_a_stable_id_replaces_the_live_outbound() {
        let (pool, _) = mortal_pool();
        let mut profile = managed();
        let old = pool.get_or_connect(&profile).await.unwrap();
        profile.outbound.params["server"] = json!("next.example:443");
        let replaced = pool.replace_managed(&profile, false).await.unwrap();
        assert!(replaced.is_some_and(|prior| Arc::ptr_eq(&old, &prior)));
        let current = pool.get_or_connect(&profile).await.unwrap();
        assert!(!Arc::ptr_eq(&old, &current));
        profile.name = "Новое имя".into();
        let unchanged = pool.replace_managed(&profile, false).await.unwrap();
        assert!(unchanged.is_none());
        let forced = pool.replace_managed(&profile, true).await.unwrap();
        assert!(forced.is_some_and(|prior| Arc::ptr_eq(&current, &prior)));
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_and_failure_keep_the_original_and_allow_retry() {
        let (pool, factory) = mortal_pool();
        let mut profile = managed();
        let old = pool.get_or_connect(&profile).await.unwrap();
        profile.outbound.params = json!({ "stall": true });
        let deadline = std::time::Duration::from_secs(5);
        let attempt = pool.replace_managed(&profile, false);
        assert!(tokio::time::timeout(deadline, attempt).await.is_err());
        assert!(Arc::ptr_eq(&old, &pool.get(&old.id()).unwrap()));
        profile.outbound.params = json!({ "server": "next.example:443" });
        factory.fail_once.store(true, Ordering::SeqCst);
        assert!(matches!(
            pool.replace_managed(&profile, false).await,
            Err(ProtocolError::Connect(_))
        ));
        assert!(Arc::ptr_eq(&old, &pool.get(&old.id()).unwrap()));
        let replaced = pool.replace_managed(&profile, false).await.unwrap();
        assert!(replaced.is_some_and(|prior| Arc::ptr_eq(&old, &prior)));
    }

    #[tokio::test]
    async fn forced_replacement_respects_subscription_ownership_and_rejects_direct() {
        let (pool, _) = mortal_pool();
        let mut profile = managed();
        let old = pool.get_or_connect(&profile).await.unwrap();
        for group in [None, Some(String::new()), Some("https-b".into())] {
            profile.subscription = group;
            let result = pool.replace_managed(&profile, true).await.unwrap();
            assert!(result.is_none());
        }
        profile = managed();
        profile.outbound = RawOutbound::new("direct", json!({}));
        assert!(matches!(
            pool.replace_managed(&profile, true).await,
            Err(ProtocolError::InvalidConfig(_))
        ));
        assert!(Arc::ptr_eq(&old, &pool.get(&old.id()).unwrap()));
    }

    #[tokio::test]
    async fn a_replacement_queued_after_disconnect_cannot_reopen_the_profile() {
        let (pool, _) = mortal_pool();
        let profile = managed();
        let id = pool.get_or_connect(&profile).await.unwrap().id();
        let guard = pool.building.lock().await;
        let ((), replacement, ()) = tokio::join!(
            biased;
            pool.close(&id),
            pool.replace_managed(&profile, true),
            async { drop(guard) }
        );
        assert!(replacement.unwrap().is_none());
        assert!(pool.get(&id).is_none());
    }

    #[tokio::test]
    async fn a_dead_connection_is_rebuilt_from_its_profile() {
        let (pool, mortal) = mortal_pool();
        let first = pool
            .get_or_connect(&profile("mortal", json!({})))
            .await
            .expect("поднимается");

        let same = pool.revive(Arc::clone(&first)).await.expect("живо");
        assert_eq!(mortal.builds.load(Ordering::SeqCst), 1, "живое не трогаем");
        assert!(same.is_alive());

        mortal.alive.store(false, Ordering::SeqCst);
        let fresh = pool.revive(first).await.expect("пересоздаётся");
        assert_eq!(mortal.builds.load(Ordering::SeqCst), 2);
        assert!(fresh.is_alive());
        assert!(pool.get(&fresh.id()).expect("в пуле").is_alive());
    }

    #[tokio::test]
    async fn a_closed_profile_is_not_rebuilt() {
        let (pool, mortal) = mortal_pool();
        let outbound = pool
            .get_or_connect(&profile("mortal", json!({})))
            .await
            .expect("поднимается");
        pool.close_all().await;

        mortal.alive.store(false, Ordering::SeqCst);
        let err = pool.revive(outbound).await.err().expect("профиль закрыт");
        assert!(matches!(err, ProtocolError::Disconnected(_)));
        assert_eq!(mortal.builds.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn direct_survives_close_all() {
        let pool = pool();
        pool.close_all().await;
        assert!(pool.get(&OutboundId::direct()).is_some());
    }
}
