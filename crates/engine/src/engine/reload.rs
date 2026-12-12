//! Сборка правил до записи на диск. Публикация уже не может вернуть ошибку.

use std::path::Path;
use std::sync::Arc;

use penguin_config::RootConfig;
use penguin_match::address::GeoIpDatabase;
use penguin_router::ruleset::{CompileContext, RuleSet};

use super::Engine;
use crate::dpi::Plan;
use crate::error::{EngineError, EngineResult};
use crate::events::{Event, LogLevel};

/// Проверенная замена. До вызова [`Self::apply`] движок продолжает работать как прежде.
#[must_use]
pub struct PreparedReload<'a> {
    engine: &'a Engine,
    config: Arc<RootConfig>,
    rules: RuleSet,
    routing_dns: Option<Arc<penguin_dns::DnsHijacker>>,
    dpi: Option<Arc<Plan>>,
    database: Option<GeoIpDatabase>,
}

impl Engine {
    /// Собирает правила для новых настроек без изменения состояния.
    pub fn prepare_reload(&self, config: RootConfig) -> EngineResult<PreparedReload<'_>> {
        self.prepare_rules(Arc::new(config), None)
    }

    /// Заменяет настройки на лету.
    pub fn reload(&self, config: RootConfig) -> EngineResult<()> {
        self.prepare_reload(config)?.apply();
        Ok(())
    }

    /// Проверяет базу и пересобирает правила до замены файла.
    pub fn prepare_geoip(&self, path: &Path) -> EngineResult<PreparedReload<'_>> {
        let database = GeoIpDatabase::open(path).map_err(EngineError::GeoIp)?;
        self.prepare_rules(self.config(), Some(database))
    }

    /// Загружает уже установленную базу GeoIP.
    pub fn load_geoip(&self, path: &Path) -> EngineResult<()> {
        self.prepare_geoip(path)?.apply();
        Ok(())
    }

    fn prepare_rules(
        &self,
        config: Arc<RootConfig>,
        database: Option<GeoIpDatabase>,
    ) -> EngineResult<PreparedReload<'_>> {
        let context = CompileContext {
            geoip: database.clone().or_else(|| self.geoip.lock().clone()),
        };
        let rules = RuleSet::from_config(&config, &context)?;
        let dpi = Plan::prepare(&config.network.dpi)?;
        Ok(PreparedReload {
            engine: self,
            routing_dns: crate::routing::RoutingDns::prepare(&config),
            config,
            rules,
            dpi,
            database,
        })
    }
}

impl PreparedReload<'_> {
    /// Настройки, для которых уже собраны правила.
    pub fn config(&self) -> &RootConfig {
        &self.config
    }

    /// Публикует готовые правила после успешной записи и отзывает устаревшие соединения.
    pub fn apply(self) {
        let engine = self.engine;
        if let Some(database) = self.database {
            *engine.geoip.lock() = Some(database);
        }
        engine.routing_dns.install(self.routing_dns);
        engine
            .router
            .install_rules(self.rules, self.config.routing.mode);
        if engine.state().profile().is_none() {
            let active = self
                .config
                .active()
                .map(|p| p.id.clone().into())
                .unwrap_or_else(penguin_core::id::OutboundId::direct);
            engine.router.set_active(active);
        }
        let count = engine.router.rule_count();
        engine.outbounds.dpi.install(self.dpi);
        engine.config.send_replace(self.config);
        let revoked = engine
            .flows
            .revise(|flow| engine.router.evaluate(flow).decision);
        if revoked > 0 {
            engine.events.emit(Event::log(
                LogLevel::Info,
                format!("соединений под изменёнными правилами пересоздаётся: {revoked}"),
            ));
        }
        engine.events.emit(Event::RulesReloaded { count });
        tracing::info!(count, "правила пересобраны");
    }
}
