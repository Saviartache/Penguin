//! `Router`: кэш, затем правила по порядку, затем умолчание режима. Состояние
//! в [`arc_swap::ArcSwap`] — замена целиком без блокировок на чтении.

use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use penguin_config::RootConfig;
use penguin_config::schema::routing::{RoutingConfig, TunnelMode};
use penguin_core::id::OutboundId;

use crate::cache::DecisionCache;
use crate::context::FlowContext;
use crate::decision::{Decision, ResolvedDecision, Verdict};
use crate::error::RouterResult;
use crate::ruleset::{CompileContext, RuleSet};

/// Маршрутизатор.
pub struct Router {
    current: ArcSwap<Snapshot>,
}

// Поздний результат старого поиска не должен попасть в кэш новых правил.
struct Snapshot {
    rules: Arc<RuleSet>,
    mode: TunnelMode,
    active: OutboundId,
    cache: DecisionCache,
}

impl Snapshot {
    fn new(rules: Arc<RuleSet>, mode: TunnelMode, active: OutboundId) -> Self {
        Self {
            rules,
            mode,
            active,
            cache: DecisionCache::new(),
        }
    }

    fn evaluate(&self, flow: &FlowContext) -> Verdict {
        if let Some((rule, _)) = self
            .rules
            .checks(&self.active, flow)
            .find(|(_, matched)| *matched)
        {
            return Verdict::by_rule(
                rule.action.resolve(&self.active),
                rule.id.clone(),
                &rule.name,
            );
        }
        Verdict::by_mode(default_decision(self.mode, &self.active))
    }
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let current = self.current.load();
        f.debug_struct("Router")
            .field("mode", &current.mode)
            .field("rules", &current.rules.len())
            .finish()
    }
}

impl Router {
    /// Собирает ручные правила и маршруты, привязанные к профилям подписок.
    pub fn from_config(
        config: &RootConfig,
        active: OutboundId,
        ctx: &CompileContext,
    ) -> RouterResult<Self> {
        let rules = RuleSet::from_config(config, ctx)?;
        Ok(Self::from_rules(rules, config.routing.mode, active))
    }

    /// Собирает маршрутизатор из настроек.
    pub fn new(
        config: &RoutingConfig,
        active: OutboundId,
        ctx: &CompileContext,
    ) -> RouterResult<Self> {
        let rules = RuleSet::compile(config, ctx)?;
        Ok(Self::from_rules(rules, config.mode, active))
    }

    /// Маршрутизатор без правил: всё уходит по умолчанию режима.
    pub fn passthrough(mode: TunnelMode, active: OutboundId) -> Self {
        Self::from_rules(RuleSet::empty(), mode, active)
    }

    fn from_rules(rules: RuleSet, mode: TunnelMode, active: OutboundId) -> Self {
        Self {
            current: ArcSwap::from_pointee(Snapshot::new(Arc::new(rules), mode, active)),
        }
    }

    /// Заменяет набор правил на лету.
    pub fn replace_rules(&self, config: &RoutingConfig, ctx: &CompileContext) -> RouterResult<()> {
        let rules = RuleSet::compile(config, ctx)?;
        self.install_rules(rules, config.mode);
        Ok(())
    }

    /// Публикует проверенные правила без повторной компиляции.
    pub fn install_rules(&self, rules: RuleSet, mode: TunnelMode) {
        let rules = Arc::new(rules);
        self.current
            .rcu(|old| Snapshot::new(Arc::clone(&rules), mode, old.active.clone()));
    }

    /// Меняет активный профиль.
    pub fn set_active(&self, active: OutboundId) {
        self.current
            .rcu(|old| Snapshot::new(Arc::clone(&old.rules), old.mode, active.clone()));
    }

    /// Текущий режим.
    pub fn mode(&self) -> TunnelMode {
        self.current.load().mode
    }

    /// Активный профиль.
    pub fn active(&self) -> OutboundId {
        self.current.load().active.clone()
    }

    /// Сколько правил в наборе.
    pub fn rule_count(&self) -> usize {
        let current = self.current.load();
        current.rules.for_profile(&current.active).count()
    }

    /// Нужен ли адрес для проверки личного правила или категории подписки.
    pub fn needs_ip(&self, flow: &FlowContext) -> bool {
        if flow.destination_ip().is_some() || flow.domain().is_none() {
            return false;
        }
        let current = self.current.load();
        current
            .rules
            .needs_ip(&current.active, &flow.as_match_target())
    }

    /// Выбирает адрес первого подходящего правила, сохраняя порядок DNS внутри правила.
    pub fn choose_ip(&self, flow: &FlowContext, addresses: &[IpAddr]) -> Option<IpAddr> {
        let first = *addresses.first()?;
        if addresses.len() == 1 {
            return Some(first);
        }
        let current = self.current.load();
        let mut target = flow.as_match_target();
        target.destination_ip = None;
        for (rule, use_ip) in current.rules.ordered_rules(&current.active, Some(target)) {
            if !use_ip {
                target.destination_ip = None;
                if rule.matches(&target) {
                    return Some(first);
                }
                continue;
            }
            for &address in addresses {
                target.destination_ip = Some(address);
                if rule.matches(&target) {
                    return Some(address);
                }
            }
        }
        Some(first)
    }

    /// Снимок текущего набора правил.
    pub fn rule_set(&self) -> arc_swap::Guard<Arc<RuleSet>> {
        arc_swap::Guard::from_inner(Arc::clone(&self.current.load().rules))
    }

    /// Кэш решений пуст. Для диагностики и тестов.
    pub fn cache_is_empty(&self) -> bool {
        self.current.load().cache.is_empty()
    }

    /// Решение по соединению.
    pub fn resolve(&self, flow: &FlowContext) -> Verdict {
        let current = self.current.load();
        if let Some(cached) = current.cache.get(flow) {
            return cached.cached();
        }
        let verdict = current.evaluate(flow);
        current.cache.insert(flow, &verdict);
        verdict
    }

    /// Решение без обращения к кэшу — им пользуется экран проверки.
    pub fn evaluate(&self, flow: &FlowContext) -> Verdict {
        self.current.load().evaluate(flow)
    }

    /// Сбрасывает кэш решений.
    pub fn invalidate(&self) {
        self.current
            .rcu(|old| Snapshot::new(Arc::clone(&old.rules), old.mode, old.active.clone()));
    }
}

/// Решение для соединения, не подошедшего ни под одно правило.
pub fn default_decision(mode: TunnelMode, active: &OutboundId) -> ResolvedDecision {
    Decision::from(mode).resolve(active)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use penguin_config::schema::rule::RuleConfig;
    use penguin_core::network::Network;
    use penguin_process::identity::ProcessIdentity;
    use serde_json::json;

    use super::*;
    use crate::decision::Reason;

    fn router(mode: TunnelMode, rules: serde_json::Value) -> Router {
        let rules: Vec<RuleConfig> = serde_json::from_value(rules).expect("правила разбираются");
        let config = RoutingConfig {
            mode,
            rules,
            ..RoutingConfig::default()
        };
        Router::new(&config, OutboundId::new("home"), &CompileContext::default())
            .expect("собирается")
    }

    fn flow(destination: &str, domain: Option<&str>, process: Option<&str>) -> FlowContext {
        let destination: SocketAddr = destination.parse().expect("адрес");
        let mut flow = FlowContext::to_address(
            Network::Tcp,
            "127.0.0.1:50000".parse().expect("адрес"),
            destination,
        );
        if let Some(name) = domain {
            flow = flow.with_domain(penguin_core::address::Address::domain(name));
        }
        if let Some(path) = process {
            flow = flow.with_process(ProcessIdentity::new(1, path));
        }
        flow
    }

    #[test]
    fn tunnel_mode_sends_everything_to_the_tunnel() {
        let router = router(TunnelMode::Tunnel, json!([]));
        let verdict = router.resolve(&flow("1.2.3.4:443", None, None));
        assert_eq!(
            verdict.decision,
            ResolvedDecision::Tunnel(OutboundId::new("home"))
        );
        assert!(matches!(verdict.reason, Reason::Mode));
    }

    #[test]
    fn direct_mode_sends_everything_direct() {
        let router = router(TunnelMode::Direct, json!([]));
        assert_eq!(
            router.resolve(&flow("1.2.3.4:443", None, None)).decision,
            ResolvedDecision::Direct
        );
    }

    #[test]
    fn block_mode_refuses_everything_unlisted() {
        let router = router(
            TunnelMode::Block,
            json!([{ "id": "лан", "when": { "dest_ip": ["192.168.0.0/16"] }, "action": "direct" }]),
        );
        assert_eq!(
            router.resolve(&flow("1.2.3.4:443", None, None)).decision,
            ResolvedDecision::Block
        );
        assert_eq!(
            router.resolve(&flow("192.168.1.1:80", None, None)).decision,
            ResolvedDecision::Direct
        );
    }

    #[test]
    fn rules_beat_the_mode() {
        let router = router(
            TunnelMode::Tunnel,
            json!([{ "id": "лан", "when": { "dest_ip": ["192.168.0.0/16"] }, "action": "direct" }]),
        );
        assert_eq!(
            router
                .resolve(&flow("192.168.1.1:443", None, None))
                .decision,
            ResolvedDecision::Direct
        );
        assert_eq!(
            router.resolve(&flow("8.8.8.8:443", None, None)).decision,
            ResolvedDecision::Tunnel(OutboundId::new("home"))
        );
    }

    #[test]
    fn allowlist_and_blocklist_coexist_in_one_set() {
        let router = router(
            TunnelMode::Tunnel,
            json!([
                {
                    "id": "патчи-стима",
                    "priority": -10,
                    "action": { "tunnel": {} },
                    "when": { "all": [
                        { "process_name": ["steam.exe"] },
                        { "domain_suffix": ["steamcontent.com"] }
                    ]}
                },
                {
                    "id": "игры-мимо",
                    "action": "direct",
                    "when": { "process_name": ["steam.exe", "cs2.exe"] }
                }
            ]),
        );

        let patch = router.resolve(&flow(
            "1.2.3.4:443",
            Some("cdn.steamcontent.com"),
            Some("c:/steam/steam.exe"),
        ));
        assert_eq!(
            patch.decision,
            ResolvedDecision::Tunnel(OutboundId::new("home"))
        );

        let game = router.resolve(&flow("5.6.7.8:27015", None, Some("c:/steam/steam.exe")));
        assert_eq!(game.decision, ResolvedDecision::Direct);
    }

    #[test]
    fn verdict_names_the_rule() {
        let router = router(
            TunnelMode::Tunnel,
            json!([{ "id": "r1", "name": "Локальная сеть", "when": { "dest_ip": ["10.0.0.0/8"] }, "action": "direct" }]),
        );
        let verdict = router.resolve(&flow("10.1.2.3:443", None, None));
        assert_eq!(verdict.reason.to_string(), "правило «Локальная сеть»");
    }

    #[test]
    fn second_lookup_comes_from_the_cache() {
        let router = router(TunnelMode::Tunnel, json!([]));
        let first = router.resolve(&flow("1.2.3.4:443", None, None));
        let second = router.resolve(&flow("1.2.3.4:443", None, None));
        assert!(matches!(first.reason, Reason::Mode));
        assert!(matches!(second.reason, Reason::Cached(_)));
        assert_eq!(first.decision, second.decision);
    }

    #[test]
    fn changing_rules_clears_the_cache() {
        let router = router(TunnelMode::Tunnel, json!([]));
        router.resolve(&flow("1.2.3.4:443", None, None));

        let rules: Vec<RuleConfig> = serde_json::from_value(json!([
            { "id": "всё-напрямую", "when": { "dest_ip": ["0.0.0.0/0"] }, "action": "direct" }
        ]))
        .expect("правила разбираются");
        let config = RoutingConfig {
            mode: TunnelMode::Tunnel,
            rules,
            ..RoutingConfig::default()
        };
        router
            .replace_rules(&config, &CompileContext::default())
            .expect("правила заменены");

        let verdict = router.resolve(&flow("1.2.3.4:443", None, None));
        assert_eq!(verdict.decision, ResolvedDecision::Direct);
    }

    #[test]
    fn a_late_direct_decision_cannot_bypass_a_new_block_policy() {
        let router = router(TunnelMode::Direct, json!([]));
        let flow = flow("1.2.3.4:443", None, None);
        let in_flight = router.current.load();
        let old_verdict = in_flight.evaluate(&flow);

        router.install_rules(RuleSet::empty(), TunnelMode::Block);
        in_flight.cache.insert(&flow, &old_verdict);

        assert_eq!(router.resolve(&flow).decision, ResolvedDecision::Block);
    }

    #[test]
    fn switching_profile_redirects_active_tunnel_rules() {
        let router = router(TunnelMode::Tunnel, json!([]));
        assert_eq!(
            router.resolve(&flow("1.2.3.4:443", None, None)).decision,
            ResolvedDecision::Tunnel(OutboundId::new("home"))
        );

        router.set_active(OutboundId::new("office"));
        assert_eq!(
            router.resolve(&flow("1.2.3.4:443", None, None)).decision,
            ResolvedDecision::Tunnel(OutboundId::new("office"))
        );
    }

    #[test]
    fn unknown_process_falls_back_to_the_mode() {
        let router = router(
            TunnelMode::Tunnel,
            json!([{ "id": "r1", "when": { "process_name": ["app.exe"] }, "action": "direct" }]),
        );
        let verdict = router.resolve(&flow("1.2.3.4:443", None, None));
        assert_eq!(
            verdict.decision,
            ResolvedDecision::Tunnel(OutboundId::new("home"))
        );
    }

    #[test]
    fn block_rules_work() {
        let router = router(
            TunnelMode::Tunnel,
            json!([{ "id": "реклама", "when": { "domain_keyword": ["doubleclick"] }, "action": "block" }]),
        );
        let verdict = router.resolve(&flow("1.2.3.4:443", Some("ad.doubleclick.net"), None));
        assert_eq!(verdict.decision, ResolvedDecision::Block);
    }
}
