//! Один скомпилированный набор на группу, независимо от количества её серверов.

use std::collections::HashMap;
use std::sync::Arc;

use penguin_config::RootConfig;
use penguin_config::schema::routing::TunnelMode;
use penguin_config::schema::rule::RuleConfig;
use penguin_config::schema::{DomainStrategy, SubscriptionRouting};
use penguin_core::id::{OutboundId, RuleId};
use penguin_match::logic::Always;
use penguin_match::matcher::Matcher;
use penguin_match::target::MatchTarget;

use super::{CompileContext, Rule, RuleSet, compile};
use crate::{Decision, FlowContext, RouterError, RouterResult};

pub(super) type Groups = HashMap<OutboundId, Arc<Group>>;

pub(super) struct Group {
    rules: Vec<Rule>,
    before_manual: bool,
    /// Явный выбор пользователя либо GlobalProxy после всех правил.
    fallback: Rule,
    /// До этого индекса в правилах подписки достаточно одного имени.
    before_lookup: Option<usize>,
}

impl RuleSet {
    /// Собирает ручные правила и привязывает правила подписок к их профилям.
    pub fn from_config(config: &RootConfig, ctx: &CompileContext) -> RouterResult<Self> {
        let mut set = Self::compile(&config.routing, ctx)?;
        if config.routing.mode == TunnelMode::Block {
            return Ok(set);
        }
        let mut groups = HashMap::new();
        for (id, settings) in &config.subscriptions {
            if settings.use_routing
                && let Some(source) = &settings.routing
            {
                let group = Group::compile(
                    id,
                    source,
                    settings.rules_before_manual,
                    settings.fallback_override,
                    ctx,
                )?;
                groups.insert(id, Arc::new(group));
            }
        }
        for profile in &config.profiles {
            if let Some(group) = profile.subscription.as_ref().and_then(|id| groups.get(id)) {
                set.subscriptions
                    .insert(profile.id.clone().into(), Arc::clone(group));
            }
        }
        Ok(set)
    }

    /// Порядок проверки для выбранного сервера с учётом его подписки.
    pub fn for_profile(&self, active: &OutboundId) -> impl Iterator<Item = &Rule> {
        self.ordered_rules(active, None).map(|(rule, _)| rule)
    }

    pub(crate) fn checks<'a>(
        &'a self,
        active: &OutboundId,
        flow: &'a FlowContext,
    ) -> impl Iterator<Item = (&'a Rule, bool)> {
        let target = flow.as_match_target();
        let mut domain = target;
        domain.destination_ip = None;
        let from_dns = !flow.sniffed && flow.resolved_ip.is_some() && target.domain.is_some();
        self.ordered_rules(active, from_dns.then_some(domain))
            .map(move |(rule, use_ip)| {
                let matched = rule.matches(if use_ip { &target } else { &domain });
                (rule, matched)
            })
    }

    // Учитывать ли дополнительный адрес для каждого правила. Проверку стратегии
    // откладываем до подписки, чтобы совпавшее исключение не обходило её категории.
    pub(crate) fn ordered_rules<'a>(
        &'a self,
        active: &OutboundId,
        domain: Option<MatchTarget<'a>>,
    ) -> impl Iterator<Item = (&'a Rule, bool)> {
        let (first, group, last) = self.ordered_groups(active);
        let categories = group.into_iter().flat_map(move |g| {
            let use_ip = domain.is_none_or(|target| g.needs_ip(&target));
            g.rules.iter().map(move |rule| (rule, use_ip))
        });
        first
            .iter()
            .map(|r| (r, true))
            .chain(categories)
            .chain(last.iter().map(|r| (r, true)))
            .chain(group.map(|g| (&g.fallback, true)))
    }

    fn ordered_groups(&self, active: &OutboundId) -> (&[Rule], Option<&Group>, &[Rule]) {
        let group = self.subscriptions.get(active).map(Arc::as_ref);
        let split = if group.is_some_and(|g| g.before_manual) {
            self.pinned_len
        } else {
            self.rules.len()
        };
        let (first, last) = self.rules.split_at(split);
        (first, group, last)
    }

    pub(crate) fn needs_ip(&self, active: &OutboundId, target: &MatchTarget<'_>) -> bool {
        let (first, group, last) = self.ordered_groups(active);
        let lookup = group.and_then(|g| g.before_lookup);
        if !self.uses_ip && lookup.is_none() {
            return false;
        }
        if let Some(needed) = manual_lookup(first, target) {
            return needed;
        }
        if let Some(group) = group {
            if lookup.is_some() {
                return group.needs_ip(target);
            }
            if last.is_empty() || group.rules.iter().any(|r| r.matches(target)) {
                return false;
            }
        }
        manual_lookup(last, target).unwrap_or(false)
    }
}

// Если ни одно правило не подошло, очередь переходит к следующей группе.
fn manual_lookup(rules: &[Rule], target: &MatchTarget<'_>) -> Option<bool> {
    rules
        .iter()
        .find_map(|rule| match rule.condition.matches_without_ip(target) {
            Some(false) => None,
            Some(true) => Some(false),
            None => Some(true),
        })
}

impl Group {
    fn needs_ip(&self, target: &MatchTarget<'_>) -> bool {
        self.before_lookup
            .is_some_and(|end| !self.rules[..end].iter().any(|r| r.matches(target)))
    }

    fn compile(
        id: &str,
        source: &SubscriptionRouting,
        before_manual: bool,
        fallback_override: Option<TunnelMode>,
        ctx: &CompileContext,
    ) -> RouterResult<Self> {
        let mut rules = Vec::new();
        let mut first_ip = None;
        for (index, item) in source.rules.iter().enumerate().filter(|(_, r)| r.enabled) {
            let when = item
                .condition()
                .map_err(|e| RouterError::rule(id, e.to_string()))?;
            if when.uses_ip() {
                first_ip.get_or_insert(rules.len());
            }
            let config = RuleConfig {
                id: format!("subscription/{id}/{index}"),
                name: item.name.clone(),
                priority: if before_manual { i32::MIN } else { i32::MAX },
                pinned: false,
                enabled: true,
                action: item.action.clone(),
                when,
            };
            let mut rule = compile::compile_rule(&config, ctx)
                .map_err(|_| RouterError::rule(&config.id, "некорректное условие подписки"))?;
            rule.condition = Box::new(Category(item.name.clone(), rule.condition));
            rules.push(rule);
        }
        let before_lookup = match source.strategy {
            DomainStrategy::AsIs => None,
            DomainStrategy::IpIfNonMatch => first_ip.map(|_| rules.len()),
            DomainStrategy::IpOnDemand => first_ip,
        };
        let fallback = Rule {
            id: RuleId::new(format!("subscription/{id}/default")),
            name: if fallback_override.is_some() {
                "Всё остальное (мой выбор)"
            } else {
                "Всё остальное (провайдер)"
            }
            .into(),
            pinned: false,
            priority: i32::MAX,
            condition: Box::new(Always),
            action: Decision::from(fallback_override.unwrap_or_else(|| source.fallback_mode())),
        };
        Ok(Self {
            rules,
            before_manual,
            fallback,
            before_lookup,
        })
    }
}

// Диагностика и IPC должны показывать категорию, не тысячи префиксов.
struct Category(String, Box<dyn Matcher>);

impl Matcher for Category {
    fn matches(&self, target: &MatchTarget<'_>) -> bool {
        self.1.matches(target)
    }

    fn describe(&self) -> String {
        self.0.clone()
    }
}

#[cfg(test)]
mod tests;
