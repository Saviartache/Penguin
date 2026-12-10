//! Один скомпилированный набор на группу, независимо от количества её серверов.

use std::collections::HashMap;
use std::sync::Arc;

use penguin_config::RootConfig;
use penguin_config::schema::routing::TunnelMode;
use penguin_config::schema::rule::{Condition, Leaf, RuleConfig};
use penguin_config::schema::{DomainStrategy, SubscriptionRouting};
use penguin_core::id::{OutboundId, RuleId};
use penguin_match::logic::Always;
use penguin_match::matcher::Matcher;
use penguin_match::target::MatchTarget;

use super::{CompileContext, Rule, RuleSet, compile};
use crate::{Decision, RouterError, RouterResult};

pub(super) type Groups = HashMap<OutboundId, Arc<Group>>;

pub(super) struct Group {
    rules: Vec<Rule>,
    before_manual: bool,
    /// GlobalProxy применяется только после обеих групп.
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
                let group = Group::compile(id, source, settings.rules_before_manual, ctx)?;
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
        let manual = self.rules.as_slice();
        let (first, second, fallback) = match self.subscriptions.get(active) {
            Some(g) if g.before_manual => (g.rules.as_slice(), manual, Some(&g.fallback)),
            Some(g) => (manual, g.rules.as_slice(), Some(&g.fallback)),
            None => (manual, &[][..], None),
        };
        first.iter().chain(second).chain(fallback)
    }

    pub(crate) fn needs_ip(&self, active: &OutboundId, target: &MatchTarget<'_>) -> bool {
        let Some(group) = self.subscriptions.get(active) else {
            return false;
        };
        let Some(end) = group.before_lookup else {
            return false;
        };
        (group.before_manual || self.first_match(target).is_none())
            && !group.rules[..end].iter().any(|r| r.matches(target))
    }
}

impl Group {
    fn compile(
        id: &str,
        source: &SubscriptionRouting,
        before_manual: bool,
        ctx: &CompileContext,
    ) -> RouterResult<Self> {
        let mut rules = Vec::new();
        let mut first_ip = None;
        for (index, item) in source.rules.iter().enumerate().filter(|(_, r)| r.enabled) {
            let when = item
                .condition()
                .map_err(|e| RouterError::rule(id, e.to_string()))?;
            if uses_ip(&when) {
                first_ip.get_or_insert(rules.len());
            }
            let config = RuleConfig {
                id: format!("subscription/{id}/{index}"),
                name: item.name.clone(),
                priority: if before_manual { i32::MIN } else { i32::MAX },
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
            name: "Остальной трафик подписки".into(),
            priority: i32::MAX,
            condition: Box::new(Always),
            action: if source.global_proxy {
                Decision::ActiveTunnel
            } else {
                Decision::Direct
            },
        };
        Ok(Self {
            rules,
            before_manual,
            fallback,
            before_lookup,
        })
    }
}

fn uses_ip(condition: &Condition) -> bool {
    match condition {
        Condition::Leaf(Leaf::DestIp(_)) => true,
        Condition::Any { any } => any.iter().any(uses_ip),
        _ => false,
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
