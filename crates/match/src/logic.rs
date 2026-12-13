//! Комбинаторы «все», «любой», «не» для составных условий.

use crate::matcher::Matcher;
use crate::target::MatchTarget;

/// Все вложенные условия должны совпасть; пустой набор совпадает всегда.
pub struct All(pub Vec<Box<dyn Matcher>>);

/// Достаточно одного совпадения; пустой набор не совпадает никогда.
pub struct Any(pub Vec<Box<dyn Matcher>>);

/// Отрицание.
pub struct Not(pub Box<dyn Matcher>);

/// Совпадает всегда. Нужен как умолчание и как заглушка в тестах.
pub struct Always;

// Без IP для «всех» достаточно одного отказа, для «любого» одного совпадения.
fn combine_without_ip(
    parts: &[Box<dyn Matcher>],
    target: &MatchTarget<'_>,
    decisive: bool,
) -> Option<bool> {
    let mut result = Some(!decisive);
    for part in parts {
        match part.matches_without_ip(target) {
            Some(value) if value == decisive => return Some(value),
            None => result = None,
            Some(_) => {}
        }
    }
    result
}

impl Matcher for All {
    fn matches(&self, target: &MatchTarget<'_>) -> bool {
        self.0.iter().all(|matcher| matcher.matches(target))
    }

    fn matches_without_ip(&self, target: &MatchTarget<'_>) -> Option<bool> {
        combine_without_ip(&self.0, target, false)
    }

    fn describe(&self) -> String {
        if self.0.is_empty() {
            return "всегда".to_owned();
        }
        let parts: Vec<String> = self.0.iter().map(|m| m.describe()).collect();
        format!("({})", parts.join(" и "))
    }
}

impl Matcher for Any {
    fn matches(&self, target: &MatchTarget<'_>) -> bool {
        self.0.iter().any(|matcher| matcher.matches(target))
    }

    fn matches_without_ip(&self, target: &MatchTarget<'_>) -> Option<bool> {
        combine_without_ip(&self.0, target, true)
    }

    fn describe(&self) -> String {
        if self.0.is_empty() {
            return "никогда".to_owned();
        }
        let parts: Vec<String> = self.0.iter().map(|m| m.describe()).collect();
        format!("({})", parts.join(" или "))
    }
}

impl Matcher for Not {
    fn matches(&self, target: &MatchTarget<'_>) -> bool {
        !self.0.matches(target)
    }

    fn matches_without_ip(&self, target: &MatchTarget<'_>) -> Option<bool> {
        self.0.matches_without_ip(target).map(|value| !value)
    }

    fn describe(&self) -> String {
        format!("не {}", self.0.describe())
    }
}

impl Matcher for Always {
    fn matches(&self, _target: &MatchTarget<'_>) -> bool {
        true
    }

    fn describe(&self) -> String {
        "всегда".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::target;

    struct Fixed(bool);

    impl Matcher for Fixed {
        fn matches(&self, _target: &MatchTarget<'_>) -> bool {
            self.0
        }
        fn describe(&self) -> String {
            format!("{}", self.0)
        }
    }

    fn yes() -> Box<dyn Matcher> {
        Box::new(Fixed(true))
    }

    fn no() -> Box<dyn Matcher> {
        Box::new(Fixed(false))
    }

    #[test]
    fn all_requires_every_condition() {
        let target = target();
        assert!(All(vec![yes(), yes()]).matches(&target));
        assert!(!All(vec![yes(), no()]).matches(&target));
    }

    #[test]
    fn any_requires_one_condition() {
        let target = target();
        assert!(Any(vec![no(), yes()]).matches(&target));
        assert!(!Any(vec![no(), no()]).matches(&target));
    }

    #[test]
    fn empty_sets_are_identities() {
        let target = target();
        assert!(All(vec![]).matches(&target));
        assert!(!Any(vec![]).matches(&target));
    }

    #[test]
    fn not_inverts() {
        let target = target();
        assert!(Not(no()).matches(&target));
        assert!(!Not(yes()).matches(&target));
    }

    #[test]
    fn unknown_ip_needs_dns_only_when_it_can_change_the_result() {
        let mut target = target();
        target.destination_ip = None;
        let ip = || Box::new(crate::IpSet::parse(["192.0.2.0/24"]).unwrap());
        assert_eq!(
            All(vec![ip(), no()]).matches_without_ip(&target),
            Some(false)
        );
        assert_eq!(
            Any(vec![ip(), yes()]).matches_without_ip(&target),
            Some(true)
        );
        assert_eq!(All(vec![yes(), ip()]).matches_without_ip(&target), None);
        assert_eq!(Any(vec![no(), ip()]).matches_without_ip(&target), None);
        assert_eq!(Not(ip()).matches_without_ip(&target), None);
        let nested = Not(Box::new(Any(vec![ip(), yes()])));
        assert_eq!(nested.matches_without_ip(&target), Some(false));
    }

    #[test]
    fn nesting_works_to_any_depth() {
        let condition = Not(Box::new(All(vec![yes(), no()])));
        assert!(condition.matches(&target()));
    }

    #[test]
    fn description_reads_as_a_sentence() {
        let condition = All(vec![yes(), Box::new(Not(no()))]);
        assert_eq!(condition.describe(), "(true и не false)");
    }
}
