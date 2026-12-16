//! Одна загрузка за раз. Повторный вход в IPC не повторяет действия запуска.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use penguin_config::RootConfig;
use penguin_config::schema::SubscriptionSettings;

const LEAD_SECS: u64 = 120;
const RETRY: Duration = Duration::from_secs(300);
const FIRST_RETRY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Refresh {
    Regular,
    Early { deadline: u64 },
    Recovery { now: u64 },
}

struct Attempt {
    last: Instant,
    recheck: Option<u64>,
    recovery_wait: Duration,
}

#[derive(Default)]
pub(crate) struct Schedule {
    pub started: bool,
    pub opening: BTreeSet<String>,
    pub ping: BTreeSet<String>,
    pub connect: Option<String>,
    attempted: BTreeMap<String, Attempt>,
    pub serial: u64,
    pub running: Option<uikit::task::Handle>,
    pub target: Option<String>,
    pub pending: Option<Change>,
    pub forgetting: bool,
}

pub(crate) enum Change {
    Refresh {
        id: String,
        count: usize,
        rotated: bool,
    },
    Remove(String),
}

impl Schedule {
    pub fn start(&mut self, config: &RootConfig, now: u64) {
        self.started = true;
        for (id, policy) in &config.subscriptions {
            if policy.update_on_open || policy.due(now) {
                self.opening.insert(id.clone());
            }
            if policy.ping_on_open {
                self.ping.insert(id.clone());
            }
            if policy.connect_on_open {
                self.connect = Some(id.clone());
            }
        }
    }

    pub fn begin(&mut self, id: &str, refresh: Refresh, clock: Instant) {
        let previous = self.attempted.get(id);
        let recheck = match refresh {
            Refresh::Regular => None,
            Refresh::Early { deadline } => Some(deadline),
            Refresh::Recovery { now } => previous
                .and_then(|attempt| attempt.recheck)
                .filter(|&deadline| deadline > now),
        };
        let recovery_wait = if matches!(refresh, Refresh::Recovery { .. }) {
            previous
                .filter(|attempt| clock.saturating_duration_since(attempt.last) < RETRY * 2)
                .map_or(Duration::ZERO, |attempt| attempt.recovery_wait * 2)
                .clamp(FIRST_RETRY, RETRY)
        } else {
            Duration::ZERO
        };
        self.attempted.insert(
            id.to_owned(),
            Attempt {
                last: clock,
                recheck,
                recovery_wait,
            },
        );
    }

    pub fn finished(&mut self, id: &str, clock: Instant) {
        self.opening.remove(id);
        if let Some(attempt) = self.attempted.get_mut(id) {
            attempt.last = clock;
        }
    }

    pub fn rotated(&mut self, id: &str) {
        if let Some(attempt) = self.attempted.get_mut(id) {
            attempt.recheck = None;
            attempt.recovery_wait = FIRST_RETRY;
        }
    }

    pub fn forget(&mut self, id: &str) {
        self.attempted.remove(id);
        self.opening.remove(id);
        self.ping.remove(id);
    }

    pub fn can_recover(&self, id: &str, clock: Instant) -> bool {
        self.attempted.get(id).is_none_or(|attempt| {
            clock.saturating_duration_since(attempt.last) >= attempt.recovery_wait
        })
    }

    fn ready(&self, id: &str, clock: Instant) -> bool {
        self.attempted
            .get(id)
            .is_none_or(|attempt| clock.saturating_duration_since(attempt.last) >= RETRY)
    }

    pub fn active_due(
        &self,
        id: &str,
        policy: &SubscriptionSettings,
        now: u64,
        clock: Instant,
    ) -> Option<Refresh> {
        if !policy.auto_update {
            return None;
        }
        // Поставщик может выдавать прежний UUID вплоть до границы интервала.
        if let Some(deadline) = self.attempted.get(id).and_then(|a| a.recheck)
            && now >= deadline
        {
            return Some(Refresh::Regular);
        }
        if !self.ready(id, clock) || !policy.due(now.saturating_add(LEAD_SECS)) {
            return None;
        }
        if policy.due(now) {
            return Some(Refresh::Regular);
        }
        let deadline = policy
            .updated_at
            .saturating_add(u64::from(policy.interval_hours) * 3600);
        Some(Refresh::Early { deadline })
    }

    pub fn next(&self, config: &RootConfig, now: u64, clock: Instant) -> Option<String> {
        if let Some(id) = &self.connect
            && self.opening.contains(id)
            && config.subscriptions.contains_key(id)
            && self.ready(id, clock)
        {
            return Some(id.clone());
        }
        config.subscriptions.iter().find_map(|(id, policy)| {
            ((self.opening.contains(id) || policy.due(now)) && self.ready(id, clock))
                .then(|| id.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_rechecks_on_the_original_deadline_after_failure_or_unchanged_response() {
        let clock = Instant::now();
        let mut policy = SubscriptionSettings {
            updated_at: 10,
            ..Default::default()
        };
        let mut schedule = Schedule::default();
        assert_eq!(schedule.active_due("a", &policy, 3489, clock), None);
        let preview = schedule.active_due("a", &policy, 3490, clock).unwrap();
        assert_eq!(preview, Refresh::Early { deadline: 3610 });
        schedule.begin("a", preview, clock);
        assert_eq!(schedule.active_due("a", &policy, 3609, clock), None);
        let due = Some(Refresh::Regular);
        assert_eq!(schedule.active_due("a", &policy, 3610, clock), due);
        policy.updated_at = 3500;
        assert_eq!(schedule.active_due("a", &policy, 3609, clock), None);
        assert_eq!(schedule.active_due("a", &policy, 3610, clock), due);
        schedule.rotated("a");
        assert_eq!(schedule.active_due("a", &policy, 3610, clock), None);
    }

    #[test]
    fn stalled_retries_back_off_per_group_and_reset_after_recovery() {
        let mut clock = Instant::now();
        let mut schedule = Schedule::default();
        let recovery = Refresh::Recovery { now: 10 };
        for delay in [60, 120, 240, 300, 300] {
            assert!(schedule.can_recover("a", clock));
            schedule.begin("a", recovery, clock);
            assert!(schedule.can_recover("b", clock));
            clock += Duration::from_secs(delay - 1);
            assert!(!schedule.can_recover("a", clock));
            clock += Duration::from_secs(1);
        }
        clock += Duration::from_secs(600);
        schedule.begin("a", recovery, clock);
        assert!(schedule.can_recover("a", clock + Duration::from_secs(60)));
    }

    #[test]
    fn independent_deadlines_and_failures_do_not_starve_other_groups() {
        let mut config = RootConfig::default();
        config
            .subscriptions
            .entry("a".into())
            .or_default()
            .updated_at = 10;
        let b = config.subscriptions.entry("b".into()).or_default();
        b.auto_update = false;
        b.update_on_open = true;
        let mut schedule = Schedule::default();
        let clock = Instant::now();
        schedule.start(&config, 3610);
        assert_eq!(schedule.next(&config, 3610, clock).as_deref(), Some("a"));
        schedule.begin("a", Refresh::Regular, clock);
        assert_eq!(schedule.next(&config, 3610, clock).as_deref(), Some("b"));
        schedule.opening.clear();
        assert!(schedule.next(&config, 3610, clock).is_none());
        let later = clock + Duration::from_secs(300);
        assert_eq!(schedule.next(&config, 3910, later).as_deref(), Some("a"));
    }
}
