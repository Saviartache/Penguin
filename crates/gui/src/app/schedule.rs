//! Одна загрузка за раз. Повторный вход в IPC не повторяет действия запуска.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use penguin_config::RootConfig;

#[derive(Default)]
pub(crate) struct Schedule {
    pub started: bool,
    pub opening: BTreeSet<String>,
    pub ping: BTreeSet<String>,
    pub connect: Option<String>,
    pub attempted: BTreeMap<String, Instant>,
    pub serial: u64,
    pub running: Option<iced::task::Handle>,
    pub target: Option<String>,
    pub pending: Option<Change>,
    pub forgetting: bool,
    pub notice: u64,
}

pub(crate) enum Change {
    Refresh { id: String, count: usize },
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

    pub fn next(&self, config: &RootConfig, now: u64, clock: Instant) -> Option<String> {
        let ready = |id: &String| {
            self.attempted.get(id).is_none_or(|last| {
                clock.saturating_duration_since(*last) >= Duration::from_secs(300)
            })
        };
        if let Some(id) = &self.connect
            && self.opening.contains(id)
            && config.subscriptions.contains_key(id)
            && ready(id)
        {
            return Some(id.clone());
        }
        config.subscriptions.iter().find_map(|(id, policy)| {
            ((self.opening.contains(id) || policy.due(now)) && ready(id)).then(|| id.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        schedule.attempted.insert("a".into(), clock);
        assert_eq!(schedule.next(&config, 3610, clock).as_deref(), Some("b"));
        schedule.opening.clear();
        assert!(schedule.next(&config, 3610, clock).is_none());
        let later = clock + Duration::from_secs(300);
        assert_eq!(schedule.next(&config, 3910, later).as_deref(), Some("a"));
    }
}
