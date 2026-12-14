//! Разность соседних замеров задержки в пределах одного сеанса.

use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub(super) struct Jitter {
    serial: u64,
    started: Option<Instant>,
    last: Option<(Instant, u32)>,
    delta: Option<u32>,
}

impl Jitter {
    pub(super) fn reset(&mut self) {
        *self = Self {
            serial: self.serial,
            ..Self::default()
        };
    }

    pub(super) fn start(&mut self, now: Instant) -> Option<u64> {
        if self.started.is_some_and(|start| now - start < INTERVAL) {
            return None;
        }
        self.started = Some(now);
        self.serial = self.serial.wrapping_add(1);
        Some(self.serial)
    }

    pub(super) fn finish(&mut self, serial: u64, now: Instant, rtt: Option<u32>) -> bool {
        let Some(started) = self.started.filter(|_| serial == self.serial) else {
            return false;
        };
        let current = rtt.filter(|_| now - started <= INTERVAL * 2);
        self.delta = self.fresh(now).zip(current).map(|(a, b)| a.abs_diff(b));
        self.last = current.map(|value| (now, value));
        true
    }

    pub(super) fn millis(&self, now: Instant) -> Option<u32> {
        self.fresh(now).and(self.delta)
    }

    // После сна или сворачивания пропущенные замеры не образуют пару.
    fn fresh(&self, now: Instant) -> Option<u32> {
        let (at, value) = self.last?;
        (now - at <= INTERVAL * 2).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_samples_are_unsigned_and_a_failure_breaks_the_pair() {
        let mut jitter = Jitter::default();
        let mut now = Instant::now();
        for (rtt, expected) in [
            (Some(80), None),
            (Some(55), Some(25)),
            (Some(55), Some(0)),
            (None, None),
            (Some(0), None),
            (Some(u32::MAX), Some(u32::MAX)),
        ] {
            let serial = jitter.start(now).unwrap();
            assert!(jitter.finish(serial, now, rtt));
            assert_eq!(jitter.millis(now), expected);
            assert_eq!(jitter.start(now + INTERVAL / 2), None);
            now += INTERVAL;
        }
    }

    #[test]
    fn old_samples_and_interrupted_requests_are_discarded() {
        let mut jitter = Jitter::default();
        let now = Instant::now();
        let old = jitter.start(now).unwrap();
        jitter.reset();
        let current = jitter.start(now).unwrap();
        assert!(!jitter.finish(old, now, Some(99)));
        assert!(jitter.finish(current, now, Some(42)));
        assert_eq!(jitter.millis(now), None);
        let next = now + INTERVAL;
        let serial = jitter.start(next).unwrap();
        assert!(jitter.finish(serial, next, Some(52)));
        assert_eq!(jitter.millis(next), Some(10));

        let resumed = next + INTERVAL * 3;
        assert_eq!(jitter.millis(resumed), None);
        let serial = jitter.start(resumed).unwrap();
        assert!(jitter.finish(serial, resumed, Some(60)));
        assert_eq!(jitter.millis(resumed), None);
    }
}
