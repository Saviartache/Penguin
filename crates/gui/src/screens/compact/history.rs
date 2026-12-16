//! История скоростей на общей шкале двух направлений.

use crate::app::state::{Connection, GRAPH_POINTS};
use penguin_core::stats::Throughput;
use uikit::widgets::TraceData;

/// Мелкие пакеты не должны заполнять график целиком.
const MIN_SCALE: u64 = 64 * 1024;

/// Один ряд графика без копирования замеров.
#[derive(Clone, Copy)]
pub(crate) struct History<'a> {
    connection: &'a Connection,
    scale: f32,
    incoming: bool,
}

impl<'a> History<'a> {
    /// Входящий и исходящий трафик с общим пиком за видимое окно.
    pub(crate) fn pair(connection: &'a Connection) -> [Self; 2] {
        let peak = connection.graph_scale();
        let scale = peak.down_bps.max(peak.up_bps).max(MIN_SCALE) as f32;
        [true, false].map(|incoming| Self {
            connection,
            scale,
            incoming,
        })
    }

    pub(crate) fn current(self) -> u64 {
        if self.connection.tunnel.is_active() {
            self.speed(self.connection.rate)
        } else {
            0
        }
    }

    fn speed(self, sample: Throughput) -> u64 {
        if self.incoming {
            sample.down_bps
        } else {
            sample.up_bps
        }
    }

    /// Высоты от старых замеров к новым. Корень сохраняет видимость слабого потока.
    pub(crate) fn levels(self) -> impl ExactSizeIterator<Item = f32> + DoubleEndedIterator + 'a {
        let samples = &self.connection.graph;
        let count = if self.connection.tunnel.is_active() {
            samples.len().clamp(1, GRAPH_POINTS)
        } else {
            1
        };
        let current = self.current();
        (0..count).map(move |index| {
            // Снимок состояния может обновить скорость раньше следующего замера.
            let rate = if index + 1 == count {
                current
            } else {
                self.speed(samples[samples.len() - count + index])
            };
            (rate as f32 / self.scale).sqrt()
        })
    }
}

impl TraceData for History<'_> {
    fn levels(&self) -> impl DoubleEndedIterator<Item = f32> {
        (*self).levels()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use penguin_core::id::ProfileId;
    use penguin_core::state::TunnelState;
    use penguin_core::stats::{Throughput, Traffic};

    fn connected() -> Connection {
        let mut connection = Connection::default();
        connection.set_tunnel(TunnelState::Connected {
            profile: ProfileId::new("home"),
            uptime_secs: 1,
        });
        connection
    }

    fn push(connection: &mut Connection, down_bps: u64, up_bps: u64) {
        connection.apply_throughput(Throughput { down_bps, up_bps }, Traffic::default(), 0);
    }

    #[test]
    fn both_series_follow_time_and_share_the_peak() {
        let mut connection = connected();
        push(&mut connection, MIN_SCALE, 0);
        push(&mut connection, 0, MIN_SCALE * 4);
        push(&mut connection, MIN_SCALE / 4, MIN_SCALE);
        let [down, up] = History::pair(&connection);
        assert!(down.levels().eq([0.5, 0.0, 0.25]));
        assert!(up.levels().rev().eq([0.5, 1.0, 0.0]));
    }

    #[test]
    fn empty_history_uses_the_current_rate_and_minimum_scale() {
        let mut connection = connected();
        connection.rate.down_bps = MIN_SCALE / 4;
        let [down, up] = History::pair(&connection);
        assert!(down.levels().eq([0.5]));
        assert!(up.levels().eq([0.0]));
    }

    #[test]
    fn a_fresh_rate_replaces_the_last_sample() {
        let mut connection = connected();
        push(&mut connection, MIN_SCALE, 0);
        push(&mut connection, 0, MIN_SCALE);
        connection.rate = Throughput {
            down_bps: MIN_SCALE / 4,
            up_bps: MIN_SCALE / 16,
        };
        let [down, up] = History::pair(&connection);
        assert!(down.levels().eq([1.0, 0.5]));
        assert!(up.levels().eq([0.0, 0.25]));
    }

    #[test]
    fn the_window_stays_ordered_after_wrapping() {
        let mut connection = connected();
        for i in 0..GRAPH_POINTS + 7 {
            push(&mut connection, (i as u64).pow(2), 0);
        }
        let [down, _] = History::pair(&connection);
        assert_eq!(down.levels().len(), GRAPH_POINTS);
        assert!(
            down.levels()
                .eq((7..GRAPH_POINTS + 7).map(|i| i as f32 / 256.0))
        );
    }

    #[test]
    fn an_inactive_tunnel_shows_one_zero_despite_samples() {
        let mut connection = Connection::default();
        push(&mut connection, MIN_SCALE, MIN_SCALE);
        push(&mut connection, MIN_SCALE, MIN_SCALE);
        for series in History::pair(&connection) {
            assert!(series.levels().eq([0.0]));
        }
    }
}
