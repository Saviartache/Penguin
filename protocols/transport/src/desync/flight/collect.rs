//! Собирает лишь начальную запись TLS и только до ближайшего чтения или сброса.

use std::sync::Arc;

use penguin_core::dpi::HttpCase;

use super::prefix::{LIMIT, Prefix};
use super::{Desync, Step};

pub(super) struct Collector {
    pub(super) plan: Arc<Desync>,
    pub(super) sniff: fn(&[u8]) -> Option<&str>,
    pub(super) http_case: HttpCase,
    pub(super) pending: Vec<u8>,
}

pub(super) enum Start {
    Collect,
    Plain,
    Send(Prefix),
}

impl Collector {
    pub(super) fn push(&mut self, buf: &[u8]) -> Start {
        let accepted = self.pending.len();
        let data = if accepted == 0 {
            buf
        } else {
            self.pending
                .extend_from_slice(&buf[..buf.len().min(LIMIT - accepted)]);
            &self.pending
        };
        if incomplete_tls(data) {
            if accepted == 0 {
                self.pending.extend_from_slice(buf);
            }
            return Start::Collect;
        }
        let Some(mut prefix) = Prefix::prepare(data, &self.plan, self.sniff, self.http_case) else {
            if accepted == 0 {
                return Start::Plain;
            }
            self.pending.truncate(accepted);
            return Start::Send(self.take_plain());
        };
        // Разрез может лежать ещё в прошлом вызове write. Уже принятый хвост
        // в этом случае отправляем сами, новые байты остаются у вызывающего.
        if prefix.consumed < accepted {
            let start = prefix.bytes.len();
            prefix
                .bytes
                .extend_from_slice(&data[prefix.consumed..accepted]);
            prefix
                .steps
                .push_back(Step::Chunk(start..prefix.bytes.len()));
        }
        prefix.consumed = prefix.consumed.saturating_sub(accepted);
        Start::Send(prefix)
    }

    pub(super) fn take_plain(&mut self) -> Prefix {
        let bytes = std::mem::take(&mut self.pending);
        Prefix {
            steps: [Step::Chunk(0..bytes.len())].into(),
            bytes,
            consumed: 0,
        }
    }
}

fn incomplete_tls(data: &[u8]) -> bool {
    match data {
        [22] | [22, 3] | [22, 3, 1..=3] | [22, 3, 1..=3, _] => true,
        [22, 3, 1..=3, hi, lo, rest @ ..] => {
            let len = usize::from(u16::from_be_bytes([*hi, *lo])) + 5;
            len <= LIMIT && data.len() < len && matches!(rest, [] | [1, ..])
        }
        _ => false,
    }
}
