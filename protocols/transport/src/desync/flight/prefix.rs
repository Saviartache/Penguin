//! Префикс до последнего разреза. Остаток пишет сам вызывающий, без копии.

use std::collections::VecDeque;

use penguin_core::dpi::HttpCase;

use super::http::Edit;
use crate::desync::{Desync, Step, Strategy};

// TLSPlaintext, RFC 8446 §5.1.
const HEADER: usize = 5;
const MAX_FRAGMENT: usize = 1 << 14;
pub(super) const LIMIT: usize = MAX_FRAGMENT + HEADER;

pub(super) struct Prefix {
    pub(super) bytes: Vec<u8>,
    pub(super) steps: VecDeque<Step>,
    pub(super) consumed: usize,
}

impl Prefix {
    pub(super) fn prepare(
        buf: &[u8],
        plan: &Desync,
        sniff: fn(&[u8]) -> Option<&str>,
        http_case: HttpCase,
    ) -> Option<Self> {
        let payload = &buf[..buf.len().min(LIMIT)];
        let host = sniff(payload)?;
        let edit = Edit::detect(payload, host, http_case);
        let mut steps = if plan.strategy() == Strategy::TlsRecord {
            if edit.is_none() {
                return Self::records(payload, plan, Some(host));
            }
            vec![Step::Chunk(0..payload.len())]
        } else {
            plan.steps(payload, Some(host), false)
        };
        let Step::Chunk(last) = steps.pop()? else {
            return None;
        };
        let consumed = edit
            .as_ref()
            .map_or(last.start, |e| last.start.max(e.end()));
        if consumed == 0 {
            return None;
        }
        let mut bytes = payload[..consumed].to_vec();
        if let Some(edit) = edit {
            edit.apply(&mut bytes);
            if last.start < consumed {
                steps.push(Step::Chunk(last.start..consumed));
            }
        }
        Some(Self {
            bytes,
            steps: steps.into(),
            consumed,
        })
    }

    pub(super) fn records(payload: &[u8], plan: &Desync, host: Option<&str>) -> Option<Self> {
        let [22, 3, 1..=3, hi, lo, 1, 0, h, l, ..] = *payload else {
            return None;
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if len > MAX_FRAGMENT || len != usize::from(u16::from_be_bytes([h, l])) + 4 {
            return None;
        }
        let hello = payload.get(HEADER..HEADER + len)?;
        let mut steps = plan.steps(hello, host, false);
        let Step::Chunk(last) = steps.last()? else {
            return None;
        };
        let cut = last.start;
        if cut == 0 {
            return None;
        }
        let mut bytes = Vec::with_capacity(cut + HEADER * steps.len());
        for step in &mut steps {
            if let Step::Chunk(piece) = step {
                let start = bytes.len();
                bytes.extend_from_slice(&payload[..3]);
                bytes.extend_from_slice(&u16::try_from(piece.len()).ok()?.to_be_bytes());
                if piece.start < cut {
                    bytes.extend_from_slice(&hello[piece.clone()]);
                }
                *piece = start..bytes.len();
            }
        }
        Some(Self {
            bytes,
            steps: steps.into(),
            consumed: HEADER + cut,
        })
    }
}
