//! Регистр Host в первом запросе HTTP/1. Тело, разделители и порт не меняются.

use std::ops::Range;

use penguin_core::dpi::HttpCase;

pub(super) struct Edit {
    field: usize,
    domain: Range<usize>,
    mode: HttpCase,
}

impl Edit {
    pub(super) fn detect(data: &[u8], host: &str, mode: HttpCase) -> Option<Self> {
        if mode == HttpCase::Preserve || !data.first()?.is_ascii_uppercase() {
            return None;
        }
        let end = data.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&data[..end]).ok()?;
        let mut lines = head.split("\r\n");
        let request = lines.next()?;
        if !request.ends_with(" HTTP/1.1") && !request.ends_with(" HTTP/1.0") {
            return None;
        }
        let mut edit = None;
        for line in lines {
            let (field, value) = line.split_once(':')?;
            if field.trim() != field || field.eq_ignore_ascii_case("authorization") {
                return None;
            }
            if !field.eq_ignore_ascii_case("host") {
                continue;
            }
            let name = value.trim().split(':').next()?;
            if edit.is_some() || !std::ptr::eq(name, host) || !host.is_ascii() {
                return None;
            }
            let start = name.as_ptr().addr() - data.as_ptr().addr();
            edit = Some(Self {
                field: field.as_ptr().addr() - data.as_ptr().addr(),
                domain: start..start + name.len(),
                mode,
            });
        }
        edit
    }

    pub(super) fn end(&self) -> usize {
        self.domain.end
    }

    pub(super) fn apply(self, bytes: &mut [u8]) {
        if matches!(self.mode, HttpCase::Header | HttpCase::Both) {
            bytes[self.field..self.field + 4].make_ascii_lowercase();
        }
        if matches!(self.mode, HttpCase::Domain | HttpCase::Both) {
            for (i, byte) in bytes[self.domain].iter_mut().enumerate() {
                if i % 2 == 0 {
                    byte.make_ascii_uppercase();
                } else {
                    byte.make_ascii_lowercase();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::desync::recorder::Recorder;
    use crate::desync::{Desync, FirstFlight};
    use penguin_core::dpi::{DpiSettings, DpiStrategy};

    fn sniff(buf: &[u8]) -> Option<&str> {
        let (_, tail) = std::str::from_utf8(buf).ok()?.split_once("Host: ")?;
        tail.get(..11)
    }

    #[tokio::test]
    async fn only_host_changes_even_when_the_cut_precedes_it() {
        let request = b"GET /example.org HTTP/1.1\r\nHost: example.org:80\r\n\r\nexample.org";
        for (case, expected) in [
            (HttpCase::Preserve, "Host: example.org"),
            (HttpCase::Header, "host: example.org"),
            (HttpCase::Domain, "Host: ExAmPlE.OrG"),
            (HttpCase::Both, "host: ExAmPlE.OrG"),
        ] {
            for strategy in [DpiStrategy::Multisplit, DpiStrategy::TlsRecord] {
                let plan = Desync::from_settings(&DpiSettings {
                    enabled: true,
                    strategy,
                    split_pos: vec!["1".into()],
                    ..Default::default()
                })
                .expect("план");
                let mut stream = FirstFlight::sniffed(Recorder::slow(3), Arc::new(plan), sniff)
                    .with_http_case(case);
                stream.write_all(request).await.expect("запись");
                stream.write_all(request).await.expect("повтор");
                let mut bytes =
                    format!("GET /example.org HTTP/1.1\r\n{expected}:80\r\n\r\nexample.org")
                        .into_bytes();
                bytes.extend_from_slice(request);
                assert_eq!(stream.stream.bytes(), bytes);
            }
        }
    }

    #[test]
    fn ambiguous_and_authorized_requests_are_left_alone() {
        for suffix in ["Host: other.org\r\n", "Authorization: test\r\n", " bad\r\n"] {
            let request = format!("GET / HTTP/1.1\r\nHost: example.org\r\n{suffix}\r\n");
            let bytes = request.as_bytes();
            assert!(Edit::detect(bytes, sniff(bytes).expect("имя"), HttpCase::Both).is_none());
        }
    }
}
