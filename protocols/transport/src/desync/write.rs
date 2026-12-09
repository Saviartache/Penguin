//! Сама отправка первой посылки по плану: разрез, перестановка, ложная копия.
//!
//! Опирается на `TCP_NODELAY` (иначе ядро склеит куски) и смену TTL на живом сокете.
//! TTL читается ядром при отправке пакета, поэтому перед возвратом TTL нужна пауза
//! ([`FOOLING_PAUSE`](crate::desync::plan::FOOLING_PAUSE)).

use std::io;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::desync::plan::{Desync, Step};

/// Соединение, у которого можно менять TTL.
///
/// Типаж вместо [`TcpStream`] ради тестов без сети.
pub trait TtlStream: AsyncWrite + Unpin + Send {
    /// Текущий TTL исходящих пакетов.
    fn ttl(&self) -> io::Result<u32>;

    /// Меняет TTL исходящих пакетов.
    fn set_ttl(&self, ttl: u32) -> io::Result<()>;

    /// Включает или выключает склейку мелких посылок.
    fn set_nodelay(&self, on: bool) -> io::Result<()>;
}

impl TtlStream for TcpStream {
    fn ttl(&self) -> io::Result<u32> {
        TcpStream::ttl(self)
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        TcpStream::set_ttl(self, ttl)
    }

    fn set_nodelay(&self, on: bool) -> io::Result<()> {
        TcpStream::set_nodelay(self, on)
    }
}

/// Отправляет первую посылку по плану.
///
/// `decoy` — ложная посылка от протокола (см. [`crate::desync`]); `host` — имя узла для
/// ориентиров. Если TTL нельзя прочитать или понизить, ложная посылка пропускается.
/// При ошибке восстановления TTL соединение нужно закрыть.
pub async fn send_first_flight<S: TtlStream>(
    stream: &mut S,
    plan: &Desync,
    payload: &[u8],
    decoy: Option<&[u8]>,
    host: Option<&str>,
) -> io::Result<()> {
    if plan.is_disabled() {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }

    stream.set_nodelay(true)?;
    if plan.strategy() == super::Strategy::TlsRecord {
        return super::flight::send_records(stream, plan, payload, host).await;
    }

    let mut socket = TtlGuard {
        stream,
        original: None,
    };
    let result = run(&mut socket, plan, payload, decoy, host).await;
    socket.restore()?;
    result
}

struct TtlGuard<'a, S: TtlStream> {
    stream: &'a mut S,
    original: Option<u32>,
}

impl<S: TtlStream> TtlGuard<'_, S> {
    fn lower(&mut self, ttl: u32) {
        if let Ok(original) = self.stream.ttl()
            && ttl < original
            && self.stream.set_ttl(ttl).is_ok()
        {
            self.original = Some(original);
        } else {
            tracing::debug!("TTL не понижен, ложная посылка пропущена");
        }
    }

    fn restore(&mut self) -> io::Result<()> {
        if let Some(ttl) = self.original {
            self.stream.set_ttl(ttl)?;
            self.original = None;
        }
        Ok(())
    }
}

impl<S: TtlStream> Drop for TtlGuard<'_, S> {
    fn drop(&mut self) {
        if self.restore().is_err() {
            tracing::warn!("не удалось вернуть TTL при прерывании отправки");
        }
    }
}

async fn run<S: TtlStream>(
    socket: &mut TtlGuard<'_, S>,
    plan: &Desync,
    payload: &[u8],
    decoy: Option<&[u8]>,
    host: Option<&str>,
) -> io::Result<()> {
    for step in plan.steps(payload, host, decoy.is_some()) {
        match step {
            Step::Fool => socket.lower(plan.ttl()),
            Step::Restore => socket.restore()?,
            Step::Decoy => {
                if let Some(decoy) = decoy
                    && socket.original.is_some()
                {
                    socket.stream.write_all(decoy).await?;
                    socket.stream.flush().await?;
                }
            }
            Step::Chunk(piece) => {
                socket.stream.write_all(&payload[piece]).await?;
                socket.stream.flush().await?;
            }
            Step::Pause(pause) => tokio::time::sleep(pause).await,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desync::plan::{DEFAULT_TTL, DesyncConfig};
    use crate::desync::recorder::Recorder;

    fn plan(strategy: &str, split: &[&str]) -> Desync {
        DesyncConfig {
            strategy: strategy.to_owned(),
            split_pos: split.iter().map(|s| (*s).to_owned()).collect(),
            ..DesyncConfig::default()
        }
        .compile()
        .expect("настройки верны")
    }

    #[tokio::test]
    async fn cancellation_and_write_failure_restore_the_actual_ttl() {
        let plan = plan("disorder", &["2"]);
        let mut socket = Recorder::new();
        socket.set_ttl(128).expect("исходный TTL");
        let mut send = Box::pin(send_first_flight(&mut socket, &plan, b"hello", None, None));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        drop(send);
        assert_eq!(socket.writes(), [(3, b"he".to_vec())]);
        assert_eq!(socket.ttl().expect("TTL"), 128);

        socket.fail = true;
        let err = send_first_flight(&mut socket, &plan, b"hello", None, None)
            .await
            .expect_err("сброс");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(socket.ttl().expect("TTL"), 128);
    }

    #[tokio::test]
    async fn unavailable_ttl_skips_decoys_and_keeps_real_splits() {
        for strategy in ["disorder", "fakedsplit"] {
            for unknown in [true, false] {
                let mut socket = Recorder::new();
                socket.set_ttl(128).expect("исходный TTL");
                socket.unknown_ttl = unknown;
                socket.no_ttl = !unknown;
                let plan = plan(strategy, &["2"]);
                send_first_flight(&mut socket, &plan, b"real", Some(b"decoy"), None)
                    .await
                    .expect("обычный разрез");
                assert_eq!(
                    socket.writes(),
                    [(128, b"re".to_vec()), (128, b"al".to_vec())]
                );
                socket.unknown_ttl = false;
                assert_eq!(socket.ttl().expect("TTL"), 128);
            }
        }
    }

    #[tokio::test]
    async fn failed_restore_stops_before_the_remaining_data() {
        let mut socket = Recorder::new();
        socket.fail_restore = true;
        let result =
            send_first_flight(&mut socket, &plan("disorder", &["2"]), b"hello", None, None).await;
        assert_eq!(result.expect_err("TTL").kind(), io::ErrorKind::Unsupported);
        assert_eq!(socket.writes(), [(3, b"he".to_vec())]);
    }

    #[tokio::test]
    async fn without_a_plan_the_payload_goes_in_one_piece() {
        let mut socket = Recorder::new();
        send_first_flight(&mut socket, &Desync::disabled(), b"hello", None, None)
            .await
            .expect("записалось");
        assert_eq!(socket.payloads(), vec![b"hello".to_vec()]);
        assert!(!socket.nodelay.get(), "склейку не трогали");
    }

    #[tokio::test]
    async fn multisplit_cuts_the_payload_where_asked() {
        let mut socket = Recorder::new();
        send_first_flight(
            &mut socket,
            &plan("multisplit", &["2"]),
            b"hello",
            None,
            None,
        )
        .await
        .expect("записалось");
        assert_eq!(socket.payloads(), vec![b"he".to_vec(), b"llo".to_vec()]);
        assert!(socket.nodelay.get(), "без NODELAY склеится");
    }

    #[tokio::test]
    async fn disorder_sends_the_first_piece_with_a_short_ttl() {
        let mut socket = Recorder::new();
        send_first_flight(&mut socket, &plan("disorder", &["2"]), b"hello", None, None)
            .await
            .expect("записалось");

        let writes = socket.writes();
        assert_eq!(writes.len(), 2);
        assert_eq!(writes[0], (3, b"he".to_vec()));
        assert_eq!(writes[1], (DEFAULT_TTL, b"llo".to_vec()));
        assert_eq!(socket.ttl().expect("TTL"), DEFAULT_TTL, "TTL не вернули");
    }

    #[tokio::test]
    async fn disorder_without_a_cut_does_not_kill_the_only_piece() {
        let mut socket = Recorder::new();
        send_first_flight(
            &mut socket,
            &plan("disorder", &["99"]),
            b"hello",
            None,
            None,
        )
        .await
        .expect("записалось");
        assert_eq!(socket.writes(), vec![(DEFAULT_TTL, b"hello".to_vec())]);
    }

    #[tokio::test]
    async fn a_fake_goes_first_and_with_a_short_ttl() {
        let mut socket = Recorder::new();
        send_first_flight(
            &mut socket,
            &plan("fake", &[]),
            b"real",
            Some(b"decoy"),
            None,
        )
        .await
        .expect("записалось");

        assert_eq!(
            socket.writes(),
            vec![(3, b"decoy".to_vec()), (DEFAULT_TTL, b"real".to_vec())]
        );
    }

    #[tokio::test]
    async fn a_fake_is_repeated_as_many_times_as_asked() {
        let plan = DesyncConfig {
            strategy: "fake".to_owned(),
            repeats: 3,
            ..DesyncConfig::default()
        }
        .compile()
        .expect("настройки верны");

        let mut socket = Recorder::new();
        send_first_flight(&mut socket, &plan, b"real", Some(b"decoy"), None)
            .await
            .expect("записалось");
        assert_eq!(socket.writes().len(), 4);
    }

    #[tokio::test]
    async fn without_a_decoy_the_fake_phase_is_simply_skipped() {
        let mut socket = Recorder::new();
        send_first_flight(&mut socket, &plan("fake", &[]), b"real", None, None)
            .await
            .expect("записалось");
        assert_eq!(socket.payloads(), vec![b"real".to_vec()]);
    }

    #[tokio::test]
    async fn fakedsplit_does_both() {
        let mut socket = Recorder::new();
        send_first_flight(
            &mut socket,
            &plan("fakedsplit", &["2"]),
            b"hello",
            Some(b"decoy"),
            None,
        )
        .await
        .expect("записалось");

        assert_eq!(
            socket.payloads(),
            vec![b"decoy".to_vec(), b"he".to_vec(), b"llo".to_vec()]
        );
    }

    #[tokio::test]
    async fn the_cut_is_measured_from_the_host_inside_the_payload() {
        let mut socket = Recorder::new();
        let payload = b"....www.google.com....";
        send_first_flight(
            &mut socket,
            &plan("multisplit", &["midsld"]),
            payload,
            None,
            Some("www.google.com"),
        )
        .await
        .expect("записалось");

        let pieces = socket.payloads();
        assert_eq!(pieces.len(), 2);
        assert_eq!(pieces[0], b"....www.goo".to_vec());
        assert_eq!(pieces[1], b"gle.com....".to_vec());
    }
}
