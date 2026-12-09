//! Проверка границ первой посылки, частичных записей и отмены.

mod stream {
    use std::sync::atomic::Ordering;

    use super::super::*;
    use crate::desync::recorder::Recorder;
    use crate::desync::{DEFAULT_TTL, DesyncConfig};

    fn plan(strategy: &str) -> Arc<Desync> {
        DesyncConfig {
            strategy: strategy.to_owned(),
            ..DesyncConfig::default()
        }
        .compile()
        .expect("настройки верны")
        .into()
    }

    fn name(buf: &[u8]) -> Option<&str> {
        std::str::from_utf8(buf.get(8..21)?).ok()
    }

    /// Приветствие с именем узла внутри — то, ради чего всё и заведено.
    fn hello() -> Vec<u8> {
        let mut payload = vec![0u8; 8];
        payload.extend_from_slice(b"rutracker.org");
        payload.extend_from_slice(&[0u8; 8]);
        payload
    }

    #[tokio::test]
    async fn the_name_is_cut_in_the_middle() {
        let mut stream = FirstFlight::sniffed(Recorder::new(), plan("multisplit"), name);
        stream.write_all(&hello()).await.expect("записалось");

        let pieces = stream.stream.payloads();
        assert_eq!(pieces.len(), 2, "имя обязано разъехаться по сегментам");
        assert!(pieces[0].ends_with(b"rutr"));
        assert!(pieces[1].starts_with(b"acker.org"));
        assert!(
            stream.stream.nodelay.get(),
            "без NODELAY куски склеятся в ядре"
        );
    }

    #[tokio::test]
    async fn only_the_first_flight_is_touched() {
        let mut stream = FirstFlight::sniffed(Recorder::new(), plan("multisplit"), name);
        stream.write_all(&hello()).await.expect("записалось");
        stream
            .write_all(b"GET / HTTP/1.1")
            .await
            .expect("записалось");

        let writes = stream.stream.writes();
        assert_eq!(writes.len(), 3);
        assert_eq!(writes[2].1, b"GET / HTTP/1.1".to_vec());
    }

    #[tokio::test]
    async fn disorder_lowers_the_ttl_of_the_first_piece_only() {
        let mut stream = FirstFlight::sniffed(Recorder::new(), plan("disorder"), name);
        stream.write_all(&hello()).await.expect("записалось");

        let writes = stream.stream.writes();
        assert_eq!(writes[0].0, 3, "первый кусок обязан не дойти");
        assert_eq!(writes[1].0, DEFAULT_TTL, "второй — дойти");
        assert_eq!(
            stream.stream.ttl().expect("TTL"),
            DEFAULT_TTL,
            "TTL не вернули: весь разговор уйдёт на три перехода"
        );
    }

    #[tokio::test]
    async fn a_payload_without_the_name_goes_whole() {
        let mut stream = FirstFlight::sniffed(Recorder::new(), plan("multisplit"), name);
        stream
            .write_all(b"nothing like it")
            .await
            .expect("записалось");
        assert_eq!(stream.stream.writes().len(), 1);
    }

    #[tokio::test]
    async fn a_piece_that_does_not_fit_at_once_is_written_to_the_end() {
        let mut stream = FirstFlight::sniffed(Recorder::slow(3), plan("multisplit"), name);
        let payload = hello();
        stream.write_all(&payload).await.expect("записалось");

        assert_eq!(
            stream.stream.bytes(),
            payload,
            "посылка обязана уйти целиком и по порядку"
        );
    }

    #[tokio::test]
    async fn cancelling_a_write_never_accepts_another_buffers_bytes() {
        let payload = hello();
        let mut stream = FirstFlight::sniffed(Recorder::new(), plan("disorder"), name);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let accepted = match Pin::new(&mut stream).poll_write(&mut cx, &payload) {
            Poll::Ready(Ok(n)) => n,
            Poll::Pending => 0,
            Poll::Ready(Err(err)) => panic!("{err}"),
        };
        stream.flush().await.expect("сброс");
        assert_eq!(stream.stream.ttl().expect("TTL"), DEFAULT_TTL);
        assert_eq!(stream.write(b"x").await.expect("запись"), 1);
        stream.shutdown().await.expect("закрытие");
        assert_eq!(stream.stream.bytes(), [&payload[..accepted], b"x"].concat());
    }

    #[tokio::test]
    async fn cancellation_during_the_pause_restores_the_original_ttl_on_drop() {
        let mut stream = FirstFlight::sniffed(Recorder::new(), plan("disorder"), name);
        let ttl = Arc::clone(&stream.stream.ttl);
        stream.stream.set_ttl(128).expect("TTL");
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let _ = stream.write(&hello()).await.expect("префикс");
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        assert_eq!(ttl.load(Ordering::Relaxed), 3);
        drop(stream);
        assert_eq!(ttl.load(Ordering::Relaxed), 128);
    }

    #[tokio::test]
    async fn failure_restores_ttl_and_never_resends_the_prefix() {
        let mut socket = Recorder::new();
        socket.fail = true;
        let mut stream = FirstFlight::sniffed(socket, plan("disorder"), name);
        let err = stream.write_all(&hello()).await.expect_err("сброс");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(stream.stream.ttl().expect("TTL"), DEFAULT_TTL);
        stream.stream.fail = false;
        assert!(stream.write_all(b"new").await.is_err());
        assert!(stream.stream.writes().is_empty());
    }

    #[tokio::test]
    async fn shutdown_drains_only_the_accepted_prefix() {
        let mut stream = FirstFlight::sniffed(Recorder::slow(2), plan("multisplit"), name);
        assert_eq!(stream.write(b"").await.expect("пусто"), 0);
        let payload = hello();
        let n = stream.write(&payload).await.expect("префикс");
        assert!(n > 0 && n < payload.len());
        stream.shutdown().await.expect("закрытие");
        assert_eq!(stream.stream.bytes(), &payload[..n]);
    }

    #[tokio::test]
    async fn an_unsupported_hop_limit_still_sends_all_data() {
        let mut socket = Recorder::new();
        socket.no_ttl = true;
        let mut stream = FirstFlight::sniffed(socket, plan("disorder"), name);
        stream.write_all(&hello()).await.expect("обычный разрез");
        assert_eq!(stream.stream.writes().len(), 2);
        assert_eq!(stream.stream.bytes(), hello());
    }

    #[tokio::test]
    async fn partial_tls_is_flushed_before_read_or_shutdown() {
        use tokio::io::AsyncReadExt;

        for action in ["read", "flush", "shutdown"] {
            let mut stream = FirstFlight::sniffed(Recorder::slow(1), plan("multisplit"), name);
            let bytes = [22, 3, 1, 0, 100, 1];
            stream.write_all(&bytes).await.expect("префикс");
            assert!(stream.stream.bytes().is_empty());
            match action {
                "read" => assert_eq!(stream.read(&mut [0]).await.expect("чтение"), 0),
                "flush" => stream.flush().await.expect("сброс"),
                _ => stream.shutdown().await.expect("закрытие"),
            }
            assert_eq!(stream.stream.bytes(), bytes);
        }
    }

    #[tokio::test]
    async fn tls_arriving_in_pieces_is_split_on_an_earlier_segment() {
        let mut payload = vec![22, 3, 1, 6, 0, 1, 0, 5, 252];
        payload.extend_from_slice(b"example.org");
        payload.resize(1541, 0);
        for cut in [1, 3, 5, 8, 15, 1400] {
            let mut stream = FirstFlight::sniffed(Recorder::new(), plan("multisplit"), |buf| {
                std::str::from_utf8(buf.get(9..20)?).ok()
            });
            stream.write_all(&payload[..cut]).await.expect("начало");
            stream.write_all(&payload[cut..]).await.expect("конец");
            stream.flush().await.expect("сброс");
            assert_eq!(stream.stream.bytes(), payload);
            assert_eq!(stream.stream.writes()[0].1.len(), 12, "cut={cut}");
        }
    }

    #[tokio::test]
    async fn rustls_accepts_a_fragmented_hello_with_unchanged_handshake_bytes() {
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("версии")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let server = "example.org".try_into().expect("имя");
        let mut client = rustls::ClientConnection::new(config.into(), server).expect("клиент");
        let mut original = Vec::new();
        client.write_tls(&mut original).expect("ClientHello");
        let end = original.len();
        let plan = DesyncConfig {
            strategy: "tls_record".into(),
            split_pos: vec!["1".into(), "midsld".into()],
            ..DesyncConfig::default()
        }
        .compile()
        .expect("план");
        let mut direct = Recorder::new();
        crate::desync::write::send_first_flight(
            &mut direct,
            &plan,
            &original,
            None,
            Some("example.org"),
        )
        .await
        .expect("явная отправка");
        let mut stream = FirstFlight::sniffed(Recorder::slow(3), plan.into(), |buf| {
            let name = buf.windows(11).find(|s| *s == b"example.org")?;
            std::str::from_utf8(name).ok()
        });
        original.extend_from_slice(b"trailing");
        stream.write_all(&original).await.expect("запись");
        let sent = stream.stream.bytes();
        assert_eq!(&sent[..end + 10], direct.bytes());
        assert_eq!(&sent[end + 10..], b"trailing");
        let mut wire = &sent[..end + 10];
        let mut body = Vec::new();
        for _ in 0..3 {
            assert_eq!(wire[..3], original[..3]);
            let len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
            assert!(len > 0);
            body.extend_from_slice(&wire[5..5 + len]);
            wire = &wire[5 + len..];
        }
        assert!(wire.is_empty());
        assert_eq!(body, original[5..end]);
        let mut server = rustls::server::Acceptor::default();
        server.read_tls(&mut &sent[..end + 10]).expect("записи");
        let accepted = server.accept().expect("TLS").expect("ClientHello");
        assert_eq!(accepted.client_hello().server_name(), Some("example.org"));
    }

    #[tokio::test]
    async fn tls_records_skip_http_and_truncated_handshakes() {
        for data in [
            &b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"[..],
            &[22, 3, 1, 0, 100, 1, 0, 0, 96],
            &[22, 3, 1, 0, 4, 1, 0, 0, 96],
        ] {
            let mut stream =
                FirstFlight::sniffed(Recorder::new(), plan("tls_record"), |_| Some("example.org"));
            stream.write_all(data).await.expect("запись");
            stream.flush().await.expect("сброс");
            assert_eq!(stream.stream.writes(), vec![(DEFAULT_TTL, data.to_vec())]);
        }
    }
}
