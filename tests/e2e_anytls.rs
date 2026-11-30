use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use sing::tls::{TlsClientOptions, TlsServerOptions, UtlsFingerprint};
use sing::uot::{MAGIC_ADDRESS, UotConn, UotRequest};
use sing::{
    ArcPacketConn, AsyncPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr,
    SystemDialer, TlsClientConnector, TlsServerAcceptor,
};
use sing_anytls::{
    AnyTlsClient, AnyTlsClientOptions, AnyTlsHandler, AnyTlsMultiService, AnyTlsService,
    AnyTlsServiceOptions, DEFAULT_PADDING_SCHEME, PADDING_CHECK_MARK, PaddingFactory,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn generate_self_signed_tls() -> (Arc<dyn TlsServerAcceptor>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["anytls.example.org".to_string()]).unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.key_pair.serialize_pem().into_bytes();
    let acceptor = TlsServerOptions {
        cert_pem: cert_pem.clone(),
        key_pem,
        ..Default::default()
    }
    .build()
    .unwrap();
    (acceptor, cert_pem)
}

struct TestAnyTlsHandler {
    observed_users: parking_lot::Mutex<Vec<String>>,
}

#[async_trait]
impl AnyTlsHandler<String> for TestAnyTlsHandler {
    async fn on_tcp_stream(
        &self,
        _cancel: CancelToken,
        mut stream: BoxStream,
        _source: Socksaddr,
        destination: Socksaddr,
        user: Option<String>,
    ) -> io::Result<()> {
        if let Some(u) = user {
            self.observed_users.lock().push(u);
        }
        if destination.fqdn() == Some(MAGIC_ADDRESS) {
            let req = UotRequest::read_from(&mut stream).await?;
            let uot_conn = UotConn::new(stream, req);
            let mut pkt = PacketBuf::with_size(2048);
            while let Ok(dst) = uot_conn.read_packet(&mut pkt).await {
                let mut reply = b"uot:".to_vec();
                reply.extend_from_slice(pkt.bytes());
                uot_conn.write_packet(PacketBuf::from(reply), &dst).await?;
                pkt = PacketBuf::with_size(2048);
            }
            return Ok(());
        }
        if destination.port == 9 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "port 9 rejected by policy",
            ));
        }
        if destination.port == 19 {
            let mut hello = [0u8; 5];
            stream.read_exact(&mut hello).await?;
            let mut burst = vec![0u8; 40_000];
            for (i, b) in burst.iter_mut().enumerate() {
                *b = (i & 0xff) as u8;
            }
            stream.write_all(&burst).await?;
            stream.shutdown().await?;
            return Ok(());
        }

        // Standard echo handler
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await?;
        }
        stream.shutdown().await?;
        Ok(())
    }
}

struct ServerFirstFallbackHandler;

#[async_trait]
impl AnyTlsHandler<()> for ServerFirstFallbackHandler {
    async fn on_tcp_stream(
        &self,
        _cancel: CancelToken,
        mut stream: BoxStream,
        _source: Socksaddr,
        _destination: Socksaddr,
        _user: Option<()>,
    ) -> io::Result<()> {
        let mut peek = [0u8; 4];
        stream.read_exact(&mut peek).await?;
        let mut reply = b"fallback:".to_vec();
        reply.extend_from_slice(&peek);
        stream.write_all(&reply).await?;
        stream.shutdown().await
    }
}

#[derive(Clone)]
struct CountingDialer {
    inner: SystemDialer,
    dials: Arc<AtomicUsize>,
}

#[async_trait]
impl Dialer for CountingDialer {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        self.inner.dial_stream(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.inner.listen_packet(cancel, destination).await
    }
}

#[test]
fn test_h_padding_factory_scheme_and_negative_stop() {
    let default_factory = PaddingFactory::new(DEFAULT_PADDING_SCHEME).unwrap();
    assert_eq!(default_factory.stop, 8);
    assert_eq!(default_factory.generate_handshake_padding_size(), 30);
    let pkt2 = default_factory.generate_record_payload_sizes(2);
    assert!(pkt2.contains(&PADDING_CHECK_MARK));

    let infinite = PaddingFactory::new(b"stop=-1\n0=12-12\n1=64-128").unwrap();
    assert_eq!(infinite.stop, u32::MAX);
    assert_eq!(infinite.generate_handshake_padding_size(), 12);
}

#[tokio::test]
async fn test_h_anytls_multiuser_custom_padding_reuse_uot_and_synack_err() {
    let (acceptor, cert_pem) = generate_self_signed_tls();
    let custom_padding = b"stop=6\n0=48-48\n1=128-256\n2=70000-70010,c,256-512\n3=256-512".to_vec();
    let handler = Arc::new(TestAnyTlsHandler {
        observed_users: parking_lot::Mutex::new(Vec::new()),
    });

    let service = AnyTlsMultiService::new(AnyTlsServiceOptions {
        padding_scheme: custom_padding,
        handler: handler.clone(),
        fallback_handler: None,
    })
    .unwrap();
    service
        .update_users(
            &["alice".to_string(), "bob".to_string()],
            &["pw-alice-secret".to_string(), "pw-bob-secret".to_string()],
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = Socksaddr::from(listener.local_addr().unwrap());
    let server_cancel = CancelToken::new();
    let srv_cancel_clone = server_cancel.clone();
    let svc_clone = Arc::clone(&service);
    let acc_clone = Arc::clone(&acceptor);

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = srv_cancel_clone.cancelled() => break,
                r = listener.accept() => match r {
                    Ok(v) => v,
                    Err(_) => break,
                }
            };
            let (tcp, peer) = accepted;
            let acc = Arc::clone(&acc_clone);
            let svc = Arc::clone(&svc_clone);
            let tok = srv_cancel_clone.child();
            tokio::spawn(async move {
                if let Ok(tls_conn) = acc.accept(&tok, Box::new(tcp)).await {
                    let box_stream: BoxStream = tls_conn;
                    let _ = svc
                        .new_connection(tok, box_stream, Socksaddr::from(peer))
                        .await;
                }
            });
        }
    });

    // Build client using BoringSSL uTLS Chrome fingerprint to verify cross-TLS-engine interop too!
    let tls_client: Arc<dyn TlsClientConnector> = TlsClientOptions {
        server_name: "anytls.example.org".to_string(),
        root_pem_certs: vec![cert_pem],
        utls_fingerprint: Some(UtlsFingerprint::Chrome),
        ..Default::default()
    }
    .build()
    .unwrap();

    let dials = Arc::new(AtomicUsize::new(0));
    let counting_dialer = Arc::new(CountingDialer {
        inner: SystemDialer::default(),
        dials: Arc::clone(&dials),
    });

    let client = AnyTlsClient::new(AnyTlsClientOptions {
        password: "pw-bob-secret".to_string(),
        client_metadata: "sing-anytls-rs/0.2.0".to_string(),
        dialer: counting_dialer,
        tls_connector: tls_client,
        server_address: server_addr,
        idle_session_check_interval: Duration::from_secs(30),
        idle_session_timeout: Duration::from_secs(30),
        min_idle_session: 1,
        disable_reuse: false,
    })
    .unwrap();

    let cancel = CancelToken::new();

    // 1. Sequential echo across oversized 70KB padding records + >64KB frame boundary (reusing 1 TLS session)
    for &sz in &[1usize, 1024, 65535, 65536, 200 * 1024] {
        let mut stream = client
            .dial_stream(&cancel, &Socksaddr::parse("echo.example:443"))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..sz).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let (mut rd, mut wr) = tokio::io::split(&mut stream);
        let mut received = vec![0u8; sz];
        let (w_res, r_res) = tokio::join!(
            async {
                wr.write_all(&payload).await?;
                wr.shutdown().await
            },
            rd.read_exact(&mut received)
        );
        w_res.unwrap();
        r_res.unwrap();
        assert_eq!(received, payload, "mismatch at payload size {sz}");
        drop(stream);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        dials.load(Ordering::Relaxed),
        1,
        "expected session reuse across sequential streams"
    );
    assert!(
        handler
            .observed_users
            .lock()
            .iter()
            .all(|u| u == "bob"),
        "expected authenticated user bob"
    );

    // 2. Read buffered burst after peer FIN (`TestReadAfterPeerClose` parity)
    {
        let mut stream = client
            .dial_stream(&cancel, &Socksaddr::parse("burst.example:19"))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut got = Vec::with_capacity(40_000);
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got.len(), 40_000);
        for (i, &b) in got.iter().enumerate() {
            assert_eq!(b, (i & 0xff) as u8);
        }
    }

    // 3. Server stream error surfaced via `CMD_SYNACK` (`TestHandshakeFailure` parity)
    {
        let mut stream = client
            .dial_stream(&cancel, &Socksaddr::parse("reject.example:9"))
            .await
            .unwrap();
        let mut b = [0u8; 8];
        let err = stream
            .read(&mut b)
            .await
            .expect_err("expected remote error via CMD_SYNACK");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(err.to_string().contains("port 9 rejected"));
    }

    // 4. UDP-over-TCP (`listen_packet` <-> `UotConn`)
    {
        let pkt_conn = client
            .listen_packet(&cancel, &Socksaddr::parse("8.8.8.8:53"))
            .await
            .unwrap();
        let target = Socksaddr::parse("8.8.8.8:53");
        pkt_conn
            .write_packet(PacketBuf::from(&b"dns-ping"[..]), &target)
            .await
            .unwrap();
        let mut rx = PacketBuf::with_size(512);
        let from = pkt_conn.read_packet(&mut rx).await.unwrap();
        assert_eq!(from, target);
        assert_eq!(rx.bytes(), b"uot:dns-ping");
        pkt_conn.close().await.unwrap();
    }

    client.close();
    server_cancel.cancel();
}

#[tokio::test]
async fn test_h_anytls_short_prologue_fallback_replay() {
    struct NoopHandler;
    #[async_trait]
    impl AnyTlsHandler<()> for NoopHandler {
        async fn on_tcp_stream(
            &self,
            _cancel: CancelToken,
            _stream: BoxStream,
            _source: Socksaddr,
            _destination: Socksaddr,
            _user: Option<()>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    let service = AnyTlsService::new(
        "real-password",
        AnyTlsServiceOptions {
            padding_scheme: Vec::new(),
            handler: Arc::new(NoopHandler),
            fallback_handler: Some(Arc::new(ServerFirstFallbackHandler)),
        },
    )
    .unwrap();

    // Send only 4 bytes ("GET ") — far fewer than 32-byte SHA256 hash — and verify
    // `new_connection` does NOT block waiting for 32 bytes and replays all 4 bytes to fallback!
    let (mut client_side, server_side) = tokio::io::duplex(4096);
    let svc = Arc::clone(&service);
    let srv_task = tokio::spawn(async move {
        svc.new_connection(
            CancelToken::new(),
            Box::new(server_side),
            Socksaddr::parse("127.0.0.1:54321"),
        )
        .await
    });

    client_side.write_all(b"GET ").await.unwrap();
    let mut out = Vec::new();
    client_side.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"fallback:GET ");
    srv_task.await.unwrap().unwrap();
}
