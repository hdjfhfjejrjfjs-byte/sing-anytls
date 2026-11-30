#![forbid(unsafe_code)]

//! `sing-anytls`: Pure-Rust Tokio async AnyTLS v2 client & server crate (`SagerNet/sing-anytls` parity).
//!
//! Implements:
//! - Configurable AnyTLS dynamic record padding (`PaddingFactory` + `DEFAULT_PADDING_SCHEME` +
//!   live `CMD_UPDATE_PADDING_SCHEME` server-to-client synchronization).
//! - Multiplexed `AnyTlsSession` & `AnyTlsStream` (`CMD_SETTINGS`, `CMD_SYN`, `CMD_PSH`, `CMD_FIN`,
//!   `CMD_SYNACK`, `CMD_HEART_REQUEST`/`RESPONSE`, `CMD_ALERT`, `CMD_WASTE`).
//! - `AnyTlsClient` with session pooling, idle cleanup, and UDP-over-TCP (`sing::uot`) integration.
//! - `AnyTlsService` and `AnyTlsMultiService<U>` with `SHA-256(password)` authentication and
//!   single-read non-blocking fallback replay (`CachedStream`) for server-first decoy protocols.

pub mod padding;
pub mod session;

use std::collections::HashMap;
use std::hash::Hash;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use sing::uot::{UotConn, UotRequest, VERSION as UOT_VERSION, request_destination};
use sing::{
    ArcPacketConn, BoxStream, CachedStream, CancelToken, Dialer, PacketBuf, Socksaddr,
    TlsClientConnector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub use padding::{
    DEFAULT_PADDING_SCHEME, PADDING_CHECK_MARK, PaddingFactory, encode_settings, parse_settings,
};
pub use session::{
    AnyTlsHandler, AnyTlsSession, AnyTlsStream, CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST,
    CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
    CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, FRAME_OVERHEAD, MAX_FRAME_SIZE, PASSWORD_LEN,
    PROTOCOL_VERSION,
};

#[derive(Clone)]
pub struct AnyTlsClientOptions {
    pub password: String,
    pub client_metadata: String,
    pub dialer: Arc<dyn Dialer>,
    pub tls_connector: Arc<dyn TlsClientConnector>,
    pub server_address: Socksaddr,
    pub idle_session_check_interval: Duration,
    pub idle_session_timeout: Duration,
    pub min_idle_session: usize,
    pub disable_reuse: bool,
}

pub struct AnyTlsClient {
    password_hash: [u8; PASSWORD_LEN],
    opts: AnyTlsClientOptions,
    padding: Arc<RwLock<Arc<PaddingFactory>>>,
    sessions: Mutex<Vec<(Arc<AnyTlsSession>, Instant)>>,
    parent_cancel: CancelToken,
}

impl AnyTlsClient {
    pub fn new(mut opts: AnyTlsClientOptions) -> io::Result<Arc<Self>> {
        if opts.idle_session_check_interval < Duration::from_secs(5) {
            opts.idle_session_check_interval = Duration::from_secs(30);
        }
        if opts.idle_session_timeout < Duration::from_secs(5) {
            opts.idle_session_timeout = Duration::from_secs(30);
        }
        let factory = Arc::new(PaddingFactory::new(DEFAULT_PADDING_SCHEME)?);
        let password_hash: [u8; PASSWORD_LEN] = Sha256::digest(opts.password.as_bytes()).into();

        Ok(Arc::new(Self {
            password_hash,
            opts,
            padding: Arc::new(RwLock::new(factory)),
            sessions: Mutex::new(Vec::new()),
            parent_cancel: CancelToken::new(),
        }))
    }

    async fn create_session(&self, cancel: &CancelToken) -> io::Result<Arc<AnyTlsSession>> {
        let tcp = self
            .opts
            .dialer
            .dial_stream(cancel, &self.opts.server_address)
            .await?;
        let mut tls_stream = self.opts.tls_connector.connect(cancel, tcp).await?;

        let pad_len = self.padding.read().generate_handshake_padding_size();
        let mut prologue = Vec::with_capacity(PASSWORD_LEN + 2 + pad_len);
        prologue.extend_from_slice(&self.password_hash);
        prologue.extend_from_slice(&(pad_len as u16).to_be_bytes());
        prologue.resize(prologue.len() + pad_len, 0);

        tls_stream.write_all(&prologue).await?;
        tls_stream.flush().await?;

        Ok(AnyTlsSession::start_client(
            &self.parent_cancel,
            tls_stream as BoxStream,
            Arc::clone(&self.padding),
            &self.opts.client_metadata,
        ))
    }

    fn take_reusable_session(&self) -> Option<Arc<AnyTlsSession>> {
        if self.opts.disable_reuse {
            return None;
        }
        let mut guard = self.sessions.lock();
        let timeout = self.opts.idle_session_timeout;
        let min_keep = self.opts.min_idle_session;
        let mut idx = 0;
        while idx < guard.len() {
            if guard[idx].0.is_closed() {
                guard.swap_remove(idx);
                continue;
            }
            if guard[idx].0.active_stream_count() == 0
                && guard[idx].1.elapsed() > timeout
                && guard.len() > min_keep
            {
                let (old, _) = guard.swap_remove(idx);
                old.close();
                continue;
            }
            idx += 1;
        }
        // Prefer an idle session (`active_stream_count() == 0`), matching `takeIdleSession()`
        if let Some(pos) = guard.iter().position(|(s, _)| s.active_stream_count() == 0) {
            guard[pos].1 = Instant::now();
            return Some(Arc::clone(&guard[pos].0));
        }
        None
    }

    pub async fn dial_stream_direct(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        if !destination.is_valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "anytls: invalid destination",
            ));
        }
        if let Some(reused) = self.take_reusable_session()
            && let Ok(stream) = reused.open_client_stream(destination.clone())
        {
            return Ok(stream);
        }
        let created = self.create_session(cancel).await?;
        let stream = created.open_client_stream(destination.clone())?;
        if !self.opts.disable_reuse {
            self.sessions.lock().push((created, Instant::now()));
        }
        Ok(stream)
    }

    pub fn close_idle_connections(&self) {
        let mut guard = self.sessions.lock();
        guard.retain(|(s, _)| {
            if s.active_stream_count() == 0 {
                s.close();
                false
            } else {
                !s.is_closed()
            }
        });
    }

    pub fn reset(&self) {
        let drained: Vec<(Arc<AnyTlsSession>, Instant)> =
            self.sessions.lock().drain(..).collect();
        for (s, _) in drained {
            s.close();
        }
    }

    pub fn close(&self) {
        self.parent_cancel.cancel();
        self.reset();
    }
}

#[async_trait]
impl Dialer for AnyTlsClient {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.dial_stream_direct(cancel, destination).await
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        // AnyTLS carries UDP over UoT v2 (`protocol/anytls/outbound.go` parity).
        let uot_dest = request_destination(UOT_VERSION);
        let stream = self.dial_stream_direct(cancel, &uot_dest).await?;
        let conn = UotConn::new_lazy(
            stream,
            UotRequest {
                is_connect: false,
                destination: destination.clone(),
            },
        )?;
        Ok(Arc::new(conn))
    }
}

// ============================================================================
// Inbound `AnyTlsService` & `AnyTlsMultiService<U>`
// ============================================================================

pub struct AnyTlsServiceOptions<U: Clone + Send + Sync + 'static = ()> {
    pub padding_scheme: Vec<u8>,
    pub handler: Arc<dyn AnyTlsHandler<U>>,
    pub fallback_handler: Option<Arc<dyn AnyTlsHandler<U>>>,
}

pub struct AnyTlsMultiService<U: Clone + Eq + Hash + Send + Sync + 'static = String> {
    padding: Arc<RwLock<Arc<PaddingFactory>>>,
    users_by_hash: RwLock<HashMap<[u8; PASSWORD_LEN], U>>,
    handler: Arc<dyn AnyTlsHandler<U>>,
    fallback_handler: Option<Arc<dyn AnyTlsHandler<U>>>,
}

impl<U: Clone + Eq + Hash + Send + Sync + 'static> AnyTlsMultiService<U> {
    pub fn new(opts: AnyTlsServiceOptions<U>) -> io::Result<Arc<Self>> {
        let scheme = if opts.padding_scheme.is_empty() {
            DEFAULT_PADDING_SCHEME
        } else {
            opts.padding_scheme.as_slice()
        };
        let factory = Arc::new(PaddingFactory::new(scheme)?);
        Ok(Arc::new(Self {
            padding: Arc::new(RwLock::new(factory)),
            users_by_hash: RwLock::new(HashMap::new()),
            handler: opts.handler,
            fallback_handler: opts.fallback_handler,
        }))
    }

    pub fn update_padding_scheme(&self, raw_scheme: &[u8]) -> io::Result<()> {
        let factory = Arc::new(PaddingFactory::new(raw_scheme)?);
        *self.padding.write() = factory;
        Ok(())
    }

    pub fn update_users(&self, users: &[U], passwords: &[String]) -> io::Result<()> {
        if users.len() != passwords.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "anytls users/passwords length mismatch",
            ));
        }
        let mut map = HashMap::with_capacity(users.len());
        for (u, pw) in users.iter().zip(passwords.iter()) {
            let hash: [u8; PASSWORD_LEN] = Sha256::digest(pw.as_bytes()).into();
            map.insert(hash, u.clone());
        }
        *self.users_by_hash.write() = map;
        Ok(())
    }

    /// Reads the prologue with a single `read()` so server-first fallback protocols never stall,
    /// authenticates the 32-byte SHA-256 password hash, or replays all bytes to `fallback_handler`.
    pub async fn new_connection(
        &self,
        cancel: CancelToken,
        mut conn: BoxStream,
        source: Socksaddr,
    ) -> io::Result<()> {
        let mut initial = vec![0u8; 4096];
        let n = conn.read(&mut initial).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "anytls empty connection",
            ));
        }
        initial.truncate(n);

        let matched_user = if initial.len() >= PASSWORD_LEN {
            let mut hash = [0u8; PASSWORD_LEN];
            hash.copy_from_slice(&initial[..PASSWORD_LEN]);
            self.users_by_hash.read().get(&hash).cloned()
        } else {
            None
        };

        let Some(user) = matched_user else {
            let replay: BoxStream = Box::new(CachedStream::new(conn, PacketBuf::from(initial)));
            if let Some(fb) = &self.fallback_handler {
                return fb
                    .on_tcp_stream(cancel, replay, source, Socksaddr::empty(), None)
                    .await;
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "anytls: authentication failed",
            ));
        };

        let mut stream: BoxStream = Box::new(CachedStream::new(
            conn,
            PacketBuf::from(initial[PASSWORD_LEN..].to_vec()),
        ));
        let pad_len = usize::from(stream.read_u16().await?);
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            stream.read_exact(&mut pad).await?;
        }

        AnyTlsSession::run_server(
            &cancel,
            stream,
            source,
            Some(user),
            Arc::clone(&self.padding),
            Arc::clone(&self.handler),
        )
        .await
    }
}

/// Single-password AnyTLS inbound wrapper over [`AnyTlsMultiService<()>`].
pub struct AnyTlsService {
    inner: Arc<AnyTlsMultiService<()>>,
}

impl AnyTlsService {
    pub fn new(password: &str, opts: AnyTlsServiceOptions<()>) -> io::Result<Arc<Self>> {
        let multi = AnyTlsMultiService::new(opts)?;
        multi.update_users(&[()], &[password.to_string()])?;
        Ok(Arc::new(Self { inner: multi }))
    }

    pub async fn new_connection(
        &self,
        cancel: CancelToken,
        conn: BoxStream,
        source: Socksaddr,
    ) -> io::Result<()> {
        self.inner.new_connection(cancel, conn, source).await
    }
}
