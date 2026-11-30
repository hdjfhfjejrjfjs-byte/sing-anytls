use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use sing::metadata::{MAX_SOCKSADDR_LENGTH, SOCKSADDR_SERIALIZER};
use sing::{AsyncStream, BoxStream, CancelToken, Socksaddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use crate::padding::{PADDING_CHECK_MARK, PaddingFactory, encode_settings, parse_settings};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const PROTOCOL_VERSION: u32 = 2;
pub const FRAME_OVERHEAD: usize = 7;
pub const MAX_FRAME_SIZE: usize = 0xffff;
pub const PASSWORD_LEN: usize = 32;

const SETTING_VERSION: &str = "v";
const SETTING_CLIENT: &str = "client";
const SETTING_PADDING_MD5: &str = "padding-md5";

#[inline]
pub fn put_frame_header(dst: &mut Vec<u8>, cmd: u8, stream_id: u32, len: usize) {
    dst.push(cmd);
    dst.extend_from_slice(&stream_id.to_be_bytes());
    dst.extend_from_slice(&(len as u16).to_be_bytes());
}

#[async_trait]
pub trait AnyTlsHandler<U: Clone + Send + Sync + 'static = ()>: Send + Sync + 'static {
    async fn on_tcp_stream(
        &self,
        cancel: CancelToken,
        stream: BoxStream,
        source: Socksaddr,
        destination: Socksaddr,
        user: Option<U>,
    ) -> io::Result<()>;
}

enum OutgoingCmd {
    /// First stream or subsequent stream request: `(syn_hdr, psh_addr_plus_initial)`
    StreamRequest {
        syn_hdr: [u8; FRAME_OVERHEAD],
        psh_and_payload: Vec<u8>,
    },
    RawFrames(Vec<u8>),
}

struct StreamRxShared {
    buf: VecDeque<u8>,
    eof: bool,
    err: Option<String>,
    waker: Option<Waker>,
}

pub struct AnyTlsSession {
    is_client: bool,
    padding: Arc<RwLock<Arc<PaddingFactory>>>,
    tx: mpsc::UnboundedSender<OutgoingCmd>,
    streams: RwLock<HashMap<u32, Arc<Mutex<StreamRxShared>>>>,
    next_stream_id: AtomicU32,
    peer_version: AtomicU32,
    closed: AtomicBool,
    cancel: CancelToken,
    local_addr: Socksaddr,
    remote_addr: Socksaddr,
}

impl AnyTlsSession {
    pub fn start_client(
        parent_cancel: &CancelToken,
        conn: BoxStream,
        padding: Arc<RwLock<Arc<PaddingFactory>>>,
        client_metadata: &str,
    ) -> Arc<Self> {
        let local_addr = conn.local_addr().unwrap_or_default();
        let remote_addr = conn.remote_addr().unwrap_or_default();
        let (mut rd, mut wr) = tokio::io::split(conn);
        let (tx, mut rx) = mpsc::unbounded_channel::<OutgoingCmd>();
        let cancel = parent_cancel.child();

        let md5_sum = padding.read().md5_sum.clone();
        let mut settings_map = BTreeMap::new();
        settings_map.insert(SETTING_VERSION.to_string(), PROTOCOL_VERSION.to_string());
        settings_map.insert(SETTING_CLIENT.to_string(), client_metadata.to_string());
        settings_map.insert(SETTING_PADDING_MD5.to_string(), md5_sum);
        let settings_bytes = encode_settings(&settings_map);
        let mut pending = Vec::with_capacity(FRAME_OVERHEAD + settings_bytes.len());
        put_frame_header(&mut pending, CMD_SETTINGS, 0, settings_bytes.len());
        pending.extend_from_slice(&settings_bytes);

        let sess = Arc::new(Self {
            is_client: true,
            padding: Arc::clone(&padding),
            tx,
            streams: RwLock::new(HashMap::new()),
            next_stream_id: AtomicU32::new(0),
            peer_version: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            cancel: cancel.clone(),
            local_addr,
            remote_addr,
        });

        // Client writer task with exact AnyTLS record padding state machine (`session.go:582-636`)
        {
            let sess_w = Arc::clone(&sess);
            let tok = cancel.child();
            tokio::spawn(async move {
                let mut pending_opt = Some(pending);
                let mut send_padding = true;
                let mut packet_count = 0u32;

                loop {
                    let cmd = tokio::select! {
                        _ = tok.cancelled() => break,
                        c = rx.recv() => match c {
                            Some(v) => v,
                            None => break,
                        }
                    };
                    let res = match cmd {
                        OutgoingCmd::StreamRequest {
                            syn_hdr,
                            psh_and_payload,
                        } => {
                            if let Some(mut pend) = pending_opt.take() {
                                pend.extend_from_slice(&syn_hdr);
                                pend.extend_from_slice(&psh_and_payload);
                                write_padded_packet(
                                    &mut wr,
                                    &sess_w.padding,
                                    &mut send_padding,
                                    &mut packet_count,
                                    &pend,
                                )
                                .await
                            } else {
                                let r1 = write_padded_packet(
                                    &mut wr,
                                    &sess_w.padding,
                                    &mut send_padding,
                                    &mut packet_count,
                                    &syn_hdr,
                                )
                                .await;
                                if r1.is_ok() {
                                    write_padded_packet(
                                        &mut wr,
                                        &sess_w.padding,
                                        &mut send_padding,
                                        &mut packet_count,
                                        &psh_and_payload,
                                    )
                                    .await
                                } else {
                                    r1
                                }
                            }
                        }
                        OutgoingCmd::RawFrames(mut raw) => {
                            if let Some(mut pend) = pending_opt.take() {
                                pend.extend_from_slice(&raw);
                                raw = pend;
                            }
                            write_padded_packet(
                                &mut wr,
                                &sess_w.padding,
                                &mut send_padding,
                                &mut packet_count,
                                &raw,
                            )
                            .await
                        }
                    };
                    if res.is_err() {
                        sess_w.close();
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            });
        }

        // Client reader task
        {
            let sess_r = Arc::clone(&sess);
            let tok = cancel.child();
            tokio::spawn(async move {
                let mut hdr = [0u8; FRAME_OVERHEAD];
                loop {
                    let read_res = tokio::select! {
                        _ = tok.cancelled() => break,
                        r = rd.read_exact(&mut hdr) => r,
                    };
                    if read_res.is_err() {
                        break;
                    }
                    let cmd = hdr[0];
                    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                    let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
                    let mut body = vec![0u8; len];
                    if len > 0 && rd.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    match cmd {
                        CMD_PSH => {
                            if len > 0
                                && let Some(rx_state) = sess_r.streams.read().get(&sid).cloned()
                            {
                                let mut g = rx_state.lock();
                                if !g.eof {
                                    g.buf.extend(&body);
                                    if let Some(w) = g.waker.take() {
                                        w.wake();
                                    }
                                }
                            }
                        }
                        CMD_SYNACK => {
                            if len > 0 {
                                let msg = String::from_utf8_lossy(&body).into_owned();
                                if let Some(rx_state) = sess_r.streams.write().remove(&sid) {
                                    let mut g = rx_state.lock();
                                    g.eof = true;
                                    g.err = Some(format!("anytls remote error: {msg}"));
                                    if let Some(w) = g.waker.take() {
                                        w.wake();
                                    }
                                    drop(g);
                                    sess_r.send_control_frame(CMD_FIN, sid, &[]);
                                }
                            }
                        }
                        CMD_FIN => {
                            if let Some(rx_state) = sess_r.streams.write().remove(&sid) {
                                let mut g = rx_state.lock();
                                g.eof = true;
                                if let Some(w) = g.waker.take() {
                                    w.wake();
                                }
                            }
                        }
                        CMD_SERVER_SETTINGS => {
                            if let Some(v_str) = parse_settings(&body).get(SETTING_VERSION)
                                && let Ok(v) = v_str.parse::<u32>()
                                && v > 0
                            {
                                sess_r.peer_version.store(v, Ordering::Release);
                            }
                        }
                        CMD_UPDATE_PADDING_SCHEME => {
                            if !body.is_empty()
                                && let Ok(new_factory) = PaddingFactory::new(&body)
                            {
                                *sess_r.padding.write() = Arc::new(new_factory);
                            }
                        }
                        CMD_HEART_REQUEST => {
                            sess_r.send_control_frame(CMD_HEART_RESPONSE, sid, &[]);
                        }
                        CMD_ALERT => {
                            break;
                        }
                        _ => {}
                    }
                }
                sess_r.close();
            });
        }

        sess
    }

    pub async fn run_server<U: Clone + Send + Sync + 'static>(
        parent_cancel: &CancelToken,
        conn: BoxStream,
        source: Socksaddr,
        user: Option<U>,
        padding: Arc<RwLock<Arc<PaddingFactory>>>,
        handler: Arc<dyn AnyTlsHandler<U>>,
    ) -> io::Result<()> {
        let local_addr = conn.local_addr().unwrap_or_default();
        let (mut rd, mut wr) = tokio::io::split(conn);
        let (tx, mut rx) = mpsc::unbounded_channel::<OutgoingCmd>();
        let cancel = parent_cancel.child();

        let sess = Arc::new(Self {
            is_client: false,
            padding: Arc::clone(&padding),
            tx,
            streams: RwLock::new(HashMap::new()),
            next_stream_id: AtomicU32::new(0),
            peer_version: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            cancel: cancel.clone(),
            local_addr,
            remote_addr: source.clone(),
        });

        // Server writer task (server does NOT pad records; padding is client->server!)
        let writer_tok = cancel.child();
        let sess_w = Arc::clone(&sess);
        let writer_handle = tokio::spawn(async move {
            loop {
                let cmd = tokio::select! {
                    _ = writer_tok.cancelled() => break,
                    c = rx.recv() => match c {
                        Some(v) => v,
                        None => break,
                    }
                };
                if let OutgoingCmd::RawFrames(raw) = cmd
                    && (wr.write_all(&raw).await.is_err() || wr.flush().await.is_err())
                {
                    sess_w.close();
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let mut settings_received = false;
        let mut hdr = [0u8; FRAME_OVERHEAD];
        loop {
            let r = tokio::select! {
                _ = cancel.cancelled() => break,
                res = rd.read_exact(&mut hdr) => res,
            };
            if r.is_err() {
                break;
            }
            let cmd = hdr[0];
            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
            let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
            let mut body = vec![0u8; len];
            if len > 0 && rd.read_exact(&mut body).await.is_err() {
                break;
            }

            match cmd {
                CMD_SETTINGS => {
                    settings_received = true;
                    let peer_map = parse_settings(&body);
                    let cur_factory = Arc::clone(&sess.padding.read());
                    if peer_map
                        .get(SETTING_PADDING_MD5)
                        .map(String::as_str)
                        != Some(cur_factory.md5_sum.as_str())
                        && cur_factory.raw_scheme.len() <= MAX_FRAME_SIZE
                    {
                        sess.send_control_frame(
                            CMD_UPDATE_PADDING_SCHEME,
                            0,
                            &cur_factory.raw_scheme,
                        );
                    }
                    if let Some(v_str) = peer_map.get(SETTING_VERSION)
                        && let Ok(v) = v_str.parse::<u32>()
                        && v >= PROTOCOL_VERSION
                    {
                        sess.peer_version.store(v, Ordering::Release);
                        let mut srv_map = BTreeMap::new();
                        srv_map.insert(SETTING_VERSION.to_string(), PROTOCOL_VERSION.to_string());
                        sess.send_control_frame(
                            CMD_SERVER_SETTINGS,
                            0,
                            &encode_settings(&srv_map),
                        );
                    }
                }
                CMD_SYN => {
                    if !settings_received {
                        sess.send_control_frame(
                            CMD_ALERT,
                            0,
                            b"anytls: client did not send its settings",
                        );
                        break;
                    }
                    if sess.streams.read().contains_key(&sid) {
                        continue;
                    }
                    let rx_shared = Arc::new(Mutex::new(StreamRxShared {
                        buf: VecDeque::new(),
                        eof: false,
                        err: None,
                        waker: None,
                    }));
                    sess.streams.write().insert(sid, Arc::clone(&rx_shared));

                    let sess_c = Arc::clone(&sess);
                    let h = Arc::clone(&handler);
                    let src = source.clone();
                    let u = user.clone();
                    let st_cancel = cancel.child();
                    tokio::spawn(async move {
                        let tx_fin_sent = Arc::new(AtomicBool::new(false));
                        let reported_synack = Arc::new(AtomicBool::new(false));
                        let mut accepted = AnyTlsStream {
                            id: sid,
                            session: Arc::clone(&sess_c),
                            destination: Socksaddr::empty(),
                            rx: rx_shared,
                            handshake_done: true,
                            defer_drop_fin: true,
                            tx_fin_sent: Arc::clone(&tx_fin_sent),
                            reported_synack: Arc::clone(&reported_synack),
                        };
                        let Ok(destination) =
                            SOCKSADDR_SERIALIZER.read_addr_port_async(&mut accepted).await
                        else {
                            sess_c.remove_stream_rx(sid);
                            if !tx_fin_sent.swap(true, Ordering::AcqRel) && !sess_c.is_closed() {
                                sess_c.send_control_frame(CMD_FIN, sid, &[]);
                            }
                            return;
                        };
                        accepted.destination = destination.clone();
                        let res = h
                            .on_tcp_stream(
                                st_cancel,
                                Box::new(accepted),
                                src,
                                destination,
                                u,
                            )
                            .await;
                        sess_c.remove_stream_rx(sid);
                        if let Err(e) = res
                            && !reported_synack.swap(true, Ordering::AcqRel)
                            && sess_c.peer_version.load(Ordering::Acquire) >= PROTOCOL_VERSION
                        {
                            sess_c.send_control_frame(
                                CMD_SYNACK,
                                sid,
                                e.to_string().as_bytes(),
                            );
                        }
                        if !tx_fin_sent.swap(true, Ordering::AcqRel) && !sess_c.is_closed() {
                            sess_c.send_control_frame(CMD_FIN, sid, &[]);
                        }
                    });
                }
                CMD_PSH => {
                    if len > 0
                        && let Some(rx_state) = sess.streams.read().get(&sid).cloned()
                    {
                        let mut g = rx_state.lock();
                        if !g.eof {
                            g.buf.extend(&body);
                            if let Some(w) = g.waker.take() {
                                w.wake();
                            }
                        }
                    }
                }
                CMD_FIN => {
                    if let Some(rx_state) = sess.streams.write().remove(&sid) {
                        let mut g = rx_state.lock();
                        g.eof = true;
                        if let Some(w) = g.waker.take() {
                            w.wake();
                        }
                    }
                }
                CMD_HEART_REQUEST => {
                    sess.send_control_frame(CMD_HEART_RESPONSE, sid, &[]);
                }
                CMD_ALERT => break,
                _ => {}
            }
        }

        sess.close();
        let _ = writer_handle.await;
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.read().len()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            let drained: Vec<Arc<Mutex<StreamRxShared>>> =
                self.streams.write().drain().map(|(_, v)| v).collect();
            for s in drained {
                let mut g = s.lock();
                g.eof = true;
                if let Some(w) = g.waker.take() {
                    w.wake();
                }
            }
        }
    }

    pub fn open_client_stream(self: &Arc<Self>, destination: Socksaddr) -> io::Result<BoxStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ));
        }
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed) + 1;
        let rx_shared = Arc::new(Mutex::new(StreamRxShared {
            buf: VecDeque::new(),
            eof: false,
            err: None,
            waker: None,
        }));
        self.streams.write().insert(sid, Arc::clone(&rx_shared));
        Ok(Box::new(AnyTlsStream {
            id: sid,
            session: Arc::clone(self),
            destination,
            rx: rx_shared,
            handshake_done: false,
            defer_drop_fin: false,
            tx_fin_sent: Arc::new(AtomicBool::new(false)),
            reported_synack: Arc::new(AtomicBool::new(false)),
        }))
    }

    fn send_control_frame(&self, cmd: u8, stream_id: u32, payload: &[u8]) {
        if payload.len() <= MAX_FRAME_SIZE {
            let mut wire = Vec::with_capacity(FRAME_OVERHEAD + payload.len());
            put_frame_header(&mut wire, cmd, stream_id, payload.len());
            wire.extend_from_slice(payload);
            let _ = self.tx.send(OutgoingCmd::RawFrames(wire));
        }
    }

    fn remove_stream_rx(&self, stream_id: u32) {
        if let Some(rx_state) = self.streams.write().remove(&stream_id) {
            let mut g = rx_state.lock();
            g.eof = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
    }
}

async fn write_padded_packet<W: AsyncWrite + Unpin>(
    wr: &mut W,
    padding_slot: &Arc<RwLock<Arc<PaddingFactory>>>,
    send_padding: &mut bool,
    packet_count: &mut u32,
    mut data: &[u8],
) -> io::Result<()> {
    if !*send_padding {
        wr.write_all(data).await?;
        return wr.flush().await;
    }
    *packet_count = packet_count.wrapping_add(1);
    let factory = Arc::clone(&padding_slot.read());
    if *packet_count >= factory.stop {
        *send_padding = false;
        wr.write_all(data).await?;
        return wr.flush().await;
    }

    for sz_i32 in factory.generate_record_payload_sizes(*packet_count) {
        if sz_i32 == PADDING_CHECK_MARK {
            if data.is_empty() {
                return wr.flush().await;
            }
            continue;
        }
        let size = sz_i32 as usize;
        if data.len() > size {
            wr.write_all(&data[..size]).await?;
            data = &data[size..];
            continue;
        }
        let mut record = Vec::with_capacity(size + 16);
        if !data.is_empty() {
            record.extend_from_slice(data);
            let mut remaining = size.saturating_sub(record.len());
            data = &[];
            while remaining > FRAME_OVERHEAD {
                let waste_len = (remaining - FRAME_OVERHEAD).min(MAX_FRAME_SIZE);
                put_frame_header(&mut record, CMD_WASTE, 0, waste_len);
                record.resize(record.len() + waste_len, 0);
                remaining -= FRAME_OVERHEAD + waste_len;
            }
        } else {
            let mut remaining = size;
            while remaining > 0 {
                let waste_len = remaining.min(MAX_FRAME_SIZE);
                put_frame_header(&mut record, CMD_WASTE, 0, waste_len);
                record.resize(record.len() + waste_len, 0);
                remaining -= waste_len;
            }
        }
        wr.write_all(&record).await?;
    }
    if !data.is_empty() {
        wr.write_all(data).await?;
    }
    wr.flush().await
}

const MAX_WRITE_BATCH: usize = 8 * MAX_FRAME_SIZE;

pub struct AnyTlsStream {
    id: u32,
    session: Arc<AnyTlsSession>,
    destination: Socksaddr,
    rx: Arc<Mutex<StreamRxShared>>,
    handshake_done: bool,
    defer_drop_fin: bool,
    tx_fin_sent: Arc<AtomicBool>,
    reported_synack: Arc<AtomicBool>,
}

impl AnyTlsStream {
    fn ensure_client_handshake(&mut self, inline_payload: &[u8]) -> io::Result<usize> {
        if self.handshake_done {
            return Ok(0);
        }
        let mut syn_vec = Vec::with_capacity(FRAME_OVERHEAD);
        put_frame_header(&mut syn_vec, CMD_SYN, self.id, 0);
        let mut syn_hdr = [0u8; FRAME_OVERHEAD];
        syn_hdr.copy_from_slice(&syn_vec);

        let mut addr_bytes = Vec::with_capacity(MAX_SOCKSADDR_LENGTH);
        SOCKSADDR_SERIALIZER.write_addr_port(&mut addr_bytes, &self.destination)?;

        let taken = inline_payload.len().min(MAX_WRITE_BATCH);
        let chunk_cnt = taken.div_ceil(MAX_FRAME_SIZE);
        let mut psh_and_payload =
            Vec::with_capacity(FRAME_OVERHEAD * (1 + chunk_cnt) + addr_bytes.len() + taken);
        put_frame_header(&mut psh_and_payload, CMD_PSH, self.id, addr_bytes.len());
        psh_and_payload.extend_from_slice(&addr_bytes);

        for chunk in inline_payload[..taken].chunks(MAX_FRAME_SIZE) {
            put_frame_header(&mut psh_and_payload, CMD_PSH, self.id, chunk.len());
            psh_and_payload.extend_from_slice(chunk);
        }

        self.session
            .tx
            .send(OutgoingCmd::StreamRequest {
                syn_hdr,
                psh_and_payload,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
        self.handshake_done = true;
        Ok(taken)
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        if !self.defer_drop_fin {
            self.session.remove_stream_rx(self.id);
            if !self.tx_fin_sent.swap(true, Ordering::AcqRel)
                && self.handshake_done
                && !self.session.is_closed()
            {
                self.session.send_control_frame(CMD_FIN, self.id, &[]);
            }
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.session.is_client && !self.handshake_done {
            self.ensure_client_handshake(&[])?;
        }
        let mut g = self.rx.lock();
        if !g.buf.is_empty() {
            let n = buf.remaining().min(g.buf.len());
            let (front, back) = g.buf.as_slices();
            if n <= front.len() {
                buf.put_slice(&front[..n]);
            } else {
                let fl = front.len();
                buf.put_slice(front);
                buf.put_slice(&back[..n - fl]);
            }
            g.buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if let Some(err_msg) = g.err.take() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, err_msg)));
        }
        if g.eof || self.session.is_closed() {
            return Poll::Ready(Ok(()));
        }
        g.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.session.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            )));
        }
        if self.session.is_client && !self.handshake_done {
            let taken = self.ensure_client_handshake(data)?;
            return Poll::Ready(Ok(taken));
        }

        let taken = data.len().min(MAX_WRITE_BATCH);
        let frame_cnt = taken.div_ceil(MAX_FRAME_SIZE);
        let need_synack = !self.session.is_client
            && !self.reported_synack.swap(true, Ordering::AcqRel)
            && self.session.peer_version.load(Ordering::Acquire) >= PROTOCOL_VERSION;
        let synack_overhead = if need_synack { FRAME_OVERHEAD } else { 0 };
        let mut wire = Vec::with_capacity(synack_overhead + taken + frame_cnt * FRAME_OVERHEAD);
        if need_synack {
            put_frame_header(&mut wire, CMD_SYNACK, self.id, 0);
        }
        for chunk in data[..taken].chunks(MAX_FRAME_SIZE) {
            put_frame_header(&mut wire, CMD_PSH, self.id, chunk.len());
            wire.extend_from_slice(chunk);
        }
        self.session
            .tx
            .send(OutgoingCmd::RawFrames(wire))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.session.is_client && !self.handshake_done {
            self.ensure_client_handshake(&[])?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.as_mut().poll_flush(cx)?;
        if !self.tx_fin_sent.swap(true, Ordering::AcqRel)
            && self.handshake_done
            && !self.session.is_closed()
        {
            if !self.session.is_client
                && !self.reported_synack.swap(true, Ordering::AcqRel)
                && self.session.peer_version.load(Ordering::Acquire) >= PROTOCOL_VERSION
            {
                self.session.send_control_frame(CMD_SYNACK, self.id, &[]);
            }
            self.session.send_control_frame(CMD_FIN, self.id, &[]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for AnyTlsStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.session.local_addr.clone())
    }
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.session.remote_addr.clone())
    }
    fn need_handshake_for_write(&self) -> bool {
        self.session.is_client && !self.handshake_done
    }
}
