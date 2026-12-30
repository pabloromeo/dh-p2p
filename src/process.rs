use log::{debug, info, warn};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
};

use crate::buffer::JitterBuffer;
use crate::fdlog::log_fd_snapshot;
use crate::shutdown::ShutdownReason;
use crate::transport::ptcp::{PTCPBody, PTCPEvent, PTCPPayload, PTCPReadError, PTCPSession, PTCP};

type RealmForwarders = Arc<Mutex<HashMap<u32, RealmForwarder>>>;
static NEXT_REALM_FORWARDER_ID: AtomicU64 = AtomicU64::new(1);
const PTCP_CURSOR_WRAP_LOG_WINDOW: u32 = 64 * 1024 * 1024;
/// A client that accepts no data for this long is disconnected.
const CLIENT_STALL_TIMEOUT: Duration = Duration::from_secs(5);
const LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Lets one message through per interval and counts the ones it held back.
#[derive(Default)]
struct LogLimiter {
    last: Option<Instant>,
    suppressed: u64,
}

impl LogLimiter {
    /// Number of messages suppressed since the last one, or `None` to stay quiet.
    fn allow(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < LOG_INTERVAL)
        {
            self.suppressed += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

pub struct ResetBurstTracker {
    window: Duration,
    warn_threshold: u64,
    events: Mutex<VecDeque<Instant>>,
}

impl ResetBurstTracker {
    pub fn new(window: Duration, warn_threshold: u64) -> Self {
        Self {
            window,
            warn_threshold,
            events: Mutex::new(VecDeque::new()),
        }
    }

    pub fn record(&self) -> (u64, bool) {
        self.record_at(Instant::now())
    }

    fn record_at(&self, now: Instant) -> (u64, bool) {
        let mut events = self.events.lock().unwrap();
        while let Some(oldest) = events.front().copied() {
            if now.saturating_duration_since(oldest) > self.window {
                events.pop_front();
            } else {
                break;
            }
        }
        events.push_back(now);
        let count = events.len() as u64;
        let should_warn = self.warn_threshold > 0 && count > self.warn_threshold;
        (count, should_warn)
    }
}

fn log_fd_state(
    label: &str,
    channels: &Arc<Mutex<HashMap<u32, ClientChannel>>>,
    conn_channels: &Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
) {
    let (chan_len, conn_len) = {
        let chans = channels.lock().unwrap();
        let conns = conn_channels.lock().unwrap();
        (chans.len(), conns.len())
    };
    log_fd_snapshot(label, chan_len, conn_len);
}

fn log_ptcp_send_error(context: &str, error: &std::io::Error) {
    if error.kind() == std::io::ErrorKind::ConnectionRefused {
        warn!(
            "{} returned ECONNREFUSED; keeping PTCP session alive and letting inactivity watchdog decide (err={})",
            context, error
        );
    } else {
        log::error!("{} failed: {}", context, error);
    }
}

fn log_ptcp_send_error_and_restart(
    context: &str,
    error: &std::io::Error,
    shutdown_tx: &watch::Sender<ShutdownReason>,
) -> bool {
    if error.kind() == std::io::ErrorKind::ConnectionRefused {
        warn!(
            "{} returned ECONNREFUSED; requesting immediate PTCP restart (err={})",
            context, error
        );
        let _ = shutdown_tx.send(ShutdownReason::RestartPtcpSendRefused);
        true
    } else {
        log::error!("{} failed: {}", context, error);
        false
    }
}

#[derive(Clone)]
pub struct ClientChannel {
    buffer: Arc<tokio::sync::Mutex<VecDeque<Vec<u8>>>>,
    not_empty: Arc<tokio::sync::Notify>,
    space_available: Arc<tokio::sync::Notify>,
    /// Flag to mark the channel as closed, preventing further pushes
    closed: Arc<AtomicBool>,
    /// The byte stream is broken, so the client must be disconnected right away
    aborted: Arc<AtomicBool>,
    abort_signal: Arc<tokio::sync::Notify>,
}

impl ClientChannel {
    pub fn new() -> Self {
        ClientChannel {
            buffer: Arc::new(tokio::sync::Mutex::new(VecDeque::new())),
            not_empty: Arc::new(tokio::sync::Notify::new()),
            space_available: Arc::new(tokio::sync::Notify::new()),
            closed: Arc::new(AtomicBool::new(false)),
            aborted: Arc::new(AtomicBool::new(false)),
            abort_signal: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Mark the channel as closed, preventing further pushes
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        // Wake up any blocked push() calls so they can see the closed flag
        self.space_available.notify_waiters();
        // Wake up recv() so the client connection ends once the buffer is drained
        self.not_empty.notify_one();
    }

    /// Disconnect a client whose stream can no longer be delivered intact. Skipping bytes
    /// instead would desynchronise RTSP for as long as the client stays connected.
    fn abort(&self, realm: u32, reason: &str, health: &HealthCounters) {
        if self.aborted.swap(true, Ordering::SeqCst) {
            return;
        }
        let was_closed = self.is_closed();
        self.close();
        self.abort_signal.notify_waiters();
        if !was_closed {
            warn!("Realm {:08x}: closing client, {}", realm, reason);
            health.forced_client_closes.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    async fn wait_aborted(&self) {
        let notified = self.abort_signal.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_aborted() {
            notified.await;
        }
    }

    /// Check if the channel is closed
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub async fn push(&self, data: Vec<u8>, capacity: usize, realm: u32, health: &HealthCounters) {
        // Check if channel is closed before pushing
        if self.is_closed() {
            debug!("Realm {:08x}: push skipped - channel closed", realm);
            return;
        }

        loop {
            // Re-check closed flag after waiting for space
            if self.is_closed() {
                debug!(
                    "Realm {:08x}: push aborted - channel closed during wait",
                    realm
                );
                return;
            }

            let mut buf = self.buffer.lock().await;
            if buf.len() < capacity {
                buf.push_back(data);
                self.not_empty.notify_one();
                return;
            }

            // Wait for space, but not forever in case the client is stuck.
            drop(buf);
            if tokio::time::timeout(CLIENT_STALL_TIMEOUT, self.space_available.notified())
                .await
                .is_err()
            {
                self.abort(realm, "it accepted no data for 5s", health);
                return;
            }
        }
    }

    pub async fn recv(&self, shutdown: &mut watch::Receiver<ShutdownReason>) -> Option<Vec<u8>> {
        loop {
            {
                let mut buf = self.buffer.lock().await;
                if self.is_aborted() {
                    return None;
                }
                if let Some(data) = buf.pop_front() {
                    // Notify potential producers waiting for space
                    self.space_available.notify_one();
                    return Some(data);
                }
                // If buffer is empty and channel is closed, no more data will arrive
                if self.is_closed() {
                    return None;
                }
            }

            tokio::select! {
                _ = self.not_empty.notified() => { /* retry loop */ }
                _ = shutdown.changed() => return None,
            }
        }
    }
}

#[derive(Clone)]
struct RealmForwarder {
    id: u64,
    target_channel: ClientChannel,
    queue: Arc<tokio::sync::Mutex<VecDeque<Vec<u8>>>>,
    not_empty: Arc<tokio::sync::Notify>,
    closed: Arc<AtomicBool>,
}

impl RealmForwarder {
    fn new(id: u64, target_channel: ClientChannel) -> Self {
        Self {
            id,
            target_channel,
            queue: Arc::new(tokio::sync::Mutex::new(VecDeque::new())),
            not_empty: Arc::new(tokio::sync::Notify::new()),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.not_empty.notify_waiters();
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    async fn enqueue(
        &self,
        data: Vec<u8>,
        queue_capacity: usize,
        realm: u32,
        health: &HealthCounters,
    ) {
        if self.is_closed() {
            return;
        }

        let mut queue = self.queue.lock().await;
        if queue.len() < queue_capacity {
            queue.push_back(data);
            self.not_empty.notify_one();
            return;
        }

        // The reader serves every realm, so it cannot wait for this one.
        queue.clear();
        self.target_channel
            .abort(realm, "it is too slow and its queue is full", health);
        self.close();
    }
}

fn spawn_forwarder_worker(
    realm: u32,
    forwarder: RealmForwarder,
    channel_capacity: usize,
    health: Arc<HealthCounters>,
    realm_forwarders: RealmForwarders,
) {
    tokio::spawn(async move {
        loop {
            let next_data = {
                let mut queue = forwarder.queue.lock().await;
                queue.pop_front()
            };

            if let Some(data) = next_data {
                forwarder
                    .target_channel
                    .push(data, channel_capacity, realm, &health)
                    .await;
                continue;
            }

            if forwarder.is_closed() || forwarder.target_channel.is_closed() {
                break;
            }

            // Poll with timeout so closed target channels are cleaned promptly.
            let _ =
                tokio::time::timeout(Duration::from_millis(100), forwarder.not_empty.notified())
                    .await;
        }

        forwarder.close();

        let mut map = realm_forwarders.lock().unwrap();
        if map.get(&realm).map(|f| f.id) == Some(forwarder.id) {
            map.remove(&realm);
        }
    });
}

fn create_realm_forwarder(
    realm: u32,
    channel: ClientChannel,
    channel_capacity: usize,
    health: Arc<HealthCounters>,
    realm_forwarders: RealmForwarders,
) -> RealmForwarder {
    let id = NEXT_REALM_FORWARDER_ID.fetch_add(1, Ordering::Relaxed);
    let forwarder = RealmForwarder::new(id, channel);
    {
        let mut map = realm_forwarders.lock().unwrap();
        map.insert(realm, forwarder.clone());
    }
    spawn_forwarder_worker(
        realm,
        forwarder.clone(),
        channel_capacity,
        health,
        realm_forwarders,
    );
    forwarder
}

/**
 * Read data from the channel and write it back to the client
 */
pub async fn process_writer(
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    channel: ClientChannel,
    realm_id: u32,
    peer: SocketAddr,
    channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
    health: Arc<HealthCounters>,
    reset_tracker: Arc<ResetBurstTracker>,
    mut shutdown: watch::Receiver<ShutdownReason>,
) {
    loop {
        let data = match channel.recv(&mut shutdown).await {
            Some(d) => d,
            None => break,
        };

        let written = tokio::select! {
            res = writer.write_all(&data) => res,
            _ = channel.wait_aborted() => break,
        };
        if let Err(e) = written {
            if is_peer_reset_error(&e) {
                log_peer_reset_event(
                    "Writer",
                    realm_id,
                    peer,
                    &channels,
                    &health,
                    &reset_tracker,
                    &e,
                );
            } else {
                warn!("Writer error to {} (realm {:08x}): {}", peer, realm_id, e);
            }
            break;
        }

        health
            .bytes_to_clients
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        health.packets_to_clients.fetch_add(1, Ordering::Relaxed);
    }
}

/**
 * Read data from the client and send it to the channel
 */
pub async fn process_reader(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    realm_id: u32,
    peer: SocketAddr,
    dh_tx: mpsc::Sender<PTCPEvent>,
    channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
    health: Arc<HealthCounters>,
    reset_tracker: Arc<ResetBurstTracker>,
    mut shutdown: watch::Receiver<ShutdownReason>,
) {
    let mut buf = [0u8; 4096];
    info!(
        "Reader started for realm {:08x} (client {})",
        realm_id, peer
    );
    let mut stop_reason = "shutdown";
    let channel = channels
        .lock()
        .unwrap()
        .get(&realm_id)
        .cloned()
        .unwrap_or_else(ClientChannel::new);

    loop {
        let n = tokio::select! {
            _ = channel.wait_aborted() => {
                stop_reason = "forced_close";
                let _ = dh_tx.send(PTCPEvent::Disconnect(realm_id)).await;
                break;
            }
            res = reader.read(&mut buf) => {
                match res {
                    Ok(n) => {
                        if n == 0 {
                            health.tcp_peer_disconnects.fetch_add(1, Ordering::Relaxed);
                            info!(
                                "Reader: client {} closed socket (realm {:08x})",
                                peer, realm_id
                            );
                            stop_reason = "peer_closed";
                            let _ = dh_tx.send(PTCPEvent::Disconnect(realm_id)).await;
                            break;
                        }
                        n
                    }
                    Err(e) => {
                        if is_peer_reset_error(&e) {
                            log_peer_reset_event(
                                "Reader",
                                realm_id,
                                peer,
                                &channels,
                                &health,
                                &reset_tracker,
                                &e,
                            );
                            stop_reason = "peer_reset";
                        } else {
                            warn!(
                                "Reader error from {} (realm {:08x}): {}",
                                peer, realm_id, e
                            );
                            stop_reason = "read_error";
                        }
                        let _ = dh_tx.send(PTCPEvent::Disconnect(realm_id)).await;
                        break;
                    }
                }
            }
            _ = shutdown.changed() => {
                stop_reason = "shutdown_signal";
                break
            },
        };

        if dh_tx
            .send(PTCPEvent::Data(realm_id, buf[0..n].to_vec()))
            .await
            .is_err()
        {
            break;
        }
    }
    info!(
        "Reader stopped for realm {:08x} (client {}, reason={})",
        realm_id, peer, stop_reason
    );
}

/**
 * Read data from client and send it to devices
 */
pub async fn dh_writer(
    session: Arc<Mutex<PTCPSession>>,
    socket: Arc<UdpSocket>,
    mut dh_rx: mpsc::Receiver<PTCPEvent>,
    remote_port: u32,
    _shutdown: watch::Receiver<ShutdownReason>,
    shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
    channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
    conn_channels: Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
    health: Arc<HealthCounters>,
) {
    while let Some(ev) = dh_rx.recv().await {
        match ev {
            PTCPEvent::Heartbeat => {
                let p = session.lock().unwrap().send(PTCPBody::Heartbeat);
                if let Err(e) = socket.ptcp_request(p).await {
                    if log_ptcp_send_error_and_restart("PTCP heartbeat send", &e, &shutdown_tx) {
                        break;
                    }
                }
            }
            PTCPEvent::Connect(realm) => {
                let p = session
                    .lock()
                    .unwrap()
                    .send(PTCPBody::Bind(realm, remote_port));
                info!(
                    "Realm {:08x}: sending PTCP bind (remote_port={})",
                    realm, remote_port
                );
                if let Err(e) = socket.ptcp_request(p).await {
                    if log_ptcp_send_error_and_restart(
                        &format!("PTCP bind send for realm {:08x}", realm),
                        &e,
                        &shutdown_tx,
                    ) {
                        break;
                    }
                }
            }
            PTCPEvent::Disconnect(realm) => {
                let p = session
                    .lock()
                    .unwrap()
                    .send(PTCPBody::Status(realm, "DISC".to_string()));
                if let Err(e) = socket.ptcp_request(p).await {
                    log_ptcp_send_error(
                        &format!("PTCP disconnect send for realm {:08x}", realm),
                        &e,
                    );
                }
                // Close the channel BEFORE removing from map to prevent race condition
                // where dh_reader continues pushing to a channel that's being removed
                let removed_chan = {
                    let mut chans = channels.lock().unwrap();
                    if let Some(channel) = chans.get(&realm) {
                        channel.close();
                    }
                    chans.remove(&realm).is_some()
                };
                let removed_conn = conn_channels.lock().unwrap().remove(&realm).is_some();
                let remaining = channels.lock().unwrap().len();
                info!(
                    "Realm {:08x} client disconnect cleanup: channel_removed={}, conn_removed={}, remaining_realms={}",
                    realm, removed_chan, removed_conn, remaining
                );
                log_fd_state("dh_writer disconnect", &channels, &conn_channels);
            }
            PTCPEvent::Data(realm, data) => {
                health
                    .bytes_to_device
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
                health.packets_to_device.fetch_add(1, Ordering::Relaxed);
                let p = session
                    .lock()
                    .unwrap()
                    .send(PTCPBody::Payload(PTCPPayload { realm, data }));
                if let Err(e) = socket.ptcp_request(p).await {
                    if log_ptcp_send_error_and_restart(
                        &format!("PTCP payload send for realm {:08x}", realm),
                        &e,
                        &shutdown_tx,
                    ) {
                        break;
                    }
                }
            }
        }
    }
}

/// Send packets to their respective client channels
async fn send_to_clients(
    packets: Vec<(u32, Vec<u8>)>,
    channels: &Arc<Mutex<HashMap<u32, ClientChannel>>>,
    realm_forwarders: &RealmForwarders,
    capacity: usize,
    health: &Arc<HealthCounters>,
) {
    for (realm, data) in packets {
        let channel = {
            let chans = channels.lock().unwrap();
            chans.get(&realm).cloned()
        };

        let Some(channel) = channel else {
            let mut forwarders = realm_forwarders.lock().unwrap();
            if let Some(stale) = forwarders.remove(&realm) {
                stale.close();
            }
            continue;
        };

        let existing_forwarder = {
            let forwarders = realm_forwarders.lock().unwrap();
            forwarders.get(&realm).cloned()
        };

        let forwarder = match existing_forwarder {
            Some(f) if !f.is_closed() && !f.target_channel.is_closed() => f,
            Some(stale) => {
                stale.close();
                create_realm_forwarder(
                    realm,
                    channel.clone(),
                    capacity,
                    health.clone(),
                    realm_forwarders.clone(),
                )
            }
            None => create_realm_forwarder(
                realm,
                channel.clone(),
                capacity,
                health.clone(),
                realm_forwarders.clone(),
            ),
        };

        let queue_capacity = capacity.max(1);
        forwarder.enqueue(data, queue_capacity, realm, health).await;
    }
}

fn update_max(atomic: &AtomicU64, value: u64) {
    let mut current = atomic.load(Ordering::Relaxed);
    while value > current {
        match atomic.compare_exchange(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(v) => current = v,
        }
    }
}

fn is_peer_reset_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
    )
}

fn log_peer_reset_event(
    source: &str,
    realm_id: u32,
    peer: SocketAddr,
    channels: &Arc<Mutex<HashMap<u32, ClientChannel>>>,
    health: &Arc<HealthCounters>,
    reset_tracker: &Arc<ResetBurstTracker>,
    error: &std::io::Error,
) {
    health.tcp_peer_resets.fetch_add(1, Ordering::Relaxed);
    health.tcp_peer_disconnects.fetch_add(1, Ordering::Relaxed);
    let (resets_last_min, burst) = reset_tracker.record();
    let active_realms = channels.lock().unwrap().len();
    let forced_closes = health.forced_client_closes.load(Ordering::Relaxed);
    let jitter_late_drops = health.jitter_late_drops.load(Ordering::Relaxed);

    if burst {
        health.tcp_peer_reset_bursts.fetch_add(1, Ordering::Relaxed);
        warn!(
            "{}: high reset burst from client {} (realm {:08x}, resets_last_min={}, active_realms={}, forced_client_closes={}, jitter_late_drops={}, err={})",
            source,
            peer,
            realm_id,
            resets_last_min,
            active_realms,
            forced_closes,
            jitter_late_drops,
            error
        );
    } else {
        info!(
            "{}: expected client disconnect via reset {} (realm {:08x}, resets_last_min={}, active_realms={}, forced_client_closes={}, jitter_late_drops={}, err={})",
            source,
            peer,
            realm_id,
            resets_last_min,
            active_realms,
            forced_closes,
            jitter_late_drops,
            error
        );
    }
}

#[derive(Default)]
pub struct HealthCounters {
    pub bytes_from_device: AtomicU64,
    pub bytes_to_device: AtomicU64,
    pub bytes_to_clients: AtomicU64,
    pub packets_from_device: AtomicU64,
    pub packets_to_device: AtomicU64,
    pub packets_to_clients: AtomicU64,
    pub jitter_enabled: AtomicBool,
    pub jitter_in_packets: AtomicU64,
    pub jitter_in_bytes: AtomicU64,
    pub jitter_out_packets: AtomicU64,
    pub jitter_out_bytes: AtomicU64,
    pub jitter_late_drops: AtomicU64,
    pub jitter_max_depth: AtomicU64,
    pub tcp_peer_disconnects: AtomicU64,
    pub tcp_peer_resets: AtomicU64,
    pub tcp_peer_reset_bursts: AtomicU64,
    pub ptcp_gaps: AtomicU64,
    pub ptcp_gap_missing_bytes: AtomicU64,
    pub ptcp_gaps_unrecovered: AtomicU64,
    pub ptcp_reordered: AtomicU64,
    pub ptcp_retransmits_received: AtomicU64,
    pub ptcp_retransmits_sent: AtomicU64,
    pub ptcp_malformed: AtomicU64,
    pub forced_client_closes: AtomicU64,
    /// Bytes received since the session started. Unlike the counters above this is not
    /// reset by the health log.
    pub ptcp_rx_position: AtomicU64,
    /// Bytes found missing on arrival since the session started, whether or not they were
    /// recovered. Not reset by the health log either.
    pub ptcp_missing_total: AtomicU64,
    /// The part of `ptcp_missing_total` that was only delivered out of order.
    pub ptcp_reordered_bytes_total: AtomicU64,
    /// Receive window last advertised by the device.
    pub ptcp_peer_window: AtomicU64,
}

fn note_malformed(health: &HealthCounters, log: &mut LogLimiter, reason: &str) {
    health.ptcp_malformed.fetch_add(1, Ordering::Relaxed);
    if let Some(suppressed) = log.allow(Instant::now()) {
        warn!(
            "PTCP malformed packet: {} (suppressed={})",
            reason, suppressed
        );
    }
}

/// Split in-order bodies into messages. A body normally holds exactly one, but a resend may
/// combine what was originally sent separately.
fn split_messages(bodies: Vec<(u32, Vec<u8>)>) -> Vec<(u32, Vec<u8>)> {
    let mut messages = Vec::with_capacity(bodies.len());
    for (mut seq, mut body) in bodies {
        while !body.is_empty() {
            let rest = body.split_off(PTCPBody::message_len(&body));
            let next = seq.wrapping_add(body.len() as u32);
            messages.push((seq, std::mem::replace(&mut body, rest)));
            seq = next;
        }
    }
    messages
}

/**
 * Read data from devices and send it to clients
 */
pub async fn dh_reader(
    session: Arc<Mutex<PTCPSession>>,
    socket: Arc<UdpSocket>,
    channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
    conn_channels: Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
    mut shutdown: watch::Receiver<ShutdownReason>,
    shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
    last_activity: Arc<Mutex<std::time::Instant>>,
    buffer_ms: u64,
    channel_capacity: usize,
    health: Arc<HealthCounters>,
    heartbeat_ok: Option<Arc<AtomicBool>>,
    gap_timeout: Duration,
) {
    let realm_forwarders: RealmForwarders = Arc::new(Mutex::new(HashMap::new()));

    // Create jitter buffer if enabled
    let mut jitter_buffer = if buffer_ms > 0 {
        let jb = JitterBuffer::new(Duration::from_millis(buffer_ms));
        health.jitter_enabled.store(true, Ordering::Relaxed);
        Some(jb)
    } else {
        None
    };
    let mut last_late_dropped: u64 = 0;
    let mut logged_cursor_near_wrap = false;
    let mut logged_cursor_wrapped = false;
    let mut gap_log = LogLimiter::default();
    let mut malformed_log = LogLimiter::default();

    // Drives the jitter buffer and the PTCP timers (runs every 10ms)
    let mut tick_interval = tokio::time::interval(Duration::from_millis(10));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // Handle incoming packets
            result = socket.ptcp_read_segment() => {
                let segment = match result {
                    Ok(p) => p,
                    Err(e) => {
                        // Handle read errors
                        if e.is_fatal() {
                            warn!("PTCP fatal read error: {}, triggering restart", e);
                            let _ = shutdown_tx.send(ShutdownReason::RestartPtcpReadFatal);
                            break;
                        }
                        // Non-fatal errors (malformed packets) - log and continue
                        // Don't update session state for malformed packets
                        debug!("PTCP non-fatal read error: {}, continuing", e);
                        if let PTCPReadError::Malformed(msg) = &e {
                            note_malformed(&health, &mut malformed_log, msg);
                        }
                        continue;
                    }
                };

                let seq = segment.seq();
                let body_len = segment.body_len();
                let ack_cursor = seq.wrapping_add(body_len as u32);
                health
                    .ptcp_peer_window
                    .store(u64::from(segment.peer_window()), Ordering::Relaxed);
                if !logged_cursor_near_wrap && seq >= u32::MAX - PTCP_CURSOR_WRAP_LOG_WINDOW {
                    info!(
                        "PTCP inbound byte cursor near u32 wrap: seq={} body_len={} ack_cursor={} wrap_window_bytes={}",
                        seq, body_len, ack_cursor, PTCP_CURSOR_WRAP_LOG_WINDOW
                    );
                    logged_cursor_near_wrap = true;
                }
                if !logged_cursor_wrapped && body_len > 0 && ack_cursor < seq {
                    warn!(
                        "PTCP inbound byte cursor wrapped: seq={} body_len={} ack_cursor={}",
                        seq, body_len, ack_cursor
                    );
                    logged_cursor_wrapped = true;
                }
                let now = Instant::now();
                let inbound = session.lock().unwrap().on_segment(segment, now);
                {
                    let mut last = last_activity.lock().unwrap();
                    *last = std::time::Instant::now();
                }
                if let Some(flag) = &heartbeat_ok {
                    flag.store(true, Ordering::Relaxed);
                }

                if inbound.peer_reset {
                    warn!("PTCP session reset by the device, triggering restart");
                    let _ = shutdown_tx.send(ShutdownReason::RestartPtcpPeerClosed);
                    break;
                }
                if let Some(missing) = inbound.gap_opened {
                    health.ptcp_gaps.fetch_add(1, Ordering::Relaxed);
                    health
                        .ptcp_gap_missing_bytes
                        .fetch_add(missing, Ordering::Relaxed);
                    health
                        .ptcp_missing_total
                        .fetch_add(missing, Ordering::Relaxed);
                    if let Some(suppressed) = gap_log.allow(now) {
                        // Mostly reordering that fixes itself. Real loss is reported by the relay
                        // monitor, and a gap that is never filled restarts the session.
                        debug!(
                            "PTCP gap: {} bytes missing before seq={}, holding later data and requesting a resend (suppressed={})",
                            missing, seq, suppressed
                        );
                    }
                }
                health
                    .ptcp_retransmits_received
                    .fetch_add(inbound.retransmit.into(), Ordering::Relaxed);
                health
                    .ptcp_reordered
                    .fetch_add(inbound.reordered.into(), Ordering::Relaxed);
                if inbound.reordered {
                    health
                        .ptcp_reordered_bytes_total
                        .fetch_add(body_len as u64, Ordering::Relaxed);
                }
                health
                    .ptcp_retransmits_sent
                    .fetch_add(inbound.resent, Ordering::Relaxed);
                if inbound.discarded {
                    note_malformed(&health, &mut malformed_log, "sequence far beyond the window");
                }

                let mut send_refused = false;
                for p in inbound.replies {
                    if let Err(e) = socket.ptcp_request(p).await {
                        if log_ptcp_send_error_and_restart("PTCP ack send", &e, &shutdown_tx) {
                            send_refused = true;
                            break;
                        }
                    }
                }
                if send_refused {
                    break;
                }

                let mut restart = None;
                for (seq, body) in split_messages(inbound.ready) {
                    health
                        .ptcp_rx_position
                        .fetch_add(body.len() as u64, Ordering::Relaxed);
                    let parsed = match PTCPBody::parse(&body) {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            // These bytes are lost to whichever client they were for.
                            note_malformed(&health, &mut malformed_log, &e.to_string());
                            if body[0] == 0x10 {
                                let realm = body
                                    .get(4..8)
                                    .map(|b| u32::from_be_bytes(b.try_into().unwrap()));
                                if let Some(realm) = realm {
                                    let channel = channels.lock().unwrap().get(&realm).cloned();
                                    if let Some(channel) = channel {
                                        channel.abort(realm, "its data was malformed", &health);
                                    }
                                } else {
                                    restart = Some(ShutdownReason::RestartPtcpGap);
                                }
                            }
                            continue;
                        }
                    };
                    match parsed {
                        PTCPBody::Status(realm, status) => {
                            if status == "CONN" {
                                info!("Realm {:08x} streaming ready; notifying waiter", realm);
                                if let Some(sender) = conn_channels.lock().unwrap().remove(&realm) {
                                    let _ = sender.send(true);
                                } else {
                                    warn!("Realm {:08x} ready but no waiter found", realm);
                                }
                                log_fd_state("dh_reader conn ready", &channels, &conn_channels);
                            } else if status == "DISC" || status.starts_with("DISC") {
                                // Close channel before removing to prevent race condition
                                let removed = {
                                    let mut chans = channels.lock().unwrap();
                                    if let Some(channel) = chans.get(&realm) {
                                        channel.close();
                                    }
                                    chans.remove(&realm)
                                };
                                if removed.is_some() {
                                    warn!(
                                        "Realm {:08x} device sent DISC; removing client channel",
                                        realm
                                    );
                                    log_fd_state("dh_reader device disc", &channels, &conn_channels);
                                } else {
                                    debug!("Realm {:08x} device sent DISC (already removed)", realm);
                                }
                            } else {
                                info!("Realm {:08x} status: {}", realm, status);
                            }
                        }
                        PTCPBody::Payload(payload) => {
                            let payload_len = payload.data.len() as u64;
                            if jitter_buffer.is_some() {
                                health
                                    .jitter_in_packets
                                    .fetch_add(1, Ordering::Relaxed);
                                health.jitter_in_bytes.fetch_add(payload_len, Ordering::Relaxed);
                            }
                            health.bytes_from_device.fetch_add(
                                payload.data.len() as u64,
                                Ordering::Relaxed,
                            );
                            health.packets_from_device.fetch_add(1, Ordering::Relaxed);
                            if let Some(ref mut buffer) = jitter_buffer {
                                // Insert and get ready packets
                                let ready = buffer.insert(seq, payload.realm, payload.data);
                                let late_now = buffer.late_dropped();
                                let late_delta = late_now.saturating_sub(last_late_dropped);
                                if late_delta > 0 {
                                    health
                                        .jitter_late_drops
                                        .fetch_add(late_delta, Ordering::Relaxed);
                                    last_late_dropped = late_now;
                                }
                                let depth = buffer.buffered_len() as u64;
                                update_max(&health.jitter_max_depth, depth);
                                if !ready.is_empty() {
                                    let ready_bytes: u64 =
                                        ready.iter().map(|(_, d)| d.len() as u64).sum();
                                    health
                                        .jitter_out_packets
                                        .fetch_add(ready.len() as u64, Ordering::Relaxed);
                                    health
                                        .jitter_out_bytes
                                        .fetch_add(ready_bytes, Ordering::Relaxed);
                                    send_to_clients(
                                        ready,
                                        &channels,
                                        &realm_forwarders,
                                        channel_capacity,
                                        &health,
                                    )
                                    .await;
                                }
                            } else {
                                // No buffering - send directly
                                let packets = vec![(payload.realm, payload.data)];
                                send_to_clients(
                                    packets,
                                    &channels,
                                    &realm_forwarders,
                                    channel_capacity,
                                    &health,
                                )
                                .await;
                            }
                        }
                        // The SDK treats this message as the end of the channel.
                        PTCPBody::Command(c) if c[0] == 0x14 => {
                            warn!("Device closed the PTCP channel, triggering restart");
                            restart = Some(ShutdownReason::RestartPtcpPeerClosed);
                        }
                        _ => {}
                    }
                }
                if let Some(reason) = restart {
                    let _ = shutdown_tx.send(reason);
                    break;
                }
            }

            // Periodic PTCP timers and jitter buffer flush
            _ = tick_interval.tick() => {
                let actions = session.lock().unwrap().on_timer(Instant::now());
                if let Some((age, missing)) = actions.gap.filter(|(age, _)| *age >= gap_timeout) {
                    // The realm is part of the missing bytes, so any client may be affected.
                    // Skipping them would corrupt its stream without anyone noticing.
                    health.ptcp_gaps_unrecovered.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        "PTCP gap not filled within {}ms ({} bytes missing), restarting the session",
                        age.as_millis(),
                        missing
                    );
                    let _ = shutdown_tx.send(ShutdownReason::RestartPtcpGap);
                    break;
                }
                if actions.send_stalled {
                    warn!("Device stopped acknowledging our data, restarting the session");
                    let _ = shutdown_tx.send(ShutdownReason::RestartPtcpSendStalled);
                    break;
                }
                health
                    .ptcp_retransmits_sent
                    .fetch_add(actions.resent, Ordering::Relaxed);
                for p in actions.packets {
                    if let Err(e) = socket.ptcp_request(p).await {
                        log_ptcp_send_error("PTCP resend", &e);
                    }
                }
                if let Some(ref mut buffer) = jitter_buffer {
                    let ready = buffer.tick();
                    if !ready.is_empty() {
                        let ready_bytes: u64 =
                            ready.iter().map(|(_, d)| d.len() as u64).sum();
                        health
                            .jitter_out_packets
                            .fetch_add(ready.len() as u64, Ordering::Relaxed);
                        health
                            .jitter_out_bytes
                            .fetch_add(ready_bytes, Ordering::Relaxed);
                        send_to_clients(
                            ready,
                            &channels,
                            &realm_forwarders,
                            channel_capacity,
                            &health,
                        )
                        .await;
                    }
                }
            }

            // Shutdown
            _ = shutdown.changed() => {
                if let Some(ref mut buffer) = jitter_buffer {
                    let remaining = buffer.flush_all();
                    let remaining_bytes: u64 =
                        remaining.iter().map(|(_, d)| d.len() as u64).sum();
                    health
                        .jitter_out_packets
                        .fetch_add(remaining.len() as u64, Ordering::Relaxed);
                    health
                        .jitter_out_bytes
                        .fetch_add(remaining_bytes, Ordering::Relaxed);
                    send_to_clients(
                        remaining,
                        &channels,
                        &realm_forwarders,
                        channel_capacity,
                        &health,
                    )
                    .await;
                    buffer.log_stats();
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    use tokio::sync::watch;

    async fn connected_udp_pair() -> (Arc<UdpSocket>, Arc<UdpSocket>) {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        a.connect(b_addr).await.unwrap();
        b.connect(a_addr).await.unwrap();
        (Arc::new(a), Arc::new(b))
    }

    /// Dropping queued data would leave a hole in the client's byte stream.
    #[tokio::test(start_paused = true)]
    async fn stalled_client_is_disconnected_after_the_timeout() {
        let channel = ClientChannel::new();
        let health = HealthCounters::default();
        channel.push(b"a".to_vec(), 1, 1, &health).await;
        let started = tokio::time::Instant::now();
        channel.push(b"b".to_vec(), 1, 1, &health).await;
        assert_eq!(started.elapsed().as_secs(), CLIENT_STALL_TIMEOUT.as_secs());

        let (_tx, mut rx) = watch::channel(ShutdownReason::Stop);
        assert!(channel.is_aborted());
        assert_eq!(channel.recv(&mut rx).await, None);
        assert_eq!(health.forced_client_closes.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn push_waits_until_space_available() {
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());

        channel.push(b"a".to_vec(), 1, 1, &health).await;

        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel();
        let channel_block = channel.clone();
        let health_block = health.clone();
        tokio::spawn(async move {
            channel_block
                .push(b"b".to_vec(), 1, 1, &*health_block)
                .await;
            let _ = done_tx.send(());
        });

        // Should not complete while buffer is full
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut done_rx)
                .await
                .is_err()
        );

        let (shutdown_tx, mut shutdown_rx) = watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let first = channel.recv(&mut shutdown_rx).await.unwrap();
        assert_eq!(first, b"a");

        // Now the second push can complete
        tokio::time::timeout(Duration::from_millis(200), &mut done_rx)
            .await
            .expect("push should complete after space frees")
            .expect("push task join failed");

        let second = channel.recv(&mut shutdown_rx).await.unwrap();
        assert_eq!(second, b"b");
        let _ = shutdown_tx.send(ShutdownReason::Restart);
    }

    #[tokio::test]
    async fn channel_close_prevents_push() {
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());

        // Push initial data
        channel.push(b"a".to_vec(), 10, 1, &health).await;

        // Close the channel
        channel.close();
        assert!(channel.is_closed());

        // Push after close should be silently ignored
        channel.push(b"b".to_vec(), 10, 1, &health).await;

        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        // Should only receive the first message
        let first = channel.recv(&mut shutdown_rx).await.unwrap();
        assert_eq!(first, b"a");
        // Channel is closed and buffer is empty, recv should return None
        assert!(channel.recv(&mut shutdown_rx).await.is_none());
    }

    #[tokio::test]
    async fn channel_close_unblocks_blocked_push() {
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());

        // Fill the buffer to capacity=1
        channel.push(b"a".to_vec(), 1, 1, &health).await;

        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel();
        let channel_block = channel.clone();
        let health_block = health.clone();
        tokio::spawn(async move {
            channel_block
                .push(b"b".to_vec(), 1, 1, &*health_block)
                .await;
            let _ = done_tx.send(());
        });

        // Wait a bit for the push to block
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify push is blocked
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut done_rx)
                .await
                .is_err()
        );

        // Close the channel - should unblock the push
        channel.close();

        // Now the push should complete (aborted due to closed channel)
        tokio::time::timeout(Duration::from_millis(200), &mut done_rx)
            .await
            .expect("push should complete after close")
            .expect("push task join failed");
    }

    #[tokio::test]
    async fn channel_close_recv_returns_none_when_empty() {
        let channel = ClientChannel::new();
        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);

        // Close the channel immediately (no data pushed)
        channel.close();

        // recv should return None immediately since buffer is empty and closed
        let result = channel.recv(&mut shutdown_rx).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn channel_close_drains_existing_data() {
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());
        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);

        // Push some data
        channel.push(b"a".to_vec(), 10, 1, &health).await;
        channel.push(b"b".to_vec(), 10, 1, &health).await;

        // Close the channel
        channel.close();

        // Should still be able to drain existing data
        let first = channel.recv(&mut shutdown_rx).await.unwrap();
        assert_eq!(first, b"a");
        let second = channel.recv(&mut shutdown_rx).await.unwrap();
        assert_eq!(second, b"b");
        // Now buffer is empty and closed, should return None
        assert!(channel.recv(&mut shutdown_rx).await.is_none());
    }

    #[tokio::test]
    async fn send_to_clients_does_not_block_other_realms_when_one_realm_is_full() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let slow_realm_channel = ClientChannel::new();
        let fast_realm_channel = ClientChannel::new();
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let health = Arc::new(HealthCounters::default());

        channels
            .lock()
            .unwrap()
            .insert(1, slow_realm_channel.clone());
        channels
            .lock()
            .unwrap()
            .insert(2, fast_realm_channel.clone());

        // Fill slow realm queue so next push blocks .
        slow_realm_channel
            .push(b"slow-initial".to_vec(), 1, 1, &health)
            .await;

        let channels_clone = channels.clone();
        let health_clone = health.clone();
        let send_task = tokio::spawn(async move {
            send_to_clients(
                vec![(1, b"slow-blocked".to_vec()), (2, b"fast".to_vec())],
                &channels_clone,
                &realm_forwarders,
                1,
                &health_clone,
            )
            .await;
        });

        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let fast_recv_result = tokio::time::timeout(
            Duration::from_millis(150),
            fast_realm_channel.recv(&mut shutdown_rx),
        )
        .await;

        match fast_recv_result {
            Ok(Some(data)) => assert_eq!(data, b"fast"),
            Ok(None) => {
                send_task.abort();
                panic!("fast realm channel closed unexpectedly");
            }
            Err(_) => {
                send_task.abort();
                panic!("fast realm should not be blocked by unrelated slow realm");
            }
        }

        // Ensure task does not keep running in background in case of regressions.
        let _ = send_task.await;
    }

    #[tokio::test]
    async fn send_to_clients_recreates_forwarder_when_realm_channel_is_reused() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let old_channel = ClientChannel::new();
        let new_channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());

        channels.lock().unwrap().insert(1, old_channel.clone());
        send_to_clients(
            vec![(1, b"old".to_vec())],
            &channels,
            &realm_forwarders,
            1,
            &health,
        )
        .await;

        old_channel.close();
        channels.lock().unwrap().insert(1, new_channel.clone());

        send_to_clients(
            vec![(1, b"new".to_vec())],
            &channels,
            &realm_forwarders,
            1,
            &health,
        )
        .await;

        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let recv = tokio::time::timeout(
            Duration::from_millis(200),
            new_channel.recv(&mut shutdown_rx),
        )
        .await
        .expect("new channel should receive forwarded payload");
        assert_eq!(recv.expect("new channel closed unexpectedly"), b"new");
    }

    #[tokio::test]
    async fn forwarder_is_cleaned_up_after_target_channel_closes() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());

        channels.lock().unwrap().insert(1, channel.clone());
        send_to_clients(
            vec![(1, b"a".to_vec())],
            &channels,
            &realm_forwarders,
            1,
            &health,
        )
        .await;
        assert_eq!(realm_forwarders.lock().unwrap().len(), 1);

        channel.close();

        let mut cleaned = false;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if realm_forwarders.lock().unwrap().is_empty() {
                cleaned = true;
                break;
            }
        }
        assert!(cleaned, "forwarder should be removed after channel close");
    }

    #[tokio::test]
    async fn forwarder_queue_is_bounded_under_block_policy() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());

        channels.lock().unwrap().insert(1, channel.clone());

        // Fill client channel so worker blocks on push under Block policy.
        channel.push(b"seed".to_vec(), 1, 1, &health).await;

        send_to_clients(
            vec![
                (1, b"p1".to_vec()),
                (1, b"p2".to_vec()),
                (1, b"p3".to_vec()),
                (1, b"p4".to_vec()),
                (1, b"p5".to_vec()),
            ],
            &channels,
            &realm_forwarders,
            1,
            &health,
        )
        .await;

        assert!(
            health.forced_client_closes.load(Ordering::Relaxed) > 0,
            "bounded forwarder queue should drop when full"
        );
    }

    #[tokio::test]
    async fn send_to_clients_preserves_per_realm_order_under_pressure() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let slow = ClientChannel::new();
        let fast = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());
        channels.lock().unwrap().insert(1, slow.clone());
        channels.lock().unwrap().insert(2, fast.clone());

        slow.push(b"seed".to_vec(), 1, 1, &health).await;

        send_to_clients(
            vec![
                (1, b"s1".to_vec()),
                (2, b"a".to_vec()),
                (1, b"s2".to_vec()),
                (2, b"b".to_vec()),
                (2, b"c".to_vec()),
            ],
            &channels,
            &realm_forwarders,
            10,
            &health,
        )
        .await;

        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let a = tokio::time::timeout(Duration::from_millis(300), fast.recv(&mut shutdown_rx))
            .await
            .expect("first fast packet should arrive")
            .expect("fast channel should stay open");
        let b = tokio::time::timeout(Duration::from_millis(300), fast.recv(&mut shutdown_rx))
            .await
            .expect("second fast packet should arrive")
            .expect("fast channel should stay open");
        let c = tokio::time::timeout(Duration::from_millis(300), fast.recv(&mut shutdown_rx))
            .await
            .expect("third fast packet should arrive")
            .expect("fast channel should stay open");
        assert_eq!(a, b"a");
        assert_eq!(b, b"b");
        assert_eq!(c, b"c");
    }

    #[tokio::test]
    async fn send_to_clients_handles_zero_capacity_without_hanging() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());
        channels.lock().unwrap().insert(1, channel.clone());

        send_to_clients(
            vec![(1, b"a".to_vec()), (1, b"b".to_vec()), (1, b"c".to_vec())],
            &channels,
            &realm_forwarders,
            0,
            &health,
        )
        .await;

        assert!(
            health.forced_client_closes.load(Ordering::Relaxed) > 0,
            "zero channel capacity should not hang and should account dropped packets"
        );
        assert!(channel.buffer.lock().await.is_empty());
    }

    #[tokio::test]
    async fn forwarder_cleans_up_with_pending_queue_after_channel_close() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let channel = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());
        channels.lock().unwrap().insert(1, channel.clone());

        channel.push(b"seed".to_vec(), 1, 1, &health).await;
        send_to_clients(
            vec![
                (1, b"q1".to_vec()),
                (1, b"q2".to_vec()),
                (1, b"q3".to_vec()),
            ],
            &channels,
            &realm_forwarders,
            3,
            &health,
        )
        .await;

        channel.close();
        let mut removed = false;
        for _ in 0..15 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if realm_forwarders.lock().unwrap().is_empty() {
                removed = true;
                break;
            }
        }
        assert!(
            removed,
            "forwarder should be removed after close with backlog"
        );
    }

    #[tokio::test]
    async fn send_to_clients_survives_disconnect_reconnect_burst() {
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let realm_forwarders = Arc::new(Mutex::new(HashMap::new()));
        let old = ClientChannel::new();
        let new = ClientChannel::new();
        let health = Arc::new(HealthCounters::default());
        channels.lock().unwrap().insert(1, old.clone());

        let channels_sender = channels.clone();
        let forwarders_sender = realm_forwarders.clone();
        let health_sender = health.clone();
        let (halfway_tx, halfway_rx) = tokio::sync::oneshot::channel::<()>();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
        let sender = tokio::spawn(async move {
            for i in 0..25u8 {
                send_to_clients(
                    vec![(1, vec![i])],
                    &channels_sender,
                    &forwarders_sender,
                    8,
                    &health_sender,
                )
                .await;
                tokio::task::yield_now().await;
            }
            let _ = halfway_tx.send(());
            let _ = resume_rx.await;
            for i in 25..50u8 {
                send_to_clients(
                    vec![(1, vec![i])],
                    &channels_sender,
                    &forwarders_sender,
                    8,
                    &health_sender,
                )
                .await;
                tokio::task::yield_now().await;
            }
        });

        let _ = tokio::time::timeout(Duration::from_millis(300), halfway_rx)
            .await
            .expect("first half should complete before reconnect");
        old.close();
        channels.lock().unwrap().insert(1, new.clone());
        let _ = resume_tx.send(());

        sender.await.expect("sender task should complete");

        let (_shutdown_tx, mut shutdown_rx) =
            watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let got =
            tokio::time::timeout(Duration::from_millis(300), new.recv(&mut shutdown_rx)).await;
        assert!(
            got.is_ok(),
            "new channel should receive packets after reconnect"
        );
    }

    #[tokio::test]
    async fn dh_reader_direct_path_isolates_slow_and_fast_realms() {
        let (reader_socket, device_socket) = connected_udp_pair().await;
        let session = Arc::new(Mutex::new(PTCPSession::new()));
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::new()));
        let slow = ClientChannel::new();
        let fast = ClientChannel::new();
        channels.lock().unwrap().insert(1, slow.clone());
        channels.lock().unwrap().insert(2, fast.clone());
        let health = Arc::new(HealthCounters::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let shutdown_tx = Arc::new(shutdown_tx);
        let last_activity = Arc::new(Mutex::new(std::time::Instant::now()));

        slow.push(b"seed".to_vec(), 1, 1, &health).await;

        let reader_handle = tokio::spawn(dh_reader(
            session.clone(),
            reader_socket.clone(),
            channels.clone(),
            conn_channels.clone(),
            shutdown_rx,
            shutdown_tx.clone(),
            last_activity,
            0,
            1,
            health.clone(),
            None,
            Duration::from_secs(5),
        ));

        let mut device_session = PTCPSession::new();
        device_socket
            .ptcp_request(device_session.send(PTCPBody::Payload(PTCPPayload {
                realm: 1,
                data: b"slow".to_vec(),
            })))
            .await
            .unwrap();
        device_socket
            .ptcp_request(device_session.send(PTCPBody::Payload(PTCPPayload {
                realm: 2,
                data: b"fast".to_vec(),
            })))
            .await
            .unwrap();

        let (_s_tx, mut s_rx) = watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let fast_data = tokio::time::timeout(Duration::from_millis(500), fast.recv(&mut s_rx))
            .await
            .expect("fast realm should receive data")
            .expect("fast channel closed unexpectedly");
        assert_eq!(fast_data, b"fast");

        let _ = shutdown_tx.send(ShutdownReason::Restart);
        reader_handle.await.unwrap();
    }

    #[tokio::test]
    async fn dh_reader_jitter_path_isolates_slow_and_fast_realms() {
        let (reader_socket, device_socket) = connected_udp_pair().await;
        let session = Arc::new(Mutex::new(PTCPSession::new()));
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::new()));
        let slow = ClientChannel::new();
        let fast = ClientChannel::new();
        channels.lock().unwrap().insert(1, slow.clone());
        channels.lock().unwrap().insert(2, fast.clone());
        let health = Arc::new(HealthCounters::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let shutdown_tx = Arc::new(shutdown_tx);
        let last_activity = Arc::new(Mutex::new(std::time::Instant::now()));

        slow.push(b"seed".to_vec(), 1, 1, &health).await;

        let reader_handle = tokio::spawn(dh_reader(
            session.clone(),
            reader_socket.clone(),
            channels.clone(),
            conn_channels.clone(),
            shutdown_rx,
            shutdown_tx.clone(),
            last_activity,
            5,
            1,
            health.clone(),
            None,
            Duration::from_secs(5),
        ));

        let mut device_session = PTCPSession::new();
        device_socket
            .ptcp_request(device_session.send(PTCPBody::Payload(PTCPPayload {
                realm: 1,
                data: b"slow-j".to_vec(),
            })))
            .await
            .unwrap();
        device_socket
            .ptcp_request(device_session.send(PTCPBody::Payload(PTCPPayload {
                realm: 2,
                data: b"fast-j".to_vec(),
            })))
            .await
            .unwrap();

        let (_s_tx, mut s_rx) = watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let fast_data = tokio::time::timeout(Duration::from_millis(800), fast.recv(&mut s_rx))
            .await
            .expect("fast realm should receive jitter-released data")
            .expect("fast channel closed unexpectedly");
        assert_eq!(fast_data, b"fast-j");

        let _ = shutdown_tx.send(ShutdownReason::Restart);
        reader_handle.await.unwrap();
    }

    // --- PTCP inbound sequencing -------------------------------------------------
    //
    // These drive `dh_reader` over real UDP and check the two externally visible
    // results: the cumulative ACK values sent to the device, and the exact bytes
    // delivered to the client.

    const SEQ_TEST_REALM: u32 = 0x0000_0001;

    /// Wire bytes of a payload frame (12-byte header + data).
    fn payload_frame(data: &[u8]) -> Vec<u8> {
        let mut frame = (0x1000_0000u32 | data.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&SEQ_TEST_REALM.to_be_bytes());
        frame.extend_from_slice(&[0; 4]);
        frame.extend_from_slice(data);
        frame
    }

    struct SeqHarness {
        device: Arc<UdpSocket>,
        client: ClientChannel,
        shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
        reader: tokio::task::JoinHandle<()>,
        health: Arc<HealthCounters>,
    }

    impl SeqHarness {
        /// Start a reader whose next expected inbound byte is `start`.
        async fn start(start: u32, buffer_ms: u64) -> Self {
            let (reader_socket, device) = connected_udp_pair().await;
            let client = ClientChannel::new();
            let channels = Arc::new(Mutex::new(HashMap::from([(
                SEQ_TEST_REALM,
                client.clone(),
            )])));
            let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
            let shutdown_tx = Arc::new(shutdown_tx);
            let health = Arc::new(HealthCounters::default());
            let reader = tokio::spawn(dh_reader(
                Arc::new(Mutex::new(PTCPSession::with_recv_cursor(start))),
                reader_socket,
                channels,
                Arc::new(Mutex::new(HashMap::new())),
                shutdown_rx,
                shutdown_tx.clone(),
                Arc::new(Mutex::new(Instant::now())),
                buffer_ms,
                128,
                health.clone(),
                None,
                Duration::from_millis(400),
            ));
            Self {
                device,
                client,
                shutdown_tx,
                reader,
                health,
            }
        }

        async fn send(&self, seq: u32, body: &[u8]) {
            self.send_with_flags(seq, [0, 0], body).await
        }

        async fn send_with_flags(&self, seq: u32, flags: [u8; 2], body: &[u8]) {
            let mut packet = b"PTCP".to_vec();
            packet.extend_from_slice(&seq.to_be_bytes());
            packet.extend_from_slice(&[0; 4]); // recv
            packet.extend_from_slice(&flags);
            packet.extend_from_slice(&[0; 10]); // window, lmid, rmid
            packet.extend_from_slice(body);
            self.device.send(&packet).await.unwrap();
        }

        /// ACK cursors of everything sent to the device, until it goes quiet.
        async fn acks(&self) -> Vec<u32> {
            let mut acks = Vec::new();
            let mut buf = [0u8; 2048];
            while let Ok(res) =
                tokio::time::timeout(Duration::from_millis(100), self.device.recv(&mut buf)).await
            {
                assert!(res.unwrap() >= 24);
                acks.push(u32::from_be_bytes(buf[8..12].try_into().unwrap()));
            }
            acks
        }

        /// Everything delivered to the client so far, as one byte stream.
        async fn delivered(&self) -> Vec<u8> {
            let (_tx, mut rx) = watch::channel(ShutdownReason::Stop);
            let mut bytes = Vec::new();
            while let Ok(Some(data)) =
                tokio::time::timeout(Duration::from_millis(100), self.client.recv(&mut rx)).await
            {
                bytes.extend_from_slice(&data);
            }
            bytes
        }

        async fn stop(self) {
            let _ = self.shutdown_tx.send(ShutdownReason::Restart);
            self.reader.await.unwrap();
        }
    }

    fn assert_never_backwards(acks: &[u32]) {
        assert!(
            acks.windows(2)
                .all(|w| (w[1].wrapping_sub(w[0]) as i32) >= 0),
            "ACK cursor moved backwards: {:?}",
            acks
        );
    }

    #[tokio::test]
    async fn seq_lost_packet_is_not_acked_or_skipped() {
        let h = SeqHarness::start(0, 20).await;
        let (a, b, c) = (
            payload_frame(b"AAAA"),
            payload_frame(b"BBBB"),
            payload_frame(b"CCCC"),
        );
        let end_a = a.len() as u32;
        h.send(0, &a).await;
        h.send(end_a + b.len() as u32, &c).await; // B is lost

        let acks = h.acks().await;
        let delivered = h.delivered().await;
        h.stop().await;
        assert_eq!(acks.last(), Some(&end_a), "ACK covers bytes never received");
        assert_eq!(
            delivered, b"AAAA",
            "bytes after a gap must not be delivered"
        );
    }

    #[tokio::test]
    async fn seq_gap_filled_after_jitter_delay_is_delivered() {
        let h = SeqHarness::start(0, 20).await;
        let (a, b, c) = (
            payload_frame(b"AAAA"),
            payload_frame(b"BBBB"),
            payload_frame(b"CCCC"),
        );
        let (end_a, end_b) = (a.len() as u32, (a.len() + b.len()) as u32);
        h.send(0, &a).await;
        h.send(end_b, &c).await;
        tokio::time::sleep(Duration::from_millis(80)).await; // > buffer_ms
        h.send(end_a, &b).await;

        let delivered = h.delivered().await;
        h.stop().await;
        assert_eq!(delivered, b"AAAABBBBCCCC");
    }

    #[tokio::test]
    async fn seq_reordered_packets_keep_ack_monotonic() {
        let h = SeqHarness::start(0, 50).await;
        let (a, b, c) = (
            payload_frame(b"AAAA"),
            payload_frame(b"BBBB"),
            payload_frame(b"CCCC"),
        );
        let (end_a, end_b) = (a.len() as u32, (a.len() + b.len()) as u32);
        h.send(0, &a).await;
        h.send(end_b, &c).await;
        h.send(end_a, &b).await;

        let acks = h.acks().await;
        let delivered = h.delivered().await;
        h.stop().await;
        assert_eq!(delivered, b"AAAABBBBCCCC");
        assert_never_backwards(&acks);
        assert_eq!(acks.last(), Some(&(end_b + c.len() as u32)));
    }

    #[tokio::test]
    async fn seq_duplicate_does_not_rewind_ack_or_repeat_bytes() {
        for buffer_ms in [0, 20] {
            let h = SeqHarness::start(0, buffer_ms).await;
            let (a, b) = (payload_frame(b"AAAA"), payload_frame(b"BBBB"));
            h.send(0, &a).await;
            h.send(a.len() as u32, &b).await;
            h.send(0, &a).await;

            let acks = h.acks().await;
            let delivered = h.delivered().await;
            h.stop().await;
            assert_eq!(delivered, b"AAAABBBB", "buffer_ms={}", buffer_ms);
            assert_never_backwards(&acks);
            assert_eq!(acks.last(), Some(&((a.len() + b.len()) as u32)));
        }
    }

    #[tokio::test]
    async fn seq_partially_overlapping_retransmit_delivers_only_new_bytes() {
        let h = SeqHarness::start(0, 20).await;
        let (a, b, c) = (
            payload_frame(b"AAAA"),
            payload_frame(b"BBBB"),
            payload_frame(b"CCCC"),
        );
        let end_a = a.len() as u32;
        h.send(0, &a).await;
        h.send(end_a, &b).await;
        h.send(end_a, &[b.clone(), c.clone()].concat()).await; // B again, plus new C

        let acks = h.acks().await;
        let delivered = h.delivered().await;
        h.stop().await;
        assert_eq!(delivered, b"AAAABBBBCCCC");
        assert_never_backwards(&acks);
        assert_eq!(acks.last(), Some(&((a.len() + b.len() + c.len()) as u32)));
    }

    #[tokio::test]
    async fn seq_gap_across_u32_wrap_is_held_then_filled() {
        let (a, b, c) = (
            payload_frame(b"AAAA"),
            payload_frame(b"BBBB"),
            payload_frame(b"CCCC"),
        );
        // A ends just before the wrap and the missing B straddles it.
        let start = 0u32.wrapping_sub(a.len() as u32 + 8);
        let end_a = start.wrapping_add(a.len() as u32);
        let end_b = end_a.wrapping_add(b.len() as u32);
        let end_c = end_b.wrapping_add(c.len() as u32);
        assert!(end_b < end_a, "B must straddle the wrap");

        let h = SeqHarness::start(start, 20).await;
        h.send(start, &a).await;
        h.send(end_b, &c).await;
        let mut acks = h.acks().await;
        assert_eq!(acks.last(), Some(&end_a), "ACK covers bytes never received");

        h.send(end_a, &b).await;
        acks.extend(h.acks().await);
        let delivered = h.delivered().await;
        h.stop().await;
        assert_never_backwards(&acks);
        assert_eq!(acks.last(), Some(&end_c));
        assert_eq!(delivered, b"AAAABBBBCCCC");
    }

    #[tokio::test]
    async fn seq_control_bodies_consume_sequence_space_without_false_gaps() {
        let h = SeqHarness::start(0, 20).await;
        let (a, b) = (payload_frame(b"AAAA"), payload_frame(b"BBBB"));
        let heartbeat = [0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let after_hb = (a.len() + heartbeat.len()) as u32;
        h.send(0, &a).await;
        h.send(a.len() as u32, &heartbeat).await;
        h.send(after_hb, &b).await;

        let acks = h.acks().await;
        let delivered = h.delivered().await;
        h.stop().await;
        assert_eq!(delivered, b"AAAABBBB");
        assert_eq!(acks.last(), Some(&(after_hb + b.len() as u32)));
    }

    /// A NACK travels in the header extension, not in the body, so it has no sequence
    /// range of its own.
    #[tokio::test]
    async fn seq_nack_does_not_consume_sequence_space() {
        let one_hole: &[u8] = &[10, 0, 8, 0, 0, 0, 0, 0, 0, 0x0b, 0x05];
        let two_holes: &[u8] = &[14, 0, 12, 0, 0, 0, 0, 0, 0, 9, 0, 20, 0, 29, 0];
        for nack in [one_hole, two_holes] {
            let h = SeqHarness::start(0, 0).await;
            let (a, b) = (payload_frame(b"AAAA"), payload_frame(b"BBBB"));
            let end_a = a.len() as u32;
            h.send(0, &a).await;
            h.send_with_flags(end_a, [1, 0], nack).await;
            assert_eq!(h.acks().await.last(), Some(&end_a));

            h.send(end_a, &b).await;
            assert_eq!(h.delivered().await, b"AAAABBBB");
            assert_eq!(h.health.ptcp_malformed.load(Ordering::Relaxed), 0);
            h.stop().await;
        }
    }

    async fn restart_reason(h: SeqHarness) -> ShutdownReason {
        tokio::time::timeout(Duration::from_secs(2), h.reader)
            .await
            .expect("reader should stop")
            .unwrap();
        let reason = *h.shutdown_tx.borrow();
        reason
    }

    #[tokio::test]
    async fn seq_unfilled_gap_restarts_the_session_without_skipping() {
        let h = SeqHarness::start(0, 0).await;
        let (a, b) = (payload_frame(b"AAAA"), payload_frame(b"BBBB"));
        h.send(0, &a).await;
        h.send(2 * a.len() as u32, &b).await;
        assert_eq!(h.delivered().await, b"AAAA");
        assert_eq!(h.health.ptcp_gaps.load(Ordering::Relaxed), 1);
        assert_eq!(h.health.ptcp_gap_missing_bytes.load(Ordering::Relaxed), 16);
        let health = h.health.clone();
        assert_eq!(restart_reason(h).await, ShutdownReason::RestartPtcpGap);
        assert_eq!(health.ptcp_gaps_unrecovered.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn seq_device_reset_and_channel_close_restart_the_session() {
        let h = SeqHarness::start(0, 0).await;
        h.send_with_flags(0, [0, 4], &[]).await;
        assert_eq!(
            restart_reason(h).await,
            ShutdownReason::RestartPtcpPeerClosed
        );

        let h = SeqHarness::start(0, 0).await;
        h.send(0, &[0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).await;
        assert_eq!(
            restart_reason(h).await,
            ShutdownReason::RestartPtcpPeerClosed
        );
    }

    #[tokio::test]
    async fn seq_malformed_payload_closes_only_its_client() {
        let h = SeqHarness::start(0, 0).await;
        let mut bad = payload_frame(b"AAAA");
        bad[11] = 1; // reserved bytes must be zero
        h.send(0, &bad).await;
        assert_eq!(h.acks().await.last(), Some(&(bad.len() as u32)));
        assert!(h.client.is_aborted());
        assert_eq!(h.health.ptcp_malformed.load(Ordering::Relaxed), 1);
        assert_eq!(h.health.forced_client_closes.load(Ordering::Relaxed), 1);
        assert!(!h.reader.is_finished(), "session must survive");
        h.stop().await;
    }

    /// A client that stops reading is disconnected, and never sees a stream with a hole.
    #[tokio::test]
    async fn stuck_client_is_disconnected_and_reported_to_the_device() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        let (read, write) = server.into_split();
        let channel = ClientChannel::new();
        let channels = Arc::new(Mutex::new(HashMap::from([(7, channel.clone())])));
        let health = Arc::new(HealthCounters::default());
        let tracker = Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 0));
        let (_stop_tx, stop_rx) = watch::channel(ShutdownReason::Stop);
        let (dh_tx, mut dh_rx) = mpsc::channel(8);
        tokio::spawn(process_reader(
            read,
            7,
            peer,
            dh_tx,
            channels.clone(),
            health.clone(),
            tracker.clone(),
            stop_rx.clone(),
        ));
        tokio::spawn(process_writer(
            write,
            channel,
            7,
            peer,
            channels.clone(),
            health.clone(),
            tracker,
            stop_rx,
        ));

        let forwarders = Arc::new(Mutex::new(HashMap::new()));
        let mut sent = Vec::new();
        for i in 0..2000u32 {
            let chunk = i.to_be_bytes().repeat(16 * 1024);
            sent.extend_from_slice(&chunk);
            send_to_clients(vec![(7, chunk)], &channels, &forwarders, 4, &health).await;
            if health.forced_client_closes.load(Ordering::Relaxed) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(health.forced_client_closes.load(Ordering::Relaxed), 1);
        let event = tokio::time::timeout(Duration::from_secs(1), dh_rx.recv())
            .await
            .unwrap();
        assert!(matches!(event, Some(PTCPEvent::Disconnect(7))));

        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut got))
            .await
            .expect("connection should be closed");
        assert!(sent.starts_with(&got), "client saw a stream with a hole");
    }

    #[tokio::test]
    async fn graceful_close_wakes_a_waiting_writer() {
        let channel = ClientChannel::new();
        let waiting = channel.clone();
        let (_tx, mut rx) = watch::channel(ShutdownReason::Stop);
        let task = tokio::spawn(async move { waiting.recv(&mut rx).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        channel.close();
        let got = tokio::time::timeout(Duration::from_millis(500), task).await;
        assert_eq!(got.expect("recv should wake up").unwrap(), None);
    }

    #[test]
    fn reset_burst_tracker_only_escalates_after_threshold() {
        let tracker = ResetBurstTracker::new(Duration::from_secs(60), 3);
        let base = std::time::Instant::now();

        let (count1, warn1) = tracker.record_at(base);
        let (count2, warn2) = tracker.record_at(base + Duration::from_secs(1));
        let (count3, warn3) = tracker.record_at(base + Duration::from_secs(2));
        let (count4, warn4) = tracker.record_at(base + Duration::from_secs(3));

        assert_eq!(count1, 1);
        assert_eq!(count2, 2);
        assert_eq!(count3, 3);
        assert_eq!(count4, 4);
        assert!(!warn1, "single reset should be treated as expected churn");
        assert!(!warn2, "below-threshold reset burst should stay info-level");
        assert!(!warn3, "threshold boundary should not escalate yet");
        assert!(warn4, "burst above threshold should escalate to warning");
    }

    #[test]
    fn reset_burst_tracker_forgets_old_events_outside_window() {
        let tracker = ResetBurstTracker::new(Duration::from_secs(60), 2);
        let base = std::time::Instant::now();

        let (count1, _) = tracker.record_at(base);
        let (count2, _) = tracker.record_at(base + Duration::from_secs(1));
        let (count3, warn3) = tracker.record_at(base + Duration::from_secs(62));

        assert_eq!(count1, 1);
        assert_eq!(count2, 2);
        assert_eq!(
            count3, 1,
            "events older than one minute should not affect per-minute burst count"
        );
        assert!(
            !warn3,
            "a reset outside previous burst window should not trigger warning escalation"
        );
    }
}
