use log::{info, warn};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, watch, Semaphore},
};

use crate::{
    config::Config,
    fdlog::log_fd_snapshot,
    metrics::MetricsHandle,
    process::{process_reader, process_writer, ClientChannel, HealthCounters, ResetBurstTracker},
    shutdown::ShutdownReason,
    transport::ptcp::PTCPEvent,
};

#[derive(Clone)]
pub(crate) struct AcceptDeps {
    config: Arc<Config>,
    metrics: MetricsHandle,
    dh_tx: mpsc::Sender<PTCPEvent>,
    health: Arc<HealthCounters>,
    reset_tracker: Arc<ResetBurstTracker>,
    channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
    conn_channels: Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
    shutdown_rx: watch::Receiver<ShutdownReason>,
    shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
}

impl AcceptDeps {
    pub(crate) fn new(
        config: Arc<Config>,
        metrics: MetricsHandle,
        dh_tx: mpsc::Sender<PTCPEvent>,
        health: Arc<HealthCounters>,
        reset_tracker: Arc<ResetBurstTracker>,
        channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
        conn_channels: Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
        shutdown_rx: watch::Receiver<ShutdownReason>,
        shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
    ) -> Self {
        Self {
            config,
            metrics,
            dh_tx,
            health,
            reset_tracker,
            channels,
            conn_channels,
            shutdown_rx,
            shutdown_tx,
        }
    }
}

#[derive(Clone)]
pub(crate) struct AcceptLimits {
    pending_setups: Arc<Semaphore>,
}

impl AcceptLimits {
    pub(crate) fn new(max_pending_realm_setups: usize) -> Self {
        Self {
            pending_setups: Arc::new(Semaphore::new(max_pending_realm_setups.max(1))),
        }
    }
}

#[derive(Clone)]
pub(crate) struct AcceptPipeline {
    pub(crate) deps: AcceptDeps,
    pub(crate) limits: AcceptLimits,
}

impl AcceptPipeline {
    pub(crate) fn new(deps: AcceptDeps, limits: AcceptLimits) -> Self {
        Self { deps, limits }
    }
}

fn allocate_unique_realm_id_with<F>(
    channels: &Arc<Mutex<HashMap<u32, ClientChannel>>>,
    conn_channels: &Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
    max_attempts: usize,
    mut next_id: F,
) -> Option<u32>
where
    F: FnMut() -> u32,
{
    for _ in 0..max_attempts {
        let candidate = next_id();
        let chans = channels.lock().unwrap();
        if chans.contains_key(&candidate) {
            continue;
        }
        let conns = conn_channels.lock().unwrap();
        if !conns.contains_key(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn allocate_unique_realm_id(
    channels: &Arc<Mutex<HashMap<u32, ClientChannel>>>,
    conn_channels: &Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
    max_attempts: usize,
) -> Option<u32> {
    allocate_unique_realm_id_with(channels, conn_channels, max_attempts, rand::random::<u32>)
}

async fn handle_accepted_client(
    client: TcpStream,
    addr: SocketAddr,
    realm_id: u32,
    deps: AcceptDeps,
) {
    let client_connected_at = Instant::now();
    info!("Accepted TCP client {}", addr);
    deps.metrics.inc_counter("client_accept");

    // Create a channel for the client.
    let channel = ClientChannel::new();
    let (conn_tx, conn_rx) = oneshot::channel::<bool>();

    info!(
        "Client {} assigned realm {:08x}; enqueuing PTCP Connect",
        addr, realm_id
    );

    // Guard against accidental realm reuse so existing mappings are never replaced.
    {
        let mut channels = deps.channels.lock().unwrap();
        if channels.contains_key(&realm_id) {
            warn!(
                "Rejecting client {}: realm {:08x} already exists",
                addr, realm_id
            );
            deps.metrics.inc_counter("realm_id_collision_rejected");
            return;
        }
        channels.insert(realm_id, channel.clone());
    }
    {
        let mut conn_channels = deps.conn_channels.lock().unwrap();
        if conn_channels.contains_key(&realm_id) {
            warn!(
                "Rejecting client {}: realm {:08x} waiter already exists",
                addr, realm_id
            );
            deps.channels.lock().unwrap().remove(&realm_id);
            deps.metrics.inc_counter("realm_id_collision_rejected");
            return;
        }
        conn_channels.insert(realm_id, conn_tx);
    }
    {
        let chans = deps.channels.lock().unwrap();
        let conns = deps.conn_channels.lock().unwrap();
        log_fd_snapshot("after accept", chans.len(), conns.len());
    }

    let position_before = deps.health.ptcp_rx_position.load(Ordering::Relaxed);
    if deps.dh_tx.send(PTCPEvent::Connect(realm_id)).await.is_err() {
        warn!("Failed to enqueue connect event for realm {:08x}", realm_id);
        deps.channels.lock().unwrap().remove(&realm_id);
        deps.conn_channels.lock().unwrap().remove(&realm_id);
        return;
    }

    info!(
        "Waiting for realm {:08x} to become ready (client {})",
        realm_id, addr
    );
    let ready = tokio::time::timeout(
        Duration::from_secs(deps.config.realm_ready_timeout_secs),
        conn_rx,
    )
    .await;
    match ready {
        Ok(res) => {
            if res.is_err() {
                warn!(
                    "Realm {:08x} connection handshake failed after {}ms (client {})",
                    realm_id,
                    client_connected_at.elapsed().as_millis(),
                    addr
                );
                deps.metrics.inc_counter("realm_ready_failed");
                cleanup_pending_realm_setup(&deps, realm_id).await;
                return;
            }
            info!(
                "Realm {:08x} ready after {}ms; starting reader/writer tasks for client {}",
                realm_id,
                client_connected_at.elapsed().as_millis(),
                addr
            );
            deps.metrics.inc_counter("realm_ready");
        }
        Err(_) => {
            warn!(
                "Realm {:08x} ready wait timed out after {}s (client {}, elapsed_ms={})",
                realm_id,
                deps.config.realm_ready_timeout_secs,
                addr,
                client_connected_at.elapsed().as_millis()
            );
            deps.metrics.inc_counter("realm_ready_timeout");
            cleanup_pending_realm_setup(&deps, realm_id).await;
            // The device answers in the same ordered stream that carries everything else. If
            // that stream did not move at all, it is blocked (for example because the path
            // drops one packet every time it is resent) and no client can be served. Nothing
            // arrives after the blockage, so this never shows up as a gap.
            if deps.health.ptcp_rx_position.load(Ordering::Relaxed) == position_before {
                warn!("Nothing received from the device while waiting, restarting the session");
                let _ = deps
                    .shutdown_tx
                    .send(ShutdownReason::RestartPtcpReceiveStalled);
            }
            return;
        }
    }

    let (reader, writer) = client.into_split();
    tokio::spawn({
        let shutdown_rx = deps.shutdown_rx.clone();
        let peer = addr;
        let dh_tx = deps.dh_tx.clone();
        let channels = deps.channels.clone();
        let health = deps.health.clone();
        let reset_tracker = deps.reset_tracker.clone();
        async move {
            process_reader(
                reader,
                realm_id,
                peer,
                dh_tx,
                channels,
                health,
                reset_tracker,
                shutdown_rx,
            )
            .await;
        }
    });

    tokio::spawn({
        let channel = channel.clone();
        let channels = deps.channels.clone();
        let health = deps.health.clone();
        let reset_tracker = deps.reset_tracker.clone();
        let shutdown_rx = deps.shutdown_rx.clone();
        let peer = addr;
        async move {
            process_writer(
                writer,
                channel,
                realm_id,
                peer,
                channels,
                health,
                reset_tracker,
                shutdown_rx,
            )
            .await;
        }
    });
}

async fn cleanup_pending_realm_setup(deps: &AcceptDeps, realm_id: u32) {
    if deps
        .dh_tx
        .send(PTCPEvent::Disconnect(realm_id))
        .await
        .is_err()
    {
        warn!(
            "Failed to enqueue disconnect for pending realm {:08x}",
            realm_id
        );
    }
    deps.channels.lock().unwrap().remove(&realm_id);
    deps.conn_channels.lock().unwrap().remove(&realm_id);
}

pub(crate) fn schedule_client_setup(
    client: TcpStream,
    addr: SocketAddr,
    realm_id: u32,
    pipeline: &AcceptPipeline,
) {
    let permit = match pipeline.limits.pending_setups.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            warn!(
                "Dropping client {} (realm {:08x}): too many pending realm setups",
                addr, realm_id
            );
            pipeline.deps.metrics.inc_counter("realm_setup_rejected");
            return;
        }
    };

    let deps = pipeline.deps.clone();
    tokio::spawn(async move {
        let _permit = permit;
        handle_accepted_client(client, addr, realm_id, deps).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::InMemoryMetrics;
    use tokio::net::TcpListener;

    fn make_test_pipeline(
        cfg: Arc<Config>,
        metrics: MetricsHandle,
        dh_tx: mpsc::Sender<PTCPEvent>,
        health: Arc<HealthCounters>,
        reset_tracker: Arc<ResetBurstTracker>,
        channels: Arc<Mutex<HashMap<u32, ClientChannel>>>,
        conn_channels: Arc<Mutex<HashMap<u32, oneshot::Sender<bool>>>>,
        shutdown_rx: watch::Receiver<ShutdownReason>,
        shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
    ) -> AcceptPipeline {
        let deps = AcceptDeps::new(
            cfg.clone(),
            metrics,
            dh_tx,
            health,
            reset_tracker,
            channels,
            conn_channels,
            shutdown_rx,
            shutdown_tx,
        );
        let limits = AcceptLimits::new(cfg.max_pending_realm_setups);
        AcceptPipeline::new(deps, limits)
    }

    async fn make_accepted_client() -> (TcpStream, SocketAddr, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (accepted, peer_addr) = listener.accept().await.unwrap();
        let client_side = connector.await.unwrap();
        (accepted, peer_addr, client_side)
    }

    #[tokio::test]
    async fn client_setup_scheduling_is_not_serialized_by_ready_wait() {
        let mut cfg = Config::default();
        cfg.realm_ready_timeout_secs = 1;
        cfg.max_pending_realm_setups = 8;
        let cfg = Arc::new(cfg);
        let metrics: MetricsHandle = Arc::new(InMemoryMetrics::default());
        let health = Arc::new(HealthCounters::default());
        let reset_tracker = Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 20));
        let (dh_tx, mut dh_rx) = mpsc::channel::<PTCPEvent>(8);
        let channels = Arc::new(Mutex::new(HashMap::<u32, ClientChannel>::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::<u32, oneshot::Sender<bool>>::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let pipeline = make_test_pipeline(
            cfg.clone(),
            metrics.clone(),
            dh_tx.clone(),
            health,
            reset_tracker,
            channels,
            conn_channels,
            shutdown_rx,
            Arc::new(shutdown_tx),
        );

        let (accepted1, addr1, hold1) = make_accepted_client().await;
        let (accepted2, addr2, hold2) = make_accepted_client().await;
        let _hold_streams = (hold1, hold2);

        let started = Instant::now();
        schedule_client_setup(accepted1, addr1, 0x1111_1111, &pipeline);
        schedule_client_setup(accepted2, addr2, 0x2222_2222, &pipeline);

        let evt1 = tokio::time::timeout(Duration::from_millis(100), dh_rx.recv())
            .await
            .unwrap();
        let evt2 = tokio::time::timeout(Duration::from_millis(100), dh_rx.recv())
            .await
            .unwrap();

        assert!(matches!(evt1, Some(PTCPEvent::Connect(_))));
        assert!(matches!(evt2, Some(PTCPEvent::Connect(_))));
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "second setup was delayed by first realm-ready wait"
        );
    }

    #[tokio::test]
    async fn pending_realm_setup_limit_rejects_excess_clients() {
        let mut cfg = Config::default();
        cfg.realm_ready_timeout_secs = 1;
        cfg.max_pending_realm_setups = 1;
        let cfg = Arc::new(cfg);
        let metrics: MetricsHandle = Arc::new(InMemoryMetrics::default());
        let health = Arc::new(HealthCounters::default());
        let reset_tracker = Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 20));
        let (dh_tx, mut dh_rx) = mpsc::channel::<PTCPEvent>(8);
        let channels = Arc::new(Mutex::new(HashMap::<u32, ClientChannel>::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::<u32, oneshot::Sender<bool>>::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let pipeline = make_test_pipeline(
            cfg.clone(),
            metrics.clone(),
            dh_tx.clone(),
            health,
            reset_tracker,
            channels,
            conn_channels,
            shutdown_rx,
            Arc::new(shutdown_tx),
        );

        let (accepted1, addr1, hold1) = make_accepted_client().await;
        let (accepted2, addr2, hold2) = make_accepted_client().await;
        let _hold_streams = (hold1, hold2);

        schedule_client_setup(accepted1, addr1, 0x3333_3333, &pipeline);
        schedule_client_setup(accepted2, addr2, 0x4444_4444, &pipeline);

        let evt1 = tokio::time::timeout(Duration::from_millis(100), dh_rx.recv())
            .await
            .unwrap();
        assert!(matches!(evt1, Some(PTCPEvent::Connect(0x3333_3333))));
        let evt2 = tokio::time::timeout(Duration::from_millis(100), dh_rx.recv()).await;
        assert!(
            evt2.is_err(),
            "second client should be rejected while pending limit is full"
        );
    }

    #[test]
    fn allocate_unique_realm_id_retries_until_unused() {
        let channels = Arc::new(Mutex::new(HashMap::<u32, ClientChannel>::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::<u32, oneshot::Sender<bool>>::new()));
        channels
            .lock()
            .unwrap()
            .insert(0xAAAA_AAAA, ClientChannel::new());

        let mut ids = vec![0xAAAA_AAAA, 0xBBBB_BBBB].into_iter();
        let allocated = allocate_unique_realm_id_with(&channels, &conn_channels, 4, || {
            ids.next().expect("test id stream exhausted")
        });

        assert_eq!(allocated, Some(0xBBBB_BBBB));
    }

    #[tokio::test]
    async fn handle_accepted_client_does_not_overwrite_existing_realm_mapping() {
        let mut cfg = Config::default();
        cfg.realm_ready_timeout_secs = 1;
        let cfg = Arc::new(cfg);
        let metrics: MetricsHandle = Arc::new(InMemoryMetrics::default());
        let health = Arc::new(HealthCounters::default());
        let reset_tracker = Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 20));
        let (dh_tx, mut dh_rx) = mpsc::channel::<PTCPEvent>(8);
        let channels = Arc::new(Mutex::new(HashMap::<u32, ClientChannel>::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::<u32, oneshot::Sender<bool>>::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);

        let existing_channel = ClientChannel::new();
        channels
            .lock()
            .unwrap()
            .insert(0xDEAD_BEEF, existing_channel.clone());
        let (existing_conn_tx, mut existing_conn_rx) = oneshot::channel::<bool>();
        conn_channels
            .lock()
            .unwrap()
            .insert(0xDEAD_BEEF, existing_conn_tx);

        let deps = AcceptDeps::new(
            cfg,
            metrics,
            dh_tx,
            health,
            reset_tracker,
            channels.clone(),
            conn_channels.clone(),
            shutdown_rx,
            Arc::new(shutdown_tx),
        );
        let (accepted, addr, client_side) = make_accepted_client().await;
        let _hold_stream = client_side;

        handle_accepted_client(accepted, addr, 0xDEAD_BEEF, deps).await;

        let evt = tokio::time::timeout(Duration::from_millis(50), dh_rx.recv()).await;
        assert!(
            !matches!(evt, Ok(Some(PTCPEvent::Connect(_)))),
            "no PTCP connect should be sent for colliding realm id"
        );
        assert_eq!(
            channels.lock().unwrap().len(),
            1,
            "collision must not replace existing realm mapping"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut existing_conn_rx)
                .await
                .is_err(),
            "existing realm waiter should still be intact after collision reject"
        );
    }

    #[tokio::test]
    async fn handle_accepted_client_disconnects_realm_after_ready_timeout() {
        let mut cfg = Config::default();
        cfg.realm_ready_timeout_secs = 0;
        let cfg = Arc::new(cfg);
        let metrics: MetricsHandle = Arc::new(InMemoryMetrics::default());
        let health = Arc::new(HealthCounters::default());
        let reset_tracker = Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 20));
        let (dh_tx, mut dh_rx) = mpsc::channel::<PTCPEvent>(8);
        let channels = Arc::new(Mutex::new(HashMap::<u32, ClientChannel>::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::<u32, oneshot::Sender<bool>>::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let deps = AcceptDeps::new(
            cfg,
            metrics,
            dh_tx,
            health,
            reset_tracker,
            channels.clone(),
            conn_channels.clone(),
            shutdown_rx,
            Arc::new(shutdown_tx),
        );
        let (accepted, addr, client_side) = make_accepted_client().await;
        let _hold_stream = client_side;

        handle_accepted_client(accepted, addr, 0xCAFE_BABE, deps).await;

        assert!(matches!(
            dh_rx.recv().await,
            Some(PTCPEvent::Connect(0xCAFE_BABE))
        ));
        assert!(matches!(
            dh_rx.recv().await,
            Some(PTCPEvent::Disconnect(0xCAFE_BABE))
        ));
        assert!(
            channels.lock().unwrap().is_empty(),
            "timed-out realm channel should be removed"
        );
        assert!(
            conn_channels.lock().unwrap().is_empty(),
            "timed-out realm waiter should be removed"
        );
    }

    #[tokio::test]
    async fn handle_accepted_client_disconnects_realm_after_ready_waiter_drops() {
        let mut cfg = Config::default();
        cfg.realm_ready_timeout_secs = 1;
        let cfg = Arc::new(cfg);
        let metrics: MetricsHandle = Arc::new(InMemoryMetrics::default());
        let health = Arc::new(HealthCounters::default());
        let reset_tracker = Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 20));
        let (dh_tx, mut dh_rx) = mpsc::channel::<PTCPEvent>(8);
        let channels = Arc::new(Mutex::new(HashMap::<u32, ClientChannel>::new()));
        let conn_channels = Arc::new(Mutex::new(HashMap::<u32, oneshot::Sender<bool>>::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let deps = AcceptDeps::new(
            cfg,
            metrics,
            dh_tx,
            health,
            reset_tracker,
            channels.clone(),
            conn_channels.clone(),
            shutdown_rx,
            Arc::new(shutdown_tx),
        );
        let (accepted, addr, client_side) = make_accepted_client().await;
        let _hold_stream = client_side;

        let setup = tokio::spawn(handle_accepted_client(accepted, addr, 0xABCD_1234, deps));
        assert!(matches!(
            dh_rx.recv().await,
            Some(PTCPEvent::Connect(0xABCD_1234))
        ));
        conn_channels.lock().unwrap().remove(&0xABCD_1234);
        setup.await.unwrap();

        assert!(matches!(
            dh_rx.recv().await,
            Some(PTCPEvent::Disconnect(0xABCD_1234))
        ));
        assert!(
            channels.lock().unwrap().is_empty(),
            "failed realm channel should be removed"
        );
        assert!(
            conn_channels.lock().unwrap().is_empty(),
            "failed realm waiter should be removed"
        );
    }

    /// Runs one client into the ready timeout and returns the resulting shutdown reason.
    async fn reason_after_ready_timeout(received_meanwhile: u64) -> ShutdownReason {
        let mut cfg = Config::default();
        cfg.realm_ready_timeout_secs = 1;
        let health = Arc::new(HealthCounters::default());
        health.ptcp_rx_position.store(1383, Ordering::Relaxed);
        let (dh_tx, mut dh_rx) = mpsc::channel::<PTCPEvent>(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownReason::Stop);
        let deps = AcceptDeps::new(
            Arc::new(cfg),
            Arc::new(InMemoryMetrics::default()),
            dh_tx,
            health.clone(),
            Arc::new(ResetBurstTracker::new(Duration::from_secs(60), 20)),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            shutdown_rx.clone(),
            Arc::new(shutdown_tx),
        );
        let (accepted, addr, _client_side) = make_accepted_client().await;
        let setup = tokio::spawn(handle_accepted_client(accepted, addr, 0x1234, deps));
        assert!(matches!(
            dh_rx.recv().await,
            Some(PTCPEvent::Connect(0x1234))
        ));
        health
            .ptcp_rx_position
            .fetch_add(received_meanwhile, Ordering::Relaxed);
        setup.await.unwrap();
        let reason = *shutdown_rx.borrow();
        reason
    }

    #[tokio::test]
    async fn ready_timeout_restarts_the_session_only_if_nothing_was_received() {
        assert_eq!(
            reason_after_ready_timeout(0).await,
            ShutdownReason::RestartPtcpReceiveStalled
        );
        assert_eq!(
            reason_after_ready_timeout(1).await,
            ShutdownReason::Stop,
            "one unanswered client must not disturb the others"
        );
    }
}
