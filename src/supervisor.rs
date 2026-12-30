use std::sync::Arc;
use std::time::{Duration, Instant};

use log::{info, warn};
use rand::Rng;
use tokio::sync::watch;

use crate::config::Config;
use crate::shutdown::ShutdownReason;

pub async fn run_loop<F, Fut>(
    bind_address: String,
    bind_port: u16,
    remote_port: u16,
    serial: String,
    relay: bool,
    buffer_ms: u64,
    config: Arc<Config>,
    metrics: crate::metrics::MetricsHandle,
    mut run_once: F,
) where
    F: FnMut(
        String,
        u16,
        u16,
        String,
        bool,
        u64,
        Arc<Config>,
        crate::metrics::MetricsHandle,
        Arc<watch::Sender<ShutdownReason>>,
        watch::Receiver<ShutdownReason>,
    ) -> Fut,
    Fut: std::future::Future<Output = ShutdownReason>,
{
    let mut iteration: u64 = 0;
    let mut backoff_secs: u64 = config.restart_backoff_initial_secs;

    loop {
        iteration += 1;
        info!("Starting server iteration {}", iteration);
        let iteration_started = Instant::now();

        let (shutdown_tx, shutdown_rx) = watch::channel::<ShutdownReason>(ShutdownReason::Stop);
        let shutdown_tx = Arc::new(shutdown_tx);

        let reason = run_once(
            bind_address.clone(),
            bind_port,
            remote_port,
            serial.clone(),
            relay,
            buffer_ms,
            config.clone(),
            metrics.clone(),
            shutdown_tx.clone(),
            shutdown_rx.clone(),
        )
        .await;
        let iteration_duration = iteration_started.elapsed();

        match reason {
            ShutdownReason::Stop => {
                info!("Shutdown reason: Stop (iteration {})", iteration);
                break;
            }
            restart_reason if restart_reason.is_restart() => {
                metrics.inc_counter("restart");
                let delay = restart_delay(
                    restart_reason,
                    iteration_duration,
                    &mut backoff_secs,
                    &config,
                );
                warn!(
                    "Shutdown reason: {:?}, re-handshaking in {}ms (iteration {}, ran {}s)",
                    restart_reason,
                    delay.as_millis(),
                    iteration,
                    iteration_duration.as_secs()
                );
                tokio::time::sleep(delay).await;
            }
            other => {
                warn!(
                    "Unexpected shutdown reason {:?}; stopping supervisor",
                    other
                );
                break;
            }
        }
    }
}

/// Reconnect at once after a healthy run, such as when the relay reaches its time limit, and
/// wait longer each time while sessions keep failing.
fn restart_delay(
    reason: ShutdownReason,
    ran_for: Duration,
    backoff_secs: &mut u64,
    config: &Config,
) -> Duration {
    // Switches are limited by `RelayHistory`, and the next relay is known to be available.
    if reason == ShutdownReason::RestartBadRelay {
        return Duration::ZERO;
    }
    let healthy_after_secs = if reason.is_transport_loss() {
        config.restart_backoff_loss_reset_after_secs
    } else {
        config.restart_backoff_reset_after_secs
    };
    if ran_for >= Duration::from_secs(healthy_after_secs) {
        *backoff_secs = config.restart_backoff_initial_secs;
        return Duration::ZERO;
    }
    let jitter_ms = rand::thread_rng().gen_range(0..=config.restart_backoff_jitter_ms);
    let delay = Duration::from_secs(*backoff_secs) + Duration::from_millis(jitter_ms);
    *backoff_secs = (backoff_secs.saturating_mul(2)).min(config.restart_backoff_max_secs);
    delay
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_waits_only_while_sessions_keep_failing() {
        let config = Config {
            restart_backoff_jitter_ms: 0,
            ..Config::default()
        };
        let mut backoff = config.restart_backoff_initial_secs;
        let mut delay = |reason, ran_secs| {
            restart_delay(reason, Duration::from_secs(ran_secs), &mut backoff, &config).as_secs()
        };

        assert_eq!(delay(ShutdownReason::RestartPtcpSendRefused, 1800), 0);
        assert_eq!(delay(ShutdownReason::Restart, 15), 1);
        assert_eq!(delay(ShutdownReason::Restart, 15), 2);
        assert_eq!(delay(ShutdownReason::RestartBadRelay, 40), 0);
        assert_eq!(delay(ShutdownReason::RestartPtcpGap, 120), 4);
        assert_eq!(delay(ShutdownReason::RestartWatchdog, 120), 0);
        assert_eq!(delay(ShutdownReason::Restart, 1), 1);
    }
}
