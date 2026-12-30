//! Leaves a relay that keeps losing data, once a better one is available.

use std::{
    collections::VecDeque,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

use log::{info, warn};
use tokio::sync::watch;

use crate::{
    process::HealthCounters,
    shutdown::ShutdownReason,
    transport::{handshake::better_relay_available, relay_history::RelayHistory},
};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
const WINDOW_SAMPLES: usize = 6;
/// Healthy relays stay below 4%, and the bad ones seen so far lost about half.
const BAD_LOSS_PERCENT: u64 = 10;
/// More than one receive window (64 KiB), so that a single burst is not enough.
const MIN_LOST_BYTES: u64 = 100_000;
const SEARCH_INTERVAL: Duration = Duration::from_secs(15);

/// Running totals of a session, in bytes.
#[derive(Clone, Copy, Default)]
struct Totals {
    received: u64,
    /// Not there yet when later data arrived.
    missing: u64,
    /// Missing, but only because the network changed the order. Some relays do this to more
    /// than 10% of the packets without losing any, which does not affect the video.
    reordered: u64,
}

/// Loss over the last `WINDOW_SAMPLES` intervals.
#[derive(Default)]
struct LossWindow {
    totals: VecDeque<Totals>,
}

impl LossWindow {
    /// Add the current totals. Returns the loss in percent if it is too high.
    fn add(&mut self, new: Totals) -> Option<u64> {
        self.totals.push_back(new);
        if self.totals.len() <= WINDOW_SAMPLES {
            return None;
        }
        let old = self.totals.pop_front().unwrap();
        let received = new.received - old.received;
        let lost = (new.missing - old.missing).saturating_sub(new.reordered - old.reordered);
        // Lost data is resent, so it is normally part of `received` as well.
        let percent = (lost * 100 / received.max(1)).min(100);
        (lost >= MIN_LOST_BYTES && percent >= BAD_LOSS_PERCENT).then_some(percent)
    }
}

/// Runs until the session ends. The session keeps going while another relay is searched for,
/// because poor video is better than none.
pub async fn watch_relay(
    serial: String,
    agent: String,
    relays: Arc<RelayHistory>,
    health: Arc<HealthCounters>,
    shutdown_tx: Arc<watch::Sender<ShutdownReason>>,
    mut shutdown: watch::Receiver<ShutdownReason>,
) {
    tokio::select! {
        _ = wait_for_better_relay(&serial, &agent, &relays, &health) => {
            relays.note_switch(Instant::now());
            let _ = shutdown_tx.send(ShutdownReason::RestartBadRelay);
        }
        _ = shutdown.changed() => {}
    }
}

async fn wait_for_better_relay(
    serial: &str,
    agent: &str,
    relays: &RelayHistory,
    health: &HealthCounters,
) {
    let mut window = LossWindow::default();
    let mut searched_at: Option<Instant> = None;
    let mut limit_logged = false;
    let mut interval = tokio::time::interval(SAMPLE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        interval.tick().await;
        let Some(loss) = window.add(Totals {
            received: health.ptcp_rx_position.load(Ordering::Relaxed),
            missing: health.ptcp_missing_total.load(Ordering::Relaxed),
            reordered: health.ptcp_reordered_bytes_total.load(Ordering::Relaxed),
        }) else {
            continue;
        };
        let now = Instant::now();
        relays.note_failure(agent, now);
        if !relays.may_switch(now) {
            if !limit_logged {
                warn!(
                    "Relay {} is losing {}% of the data, but so did the last ones. Staying on it",
                    agent, loss
                );
                limit_logged = true;
            }
            continue;
        }
        if searched_at.is_some_and(|at| at.elapsed() < SEARCH_INTERVAL) {
            continue;
        }
        searched_at = Some(now);
        warn!(
            "Relay {} is losing {}% of the data, looking for another",
            agent, loss
        );
        match better_relay_available(serial, relays).await {
            Ok(true) => {
                info!("Found another relay, switching");
                return;
            }
            Ok(false) => info!("No better relay available yet, staying on this one"),
            Err(e) => info!("Could not look for another relay: {}", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totals(i: u64, received: u64, missing: u64, reordered: u64) -> Totals {
        Totals {
            received: i * received,
            missing: i * missing,
            reordered: i * reordered,
        }
    }

    /// Feed the same traffic per interval and return the first loss reported.
    fn loss_of(received: u64, missing: u64, reordered: u64) -> Option<u64> {
        let mut window = LossWindow::default();
        (0..20).find_map(|i| window.add(totals(i, received, missing, reordered)))
    }

    #[test]
    fn only_heavy_loss_is_reported() {
        // Per 5s, from production logs: the bad relay, and the worst minute of a good one.
        assert_eq!(loss_of(200_000, 113_000, 0), Some(56));
        assert_eq!(loss_of(1_620_000, 60_000, 1_000), None);
        assert_eq!(loss_of(1_000, 900, 0), None);
        assert_eq!(loss_of(0, 0, 0), None);
    }

    #[test]
    fn reordering_is_not_loss() {
        // Per 5s, from a relay in production that reordered 12% of the packets.
        assert_eq!(loss_of(1_630_000, 250_000, 275_000), None);
        assert_eq!(loss_of(1_630_000, 250_000, 230_000), None);
        assert_eq!(loss_of(200_000, 113_000, 13_000), Some(50));
    }

    #[test]
    fn one_burst_is_not_enough() {
        let mut window = LossWindow::default();
        for i in 0..20 {
            let missing = if i < 8 { 0 } else { 64 * 1024 };
            let new = Totals {
                missing,
                ..totals(i, 20_000, 0, 0)
            };
            assert_eq!(window.add(new), None);
        }
    }

    #[test]
    fn a_full_window_is_needed() {
        let mut window = LossWindow::default();
        for i in 0..WINDOW_SAMPLES as u64 {
            assert_eq!(window.add(totals(i, 200_000, 100_000, 0)), None);
        }
        assert_eq!(window.add(totals(6, 200_000, 100_000, 0)), Some(50));
    }
}
