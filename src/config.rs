#[derive(Clone, Debug)]
pub struct Config {
    pub heartbeat_interval_secs: u64,
    pub heartbeat_missed_limit: u64,
    pub heartbeat_timeout_grace_secs: u64,
    pub health_interval_secs: u64,
    pub enable_probe: bool,
    pub probe_port: u16,
    pub restart_backoff_initial_secs: u64,
    pub restart_backoff_max_secs: u64,
    pub restart_backoff_jitter_ms: u64,
    pub restart_backoff_reset_after_secs: u64,
    /// Healthy run needed to reset the backoff after a restart caused by packet loss
    pub restart_backoff_loss_reset_after_secs: u64,
    /// How long inbound data may wait for missing bytes before the session is restarted
    pub gap_timeout_ms: u64,
    pub handshake_timeout_secs: u64,
    pub realm_ready_timeout_secs: u64,
    pub max_pending_realm_setups: usize,
    pub reset_burst_warn_threshold_per_minute: u64,
    /// Packets queued per client. Large enough that a busy main stream (about 60 packets/s)
    /// survives a client stall until the 5s stall limit, rather than overflowing first.
    pub channel_capacity: usize,
    pub jitter_buffer_ms: u64,
}

impl Config {
    pub fn ptcp_inactivity_timeout_secs(&self) -> u64 {
        self.heartbeat_interval_secs
            .saturating_mul(self.heartbeat_missed_limit)
            .saturating_add(self.heartbeat_timeout_grace_secs)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: 5,
            heartbeat_missed_limit: 2,
            heartbeat_timeout_grace_secs: 0,
            health_interval_secs: 60,
            enable_probe: false,
            probe_port: 8080,
            restart_backoff_initial_secs: 1,
            restart_backoff_max_secs: 30,
            restart_backoff_jitter_ms: 500,
            restart_backoff_reset_after_secs: 60,
            restart_backoff_loss_reset_after_secs: 600,
            gap_timeout_ms: 5_000,
            handshake_timeout_secs: 15,
            realm_ready_timeout_secs: 10,
            max_pending_realm_setups: 128,
            reset_burst_warn_threshold_per_minute: 20,
            channel_capacity: 512,
            jitter_buffer_ms: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn default_ptcp_inactivity_timeout_uses_sdk_proxy_keepalive_experiment() {
        let cfg = Config::default();

        assert_eq!(cfg.heartbeat_interval_secs, 5);
        assert_eq!(cfg.heartbeat_missed_limit, 2);
        assert_eq!(cfg.heartbeat_timeout_grace_secs, 0);
        assert_eq!(cfg.ptcp_inactivity_timeout_secs(), 10);
    }
}
