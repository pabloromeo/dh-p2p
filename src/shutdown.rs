#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownReason {
    Stop,
    Restart,
    RestartWatchdog,
    RestartPtcpSendRefused,
    RestartPtcpReadFatal,
    /// Inbound bytes were lost and the device did not resend them in time
    RestartPtcpGap,
    /// The device stopped acknowledging outbound data
    RestartPtcpSendStalled,
    /// The device stopped delivering data and left a new client unanswered
    RestartPtcpReceiveStalled,
    /// The relay keeps losing data and a better one is available
    RestartBadRelay,
    /// The device ended the session
    RestartPtcpPeerClosed,
}

impl ShutdownReason {
    pub fn is_restart(self) -> bool {
        self != ShutdownReason::Stop
    }

    /// Transport failures that may come straight back after a reconnect on a bad path.
    pub fn is_transport_loss(self) -> bool {
        matches!(
            self,
            ShutdownReason::RestartPtcpGap
                | ShutdownReason::RestartPtcpSendStalled
                | ShutdownReason::RestartPtcpReceiveStalled
        )
    }

    pub fn is_ptcp_send_refused(self) -> bool {
        matches!(self, ShutdownReason::RestartPtcpSendRefused)
    }
}
