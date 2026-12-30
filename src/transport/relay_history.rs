//! Remembers which relays lost data and which relay servers exist, so that a reconnect can end
//! up somewhere else.
//!
//! A relay *server* is what `/online/relay` returns. It hands out *agents*, which carry the
//! traffic and are what goes bad. Some servers keep handing out the same agent, and the same
//! server is offered for minutes at a time, so asking again is often not enough.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const AVOID_FOR: Duration = Duration::from_secs(60 * 60);
/// When every relay looks bad the problem is elsewhere, and switching only interrupts video.
const MAX_SWITCHES: usize = 3;
const SWITCH_PERIOD: Duration = Duration::from_secs(60 * 60);

#[derive(Default)]
struct Inner {
    failed_agents: HashMap<String, Instant>,
    servers: Vec<String>,
    switches: Vec<Instant>,
}

#[derive(Default)]
pub struct RelayHistory(Mutex<Inner>);

/// Agents get a new port for every session.
fn host(addr: &str) -> &str {
    addr.rsplit_once(':').map_or(addr, |(host, _)| host)
}

impl RelayHistory {
    pub fn note_failure(&self, agent: &str, now: Instant) {
        let mut inner = self.0.lock().unwrap();
        inner.failed_agents.insert(host(agent).to_string(), now);
    }

    /// When the agent last failed, if that was recent enough to avoid it.
    pub fn failed_at(&self, agent: &str, now: Instant) -> Option<Instant> {
        let at = *self.0.lock().unwrap().failed_agents.get(host(agent))?;
        (now.saturating_duration_since(at) < AVOID_FOR).then_some(at)
    }

    pub fn note_server(&self, server: &str) {
        let mut inner = self.0.lock().unwrap();
        if !inner.servers.iter().any(|s| s == server) {
            inner.servers.push(server.to_string());
        }
    }

    pub fn forget_server(&self, server: &str) {
        self.0.lock().unwrap().servers.retain(|s| s != server);
    }

    /// The offered server, followed by the others that are known to work.
    pub fn servers_from(&self, offered: &str) -> Vec<String> {
        let inner = self.0.lock().unwrap();
        let others = inner.servers.iter().filter(|s| *s != offered).cloned();
        std::iter::once(offered.to_string()).chain(others).collect()
    }

    pub fn may_switch(&self, now: Instant) -> bool {
        let mut inner = self.0.lock().unwrap();
        inner
            .switches
            .retain(|at| now.saturating_duration_since(*at) < SWITCH_PERIOD);
        inner.switches.len() < MAX_SWITCHES
    }

    pub fn note_switch(&self, now: Instant) {
        self.0.lock().unwrap().switches.push(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agents_are_avoided_on_any_port_until_the_failure_expires() {
        let t0 = Instant::now();
        let history = RelayHistory::default();
        history.note_failure("192.0.2.1:1000", t0);

        assert_eq!(history.failed_at("192.0.2.1:2000", t0), Some(t0));
        assert_eq!(history.failed_at("192.0.2.2:1000", t0), None);
        assert_eq!(history.failed_at("192.0.2.1:1000", t0 + AVOID_FOR), None);
    }

    #[test]
    fn the_offered_server_comes_first_and_only_once() {
        let history = RelayHistory::default();
        for server in ["a:1", "b:1", "a:1", "c:1"] {
            history.note_server(server);
        }
        history.forget_server("c:1");
        assert_eq!(history.servers_from("b:1"), ["b:1", "a:1"]);
        assert_eq!(history.servers_from("new:1"), ["new:1", "a:1", "b:1"]);
    }

    #[test]
    fn switches_are_limited_per_period() {
        let t0 = Instant::now();
        let history = RelayHistory::default();
        for _ in 0..MAX_SWITCHES {
            assert!(history.may_switch(t0));
            history.note_switch(t0);
        }
        assert!(!history.may_switch(t0));
        assert!(history.may_switch(t0 + SWITCH_PERIOD));
    }
}
