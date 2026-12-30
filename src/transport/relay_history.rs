//! Remembers relays that recently lost data, so a reconnect can ask for a different one.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const AVOID_FOR: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
pub struct RelayHistory {
    failed: Mutex<HashMap<String, Instant>>,
}

impl RelayHistory {
    pub fn note_failure(&self, relay: &str, now: Instant) {
        self.failed.lock().unwrap().insert(relay.to_string(), now);
    }

    /// When the relay last failed, if that was recent enough to avoid it.
    pub fn failed_at(&self, relay: &str, now: Instant) -> Option<Instant> {
        let at = *self.failed.lock().unwrap().get(relay)?;
        (now.saturating_duration_since(at) < AVOID_FOR).then_some(at)
    }

    /// Of relays that all failed recently, the one whose failure is longest ago.
    pub fn least_bad(&self, relays: Vec<String>, now: Instant) -> Option<String> {
        relays.into_iter().min_by_key(|r| self.failed_at(r, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_expire_and_the_oldest_failure_is_preferred() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(60);
        let history = RelayHistory::default();
        history.note_failure("a", t0);
        history.note_failure("b", later);

        assert!(history.failed_at("a", later).is_some());
        assert!(history.failed_at("c", later).is_none());
        assert!(history.failed_at("a", t0 + AVOID_FOR).is_none());
        assert_eq!(
            history.least_bad(vec!["b".into(), "a".into()], later),
            Some("a".into())
        );
        assert_eq!(history.least_bad(vec![], later), None);
    }
}
