//! In-order reassembly of the inbound PTCP byte stream.
//!
//! Every non-empty PTCP body (payloads, status, heartbeats, ...) occupies a range of a
//! single u32 sequence space. Bodies are released strictly in order; anything that
//! arrives ahead of a gap is held until the missing bytes turn up.

use std::collections::BTreeMap;
use std::time::Instant;

/// How far ahead of the cursor data is held. The device may only send one receive
/// window (64 KiB) ahead, so this is just a memory bound for misbehaving peers.
const MAX_AHEAD: u64 = 1024 * 1024;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Arrival {
    /// Bodies now in order, each with its starting sequence number.
    pub ready: Vec<(u32, Vec<u8>)>,
    /// Bytes missing in front of this segment, if it opened a new gap.
    pub gap_opened: Option<u64>,
    /// Filled (part of) a gap.
    pub filled_gap: bool,
    /// Contained nothing new.
    pub duplicate: bool,
    /// Too far ahead to hold.
    pub discarded: bool,
}

#[derive(Debug)]
pub struct Reassembler {
    /// Next expected byte, extended to 64 bits so ordering survives the u32 wrap.
    next: u64,
    held: BTreeMap<u64, Vec<u8>>,
    gap_since: Option<Instant>,
}

impl Reassembler {
    pub fn new(start: u32) -> Self {
        Self {
            // Start one epoch up so sequence numbers just behind the cursor stay positive.
            next: (1 << 32) | u64::from(start),
            held: BTreeMap::new(),
            gap_since: None,
        }
    }

    /// Next expected sequence number, i.e. the cumulative ACK.
    pub fn cursor(&self) -> u32 {
        self.next as u32
    }

    /// When the current gap started blocking delivery.
    pub fn gap_since(&self) -> Option<Instant> {
        self.gap_since
    }

    fn extend(&self, seq: u32) -> u64 {
        let delta = seq.wrapping_sub(self.next as u32) as i32;
        self.next.wrapping_add(i64::from(delta) as u64)
    }

    /// Advance past an in-order body that the caller consumed itself (handshake).
    pub fn skip_in_order(&mut self, seq: u32, len: usize) {
        if seq == self.cursor() {
            self.next += len as u64;
        }
    }

    pub fn insert(&mut self, seq: u32, mut body: Vec<u8>, now: Instant) -> Arrival {
        let mut arrival = Arrival::default();
        if body.is_empty() {
            return arrival;
        }
        let start = self.extend(seq);
        let end = start + body.len() as u64;

        if end <= self.next {
            arrival.duplicate = true;
            return arrival;
        }
        if start > self.next {
            if end - self.next > MAX_AHEAD {
                arrival.discarded = true;
                return arrival;
            }
            if self.held.get(&start).is_some_and(|b| b.len() >= body.len()) {
                arrival.duplicate = true;
                return arrival;
            }
            let covered_to = self
                .held
                .range(..start)
                .map(|(s, b)| s + b.len() as u64)
                .max()
                .unwrap_or(self.next);
            let is_new_tail = self.held.range(start..).next().is_none();
            if is_new_tail && covered_to < start {
                arrival.gap_opened = Some(start - covered_to);
            } else if !is_new_tail {
                arrival.filled_gap = true;
            }
            self.held.insert(start, body);
            self.gap_since.get_or_insert(now);
            return arrival;
        }

        // In order, possibly repeating bytes that were already delivered.
        arrival.filled_gap = !self.held.is_empty();
        body.drain(..(self.next - start) as usize);
        self.release(body, &mut arrival);
        while let Some((&held_start, _)) = self.held.first_key_value() {
            if held_start > self.next {
                break;
            }
            let (_, mut held) = self.held.pop_first().unwrap();
            let overlap = ((self.next - held_start) as usize).min(held.len());
            held.drain(..overlap);
            if !held.is_empty() {
                self.release(held, &mut arrival);
            }
        }
        // Progress was made, so any gap that is still open gets a fresh deadline.
        self.gap_since = (!self.held.is_empty()).then_some(now);
        arrival
    }

    fn release(&mut self, body: Vec<u8>, arrival: &mut Arrival) {
        let seq = self.cursor();
        self.next += body.len() as u64;
        arrival.ready.push((seq, body));
    }

    /// Missing ranges as inclusive offsets from the cursor, as PTCP NACKs encode them.
    pub fn missing(&self, max_ranges: usize) -> Vec<(u16, u16)> {
        let mut ranges = Vec::new();
        let mut at = self.next;
        for (&start, body) in &self.held {
            if start > at {
                let (lo, hi) = (at - self.next, start - 1 - self.next);
                let Ok(lo) = u16::try_from(lo) else { break };
                ranges.push((lo, u16::try_from(hi).unwrap_or(u16::MAX)));
                if ranges.len() == max_ranges {
                    break;
                }
            }
            at = at.max(start + body.len() as u64);
        }
        ranges
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

    fn bytes(arrival: &Arrival) -> Vec<u8> {
        arrival.ready.iter().flat_map(|(_, b)| b.clone()).collect()
    }

    #[test]
    fn reports_every_missing_range_relative_to_the_cursor() {
        let now = Instant::now();
        let mut r = Reassembler::new(100);
        assert_eq!(
            r.insert(110, vec![0; 10], now).gap_opened,
            Some(10),
            "first hole"
        );
        assert_eq!(r.insert(120, vec![0; 10], now).gap_opened, None);
        assert_eq!(r.insert(135, vec![0; 5], now).gap_opened, Some(5));
        assert_eq!(r.missing(16), vec![(0, 9), (30, 34)]);
        assert_eq!(r.missing(1), vec![(0, 9)]);
        assert_eq!(r.cursor(), 100);
    }

    #[test]
    fn gap_clock_restarts_on_progress_and_clears_when_filled() {
        let t0 = Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(1);
        let mut r = Reassembler::new(0);
        r.insert(10, vec![0; 10], t0);
        r.insert(30, vec![0; 10], t0);
        assert_eq!(r.gap_since(), Some(t0));
        assert!(r.insert(0, vec![0; 10], t1).filled_gap);
        assert_eq!(r.gap_since(), Some(t1), "second gap still open");
        r.insert(20, vec![0; 10], t1);
        assert_eq!(r.gap_since(), None);
        assert_eq!(r.cursor(), 40);
    }

    #[test]
    fn far_ahead_data_is_not_held() {
        let mut r = Reassembler::new(0);
        assert!(
            r.insert(MAX_AHEAD as u32, vec![0; 10], Instant::now())
                .discarded
        );
        assert_eq!(r.gap_since(), None);
    }

    /// Any mix of reordering, duplication and overlap must yield the original bytes.
    #[test]
    fn random_delivery_order_reproduces_the_stream_across_the_wrap() {
        let mut rng = StdRng::seed_from_u64(42);
        for round in 0..200 {
            let start = 0u32.wrapping_sub(rng.gen_range(0..4000));
            let data: Vec<u8> = (0..4000).map(|_| rng.gen()).collect();
            let mut segments = Vec::new();
            let mut at = 0;
            while at < data.len() {
                let end = (at + rng.gen_range(1..300)).min(data.len());
                let from = at - rng.gen_range(0..=at.min(20));
                segments.push((from, end));
                if rng.gen_bool(0.2) {
                    segments.push((from, end));
                }
                at = end;
            }
            segments.shuffle(&mut rng);

            let mut r = Reassembler::new(start);
            let mut out = Vec::new();
            for (from, end) in segments {
                let seq = start.wrapping_add(from as u32);
                out.extend(bytes(&r.insert(
                    seq,
                    data[from..end].to_vec(),
                    Instant::now(),
                )));
                assert_eq!(r.cursor(), start.wrapping_add(out.len() as u32));
            }
            assert_eq!(out, data, "round {}", round);
            assert_eq!(r.gap_since(), None);
        }
    }
}
