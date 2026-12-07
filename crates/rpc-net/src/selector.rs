//! Passive, bounded selector state; no probes, DNS, storage or background tasks.
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default)]
pub struct Sample {
    pub rtt_ms: f64,
    pub jitter_ms: f64,
    pub throughput_bps: f64,
    pub success_rate: f64,
    pub errors: u32,
    pub active: u32,
    pub measured: Option<Instant>,
    pub cooldown_until: Option<Instant>,
}

impl Sample {
    pub fn connected(&mut self, latency: Option<Duration>, now: Instant) {
        let success = if latency.is_some() { 1.0 } else { 0.0 };
        let alpha = if self.measured.is_none() { 1.0 } else { 0.2 };
        self.success_rate += alpha * (success - self.success_rate);
        if let Some(latency) = latency {
            let value = latency.as_secs_f64() * 1000.0;
            self.jitter_ms += alpha * ((value - self.rtt_ms).abs() - self.jitter_ms);
            self.rtt_ms += alpha * (value - self.rtt_ms);
            self.errors = 0;
            self.cooldown_until = None;
        } else {
            self.errors = self.errors.saturating_add(1);
            if self.errors >= 3 {
                self.cooldown_until =
                    Some(now + Duration::from_secs((1u64 << self.errors.min(6)).min(60)));
            }
        }
        self.measured = Some(now);
    }

    pub fn transferred(&mut self, bytes: u64, elapsed: Duration) {
        if bytes < 16 * 1024 || elapsed < Duration::from_millis(100) {
            return;
        }
        let rate = bytes as f64 / elapsed.as_secs_f64();
        self.throughput_bps = if self.throughput_bps == 0.0 {
            rate
        } else {
            0.8 * self.throughput_bps + 0.2 * rate
        };
    }

    pub fn available(&self, now: Instant) -> bool {
        self.cooldown_until.is_none_or(|until| now >= until)
    }

    pub fn score(&self, now: Instant) -> f64 {
        if !self.available(now) {
            return f64::INFINITY;
        }
        let stale = self.measured.map_or(120.0, |time| {
            now.saturating_duration_since(time).as_secs_f64().min(300.0)
        });
        self.rtt_ms.max(1.0)
            + self.jitter_ms
            + (1.0 - self.success_rate) * 500.0
            + f64::from(self.active) * 5.0
            + stale
            - self.throughput_bps.max(1.0).ln().min(20.0) * 2.0
    }
}

pub fn rendezvous(key: &[u8], member: &str) -> u64 {
    // Stable across runs and member ordering; membership changes only remap affected keys.
    let mut hash = 0xcbf29ce484222325u64;
    for byte in key
        .iter()
        .chain(std::iter::once(&0xff))
        .chain(member.as_bytes())
    {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn breaker_cooldown_and_passive_throughput_are_independent_of_latency() {
        let now = Instant::now();
        let mut sample = Sample::default();
        for _ in 0..3 {
            sample.connected(None, now);
        }
        assert!(!sample.available(now));
        assert!(sample.available(now + Duration::from_secs(61)));
        sample.connected(Some(Duration::from_millis(20)), now);
        let rtt = sample.rtt_ms;
        sample.transferred(1_000_000, Duration::from_secs(1));
        assert_eq!(sample.rtt_ms, rtt);
        assert!(sample.throughput_bps > 0.0);
    }

    #[test]
    fn rendezvous_is_stable_when_unselected_member_is_removed() {
        let names = ["a", "b", "c"];
        for key in 0u32..256 {
            let selected = names
                .iter()
                .max_by_key(|name| rendezvous(&key.to_ne_bytes(), name))
                .unwrap();
            let removed = names.iter().find(|name| *name != selected).unwrap();
            let next = names
                .iter()
                .filter(|name| *name != removed)
                .max_by_key(|name| rendezvous(&key.to_ne_bytes(), name))
                .unwrap();
            assert_eq!(selected, next);
        }
    }
}
