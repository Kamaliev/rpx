//! Adaptive routing (E7-5). Disabled by default; when disabled every call returns immediately and no
//! state is kept. A single failure never creates a rule: a domain needs `failure_threshold` failures
//! inside `failure_window`. Rules are temporary (TTL), limited in number, and a domain that just had a
//! rule gets an exponentially growing backoff before it can get another one. Time is passed in.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub failure_threshold: u32,
    pub failure_window: Duration,
    pub rule_ttl: Duration,
    pub max_rules: usize,
    pub max_tracked: usize,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            failure_threshold: 3,
            failure_window: Duration::from_secs(60),
            rule_ttl: Duration::from_secs(600),
            max_rules: 32,
            max_tracked: 1024,
            backoff_base: Duration::from_secs(60),
            backoff_max: Duration::from_secs(3600),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempRule {
    pub domain: String,
    pub outbound: String,
    pub expires: Instant,
}

#[derive(Default)]
struct Track {
    failures: Vec<Instant>,
    strikes: u32,
    blocked_until: Option<Instant>,
    /// Last time this track did something; strikes are forgotten after a quiet `backoff_max`.
    touched: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    tracks: HashMap<String, Track>,
    rules: HashMap<String, TempRule>,
}

pub struct Adaptive {
    config: Config,
    inner: Mutex<Inner>,
}

impl Adaptive {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// Reports a failed direct attempt. Returns the new rule when this failure tips the domain over.
    pub fn record_failure(&self, domain: &str, outbound: &str, now: Instant) -> Option<TempRule> {
        if !self.config.enabled || domain.is_empty() || domain.len() > 253 || outbound.is_empty() {
            return None;
        }
        let domain = domain.to_ascii_lowercase();
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.config, &mut inner, now);
        if inner.rules.contains_key(&domain) || inner.rules.len() >= self.config.max_rules {
            return None;
        }
        if !inner.tracks.contains_key(&domain) && inner.tracks.len() >= self.config.max_tracked {
            return None;
        }
        let window = self.config.failure_window;
        let track = inner.tracks.entry(domain.clone()).or_default();
        if track.blocked_until.is_some_and(|until| now < until) {
            return None;
        }
        track
            .failures
            .retain(|t| now.saturating_duration_since(*t) <= window);
        track.failures.push(now);
        track.touched = Some(now);
        if (track.failures.len() as u32) < self.config.failure_threshold {
            return None;
        }
        track.failures.clear();
        track.strikes = track.strikes.saturating_add(1);
        let rule = TempRule {
            domain: domain.clone(),
            outbound: outbound.to_owned(),
            expires: now + self.config.rule_ttl,
        };
        let backoff = self
            .config
            .backoff_base
            .saturating_mul(1u32 << (track.strikes - 1).min(16))
            .min(self.config.backoff_max);
        track.blocked_until = Some(rule.expires + backoff);
        track.touched = track.blocked_until;
        inner.rules.insert(domain, rule.clone());
        Some(rule)
    }

    /// Outbound override for `domain` (exact match or a subdomain of a rule domain).
    pub fn lookup(&self, domain: &str, now: Instant) -> Option<String> {
        if !self.config.enabled {
            return None;
        }
        let domain = domain.to_ascii_lowercase();
        let inner = self.inner.lock().unwrap();
        let mut name = domain.as_str();
        loop {
            if let Some(rule) = inner.rules.get(name).filter(|r| r.expires > now) {
                return Some(rule.outbound.clone());
            }
            name = name.split_once('.')?.1;
        }
    }

    pub fn active_rules(&self, now: Instant) -> Vec<TempRule> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.config, &mut inner, now);
        let mut rules: Vec<_> = inner.rules.values().cloned().collect();
        rules.sort_by(|a, b| a.domain.cmp(&b.domain));
        rules
    }

    fn expire(config: &Config, inner: &mut Inner, now: Instant) {
        inner.rules.retain(|_, r| r.expires > now);
        inner.tracks.retain(|_, t| {
            t.touched
                .is_some_and(|at| now.saturating_duration_since(at) <= config.backoff_max)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Adaptive {
        Adaptive::new(Config {
            enabled: true,
            ..Config::default()
        })
    }

    #[test]
    fn disabled_by_default_keeps_no_state() {
        let a = Adaptive::new(Config::default());
        let t = Instant::now();
        for _ in 0..10 {
            assert!(a.record_failure("a.example", "p", t).is_none());
        }
        assert!(a.lookup("a.example", t).is_none());
        assert!(a.inner.lock().unwrap().tracks.is_empty());
    }

    #[test]
    fn single_failure_creates_no_rule() {
        let a = on();
        let t = Instant::now();
        assert!(a.record_failure("a.example", "p", t).is_none());
        assert!(a.lookup("a.example", t).is_none());
    }

    #[test]
    fn failures_outside_window_do_not_accumulate() {
        let a = on();
        let t = Instant::now();
        a.record_failure("a.example", "p", t);
        a.record_failure("a.example", "p", t + Duration::from_secs(61));
        assert!(
            a.record_failure("a.example", "p", t + Duration::from_secs(122))
                .is_none()
        );
    }

    #[test]
    fn threshold_creates_ttl_rule_for_subdomains() {
        let a = on();
        let t = Instant::now();
        a.record_failure("A.example", "p", t);
        a.record_failure("a.example", "p", t);
        let rule = a.record_failure("a.example", "p", t).unwrap();
        assert_eq!(rule.expires, t + Duration::from_secs(600));
        assert_eq!(a.lookup("www.a.example", t).as_deref(), Some("p"));
        assert!(a.lookup("b.example", t).is_none());
        assert!(
            a.lookup("a.example", t + Duration::from_secs(601))
                .is_none()
        );
        assert!(a.active_rules(t + Duration::from_secs(601)).is_empty());
    }

    #[test]
    fn backoff_grows_and_blocks_new_rules() {
        let a = on();
        let t = Instant::now();
        for _ in 0..3 {
            a.record_failure("a.example", "p", t);
        }
        // Rule expired at 600 s, backoff of 60 s keeps the domain blocked until 660 s.
        let t1 = t + Duration::from_secs(620);
        for _ in 0..5 {
            assert!(a.record_failure("a.example", "p", t1).is_none());
        }
        let t2 = t + Duration::from_secs(700);
        let mut last = None;
        for _ in 0..3 {
            last = a.record_failure("a.example", "p", t2);
        }
        assert!(last.is_some());
        // Second strike: backoff doubles to 120 s after the second rule expires at 1300 s.
        let blocked = t + Duration::from_secs(1300 + 119);
        for _ in 0..5 {
            assert!(a.record_failure("a.example", "p", blocked).is_none());
        }
    }

    #[test]
    fn rule_count_is_bounded() {
        let a = Adaptive::new(Config {
            enabled: true,
            max_rules: 2,
            ..Config::default()
        });
        let t = Instant::now();
        for d in ["a.example", "b.example", "c.example"] {
            for _ in 0..3 {
                a.record_failure(d, "p", t);
            }
        }
        assert_eq!(a.active_rules(t).len(), 2);
    }
}
