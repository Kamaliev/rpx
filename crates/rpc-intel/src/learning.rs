//! Learning session state machine:
//! `Baseline → Armed → Active → Review → Applied | Discarded`, with `Failed`/`TimedOut` reachable from
//! any live state. The temporary policy exists only while a session is `Active` and is released on every
//! exit from that state, including drop of the engine. Time is passed in, so tests need no sleeping.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::scoring::Recurrence;

/// Time after arming in which an active connection counts as part of the launch burst.
const LAUNCH_WINDOW: Duration = Duration::from_secs(30);
const MAX_REACHABILITY_TARGETS: usize = 256;

#[derive(Clone, Copy)]
pub enum Reachability {
    DirectFailed,
    DirectConnected,
    ProxyReplied,
}

#[derive(Clone, Debug, Default)]
struct ReachabilityEvidence {
    direct_failed: bool,
    direct_connected: bool,
    proxy_replied: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Baseline,
    Armed,
    Active,
    Review,
    Applied,
    Discarded,
    Failed,
    TimedOut,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Baseline => "baseline",
            State::Armed => "armed",
            State::Active => "active",
            State::Review => "review",
            State::Applied => "applied",
            State::Discarded => "discarded",
            State::Failed => "failed",
            State::TimedOut => "timed_out",
        }
    }

    pub fn is_live(self) -> bool {
        matches!(
            self,
            State::Baseline | State::Armed | State::Active | State::Review
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub baseline: Duration,
    pub active: Duration,
    /// Hard cap for the whole session (design: 30 minutes).
    pub max_session: Duration,
    pub max_domains: usize,
    pub max_sessions: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            baseline: Duration::from_secs(300),
            active: Duration::from_secs(300),
            max_session: Duration::from_secs(1800),
            max_domains: 2048,
            max_sessions: 16,
        }
    }
}

/// Applies and removes the temporary "route this device through the proxy" policy.
pub trait Policy: Send + Sync {
    /// `ttl` is a safety net: the policy must expire by itself even if `release` is never called.
    fn apply(&self, device: &str, outbound: &str, ttl: Duration);
    fn release(&self, device: &str);
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observation {
    pub baseline: u32,
    pub active: u32,
    /// Active connections observed during the launch window.
    pub early_active: u32,
    pub bytes: u64,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub id: u64,
    pub device: String,
    pub service: String,
    /// Outbound the device is routed through while the session is active.
    pub outbound: String,
    pub state: State,
    pub reason: Option<String>,
    pub observations: HashMap<String, Observation>,
    reachability: HashMap<(String, u16), ReachabilityEvidence>,
    /// Observations dropped because `max_domains` was reached.
    pub dropped: u64,
    pub baseline_for: Duration,
    pub active_for: Duration,
    started: Instant,
    phase_started: Instant,
    launch_window_end: Instant,
}

impl Session {
    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.started)
    }

    pub fn blocked_direct_domains(&self) -> impl Iterator<Item = &str> {
        self.reachability
            .iter()
            .filter_map(|((domain, _), evidence)| {
                (evidence.direct_failed && !evidence.direct_connected && evidence.proxy_replied)
                    .then_some(domain.as_str())
            })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    Conflict(&'static str),
    TooMany,
    Invalid(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotFound => f.write_str("session not found"),
            Error::Conflict(message) | Error::Invalid(message) => f.write_str(message),
            Error::TooMany => f.write_str("too many sessions"),
        }
    }
}

struct Inner {
    next: u64,
    sessions: HashMap<u64, Session>,
}

pub struct Engine {
    limits: Limits,
    policy: Box<dyn Policy>,
    inner: Mutex<Inner>,
}

impl Engine {
    pub fn new(limits: Limits, policy: Box<dyn Policy>) -> Self {
        Self {
            limits,
            policy,
            inner: Mutex::new(Inner {
                next: 0,
                sessions: HashMap::new(),
            }),
        }
    }

    pub fn start(
        &self,
        device: &str,
        service: &str,
        outbound: &str,
        now: Instant,
    ) -> Result<u64, Error> {
        if device.is_empty()
            || outbound.is_empty()
            || device.len() > 64
            || service.len() > 64
            || outbound.len() > 64
        {
            return Err(Error::Invalid("device or service is empty or too long"));
        }
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        if inner
            .sessions
            .values()
            .any(|s| s.state.is_live() && s.device.eq_ignore_ascii_case(device))
        {
            return Err(Error::Conflict("device already has a live session"));
        }
        let live = inner
            .sessions
            .values()
            .filter(|s| s.state.is_live())
            .count();
        if live >= self.limits.max_sessions {
            return Err(Error::TooMany);
        }
        // Finished sessions are kept for review, but only up to a bound.
        if inner.sessions.len() >= self.limits.max_sessions * 4 {
            let oldest = inner
                .sessions
                .values()
                .filter(|s| !s.state.is_live())
                .map(|s| s.id)
                .min();
            if let Some(id) = oldest {
                inner.sessions.remove(&id);
            }
        }
        inner.next += 1;
        let id = inner.next;
        inner.sessions.insert(
            id,
            Session {
                id,
                device: device.to_owned(),
                service: service.to_owned(),
                outbound: outbound.to_owned(),
                state: State::Baseline,
                reason: None,
                observations: HashMap::new(),
                reachability: HashMap::new(),
                dropped: 0,
                baseline_for: self.limits.baseline,
                active_for: self.limits.active,
                started: now,
                phase_started: now,
                launch_window_end: now,
            },
        );
        Ok(id)
    }

    /// Baseline → Armed, allowed once the baseline window has elapsed.
    pub fn arm(&self, id: u64, now: Instant) -> Result<(), Error> {
        self.transition(id, now, |session, _, _| {
            if session.state != State::Baseline {
                return Err(Error::Conflict("session is not in baseline"));
            }
            let elapsed = now.saturating_duration_since(session.phase_started);
            if elapsed < session.baseline_for {
                return Err(Error::Conflict("baseline window has not elapsed"));
            }
            session.baseline_for = elapsed;
            session.state = State::Armed;
            session.launch_window_end = now + LAUNCH_WINDOW;
            Ok(())
        })
    }

    /// Armed → Active; installs the temporary policy.
    pub fn activate(&self, id: u64, now: Instant) -> Result<(), Error> {
        self.transition(id, now, |session, limits, policy| {
            if session.state != State::Armed {
                return Err(Error::Conflict("session is not armed"));
            }
            let remaining = limits.max_session.saturating_sub(session.age(now));
            let ttl = session.active_for.min(remaining);
            if ttl.is_zero() {
                return Err(Error::Conflict("session time budget is exhausted"));
            }
            session.state = State::Active;
            session.phase_started = now;
            policy.apply(&session.device, &session.outbound, ttl);
            Ok(())
        })
    }

    /// Active → Review; releases the policy.
    pub fn finish(&self, id: u64, now: Instant) -> Result<(), Error> {
        self.transition(id, now, |session, _, policy| {
            if session.state != State::Active {
                return Err(Error::Conflict("session is not active"));
            }
            policy.release(&session.device);
            session.active_for = now.saturating_duration_since(session.phase_started);
            session.state = State::Review;
            Ok(())
        })
    }

    pub fn apply(&self, id: u64, now: Instant) -> Result<(), Error> {
        self.transition(id, now, |session, _, _| {
            if session.state != State::Review {
                return Err(Error::Conflict("session is not in review"));
            }
            session.state = State::Applied;
            Ok(())
        })
    }

    pub fn discard(&self, id: u64, now: Instant) -> Result<(), Error> {
        self.cancel(id, now, State::Discarded, None)
    }

    /// Terminates a session after an error; the policy is released.
    pub fn fail(&self, id: u64, now: Instant, reason: &str) -> Result<(), Error> {
        self.cancel(id, now, State::Failed, Some(reason))
    }

    fn cancel(&self, id: u64, now: Instant, to: State, reason: Option<&str>) -> Result<(), Error> {
        self.transition(id, now, |session, _, policy| {
            if !session.state.is_live() {
                return Err(Error::Conflict("session already finished"));
            }
            if session.state == State::Active {
                policy.release(&session.device);
            }
            session.state = to;
            session.reason = reason.map(|r| r.chars().take(200).collect());
            Ok(())
        })
    }

    fn transition(
        &self,
        id: u64,
        now: Instant,
        change: impl FnOnce(&mut Session, &Limits, &dyn Policy) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        let session = inner.sessions.get_mut(&id).ok_or(Error::NotFound)?;
        change(session, &self.limits, &*self.policy)
    }

    /// Enforces time limits: an `Active` session past its window moves to `Review`, any live session past
    /// `max_session` becomes `TimedOut`. Called by every operation and by the daemon's periodic tick.
    pub fn tick(&self, now: Instant) {
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
    }

    fn expire(limits: &Limits, policy: &dyn Policy, inner: &mut Inner, now: Instant) {
        for session in inner.sessions.values_mut() {
            if !session.state.is_live() {
                continue;
            }
            if session.age(now) >= limits.max_session {
                if session.state == State::Active {
                    policy.release(&session.device);
                }
                session.state = State::TimedOut;
                session.reason = Some("session time limit".into());
            } else if session.state == State::Active
                && now.saturating_duration_since(session.phase_started) >= session.active_for
            {
                policy.release(&session.device);
                session.state = State::Review;
            }
        }
    }

    /// Records one connection to `domain` for the device's baseline/active session.
    pub fn observe(&self, device: &str, domain: &str, now: Instant) {
        self.record(device, domain, 0, true, now);
    }

    /// Adds the transferred bytes of a finished connection.
    pub fn add_bytes(&self, device: &str, domain: &str, bytes: u64, now: Instant) {
        self.record(device, domain, bytes, false, now);
    }

    pub fn record_reachability(
        &self,
        device: &str,
        domain: &str,
        port: u16,
        started: Instant,
        now: Instant,
        outcome: Reachability,
    ) {
        let domain = domain.trim_end_matches('.');
        if domain.is_empty() || domain.len() > 253 || port == 0 {
            return;
        }
        let phase = match outcome {
            Reachability::DirectFailed | Reachability::DirectConnected => State::Baseline,
            Reachability::ProxyReplied => State::Active,
        };
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        let Some(session) = inner.sessions.values_mut().find(|session| {
            session.state == phase
                && started >= session.phase_started
                && session.device.eq_ignore_ascii_case(device)
        }) else {
            return;
        };
        let key = (domain.to_ascii_lowercase(), port);
        let can_insert = phase == State::Baseline
            && session.reachability.len() < self.limits.max_domains.min(MAX_REACHABILITY_TARGETS);
        let evidence = if can_insert {
            session.reachability.entry(key).or_default()
        } else if let Some(evidence) = session.reachability.get_mut(&key) {
            evidence
        } else {
            return;
        };
        match outcome {
            Reachability::DirectFailed => evidence.direct_failed = true,
            Reachability::DirectConnected => evidence.direct_connected = true,
            Reachability::ProxyReplied => evidence.proxy_replied = true,
        }
    }

    fn record(&self, device: &str, domain: &str, bytes: u64, count: bool, now: Instant) {
        if domain.is_empty() || domain.len() > 253 {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        let max = self.limits.max_domains;
        let Some(session) = inner.sessions.values_mut().find(|s| {
            matches!(s.state, State::Baseline | State::Active)
                && s.device.eq_ignore_ascii_case(device)
        }) else {
            return;
        };
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if !session.observations.contains_key(&domain) && session.observations.len() >= max {
            session.dropped += 1;
            return;
        }
        let baseline = session.state == State::Baseline;
        let entry = session.observations.entry(domain).or_default();
        entry.bytes = entry.bytes.saturating_add(bytes);
        if count {
            if baseline {
                entry.baseline = entry.baseline.saturating_add(1);
            } else {
                entry.active = entry.active.saturating_add(1);
                if now >= session.phase_started && now < session.launch_window_end {
                    entry.early_active = entry.early_active.saturating_add(1);
                }
            }
        }
    }

    pub fn sessions(&self, now: Instant) -> Vec<Session> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        let mut list: Vec<_> = inner.sessions.values().cloned().collect();
        list.sort_by_key(|s| s.id);
        list
    }

    pub fn get(&self, id: u64, now: Instant) -> Option<Session> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        inner.sessions.get(&id).cloned()
    }

    /// Takes a consistent snapshot of a session and its recurrence statistics without cloning history.
    pub fn recommendation_snapshot(&self, id: u64, now: Instant) -> Option<(Session, Recurrence)> {
        let mut inner = self.inner.lock().unwrap();
        Self::expire(&self.limits, &*self.policy, &mut inner, now);
        let session = inner.sessions.get(&id)?;
        let recurrence = if matches!(session.state, State::Review | State::Applied) {
            Recurrence::from_history(session, inner.sessions.values())
        } else {
            Recurrence::default()
        };
        Some((session.clone(), recurrence))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Ok(inner) = self.inner.get_mut() {
            for session in inner.sessions.values() {
                if session.state == State::Active {
                    self.policy.release(&session.device);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Default, Clone)]
    struct Recorder(Arc<Mutex<Vec<String>>>);

    impl Policy for Recorder {
        fn apply(&self, device: &str, _outbound: &str, ttl: Duration) {
            self.0
                .lock()
                .unwrap()
                .push(format!("apply {device} {}", ttl.as_secs()));
        }
        fn release(&self, device: &str) {
            self.0.lock().unwrap().push(format!("release {device}"));
        }
    }

    fn engine(limits: Limits) -> (Engine, Recorder) {
        let recorder = Recorder::default();
        (Engine::new(limits, Box::new(recorder.clone())), recorder)
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn active_session(engine: &Engine, t0: Instant) -> u64 {
        let id = engine.start("aa:bb", "video", "p", t0).unwrap();
        engine.arm(id, t0 + secs(300)).unwrap();
        engine.activate(id, t0 + secs(310)).unwrap();
        id
    }

    #[test]
    fn happy_path_applies_policy_only_while_active() {
        let (engine, log) = engine(Limits::default());
        let t0 = Instant::now();
        let id = engine.start("aa:bb", "video", "p", t0).unwrap();
        assert!(log.0.lock().unwrap().is_empty());
        engine.arm(id, t0 + secs(300)).unwrap();
        engine.activate(id, t0 + secs(310)).unwrap();
        assert_eq!(*log.0.lock().unwrap(), ["apply aa:bb 300"]);
        engine.finish(id, t0 + secs(400)).unwrap();
        assert_eq!(log.0.lock().unwrap().last().unwrap(), "release aa:bb");
        engine.apply(id, t0 + secs(410)).unwrap();
        assert_eq!(
            engine.get(id, t0 + secs(410)).unwrap().state,
            State::Applied
        );
    }

    #[test]
    fn illegal_transitions_are_rejected() {
        let (engine, _) = engine(Limits::default());
        let t0 = Instant::now();
        let id = engine.start("d", "s", "p", t0).unwrap();
        assert!(
            engine.arm(id, t0 + secs(10)).is_err(),
            "baseline not elapsed"
        );
        assert!(engine.activate(id, t0 + secs(10)).is_err());
        assert!(engine.finish(id, t0).is_err());
        assert!(engine.apply(id, t0).is_err());
        assert_eq!(engine.arm(99, t0), Err(Error::NotFound));
        assert!(
            engine.start("D", "s", "p", t0).is_err(),
            "one live session per device"
        );
    }

    #[test]
    fn active_window_expiry_moves_to_review_and_releases() {
        let (engine, log) = engine(Limits::default());
        let t0 = Instant::now();
        let id = active_session(&engine, t0);
        engine.tick(t0 + secs(700));
        assert_eq!(engine.get(id, t0 + secs(700)).unwrap().state, State::Review);
        assert_eq!(log.0.lock().unwrap().last().unwrap(), "release aa:bb");
    }

    #[test]
    fn session_timeout_releases_policy_and_caps_ttl() {
        let limits = Limits {
            max_session: secs(400),
            ..Limits::default()
        };
        let (engine, log) = engine(limits);
        let t0 = Instant::now();
        let id = active_session(&engine, t0);
        // The ttl is capped by the remaining session budget (400 - 310).
        assert_eq!(log.0.lock().unwrap()[0], "apply aa:bb 90");
        engine.tick(t0 + secs(401));
        let session = engine.get(id, t0 + secs(401)).unwrap();
        assert_eq!(session.state, State::TimedOut);
        assert_eq!(log.0.lock().unwrap().last().unwrap(), "release aa:bb");
    }

    #[test]
    fn failure_and_discard_release_policy_exactly_once() {
        let (engine, log) = engine(Limits::default());
        let t0 = Instant::now();
        let id = active_session(&engine, t0);
        engine.fail(id, t0 + secs(320), "boom").unwrap();
        let session = engine.get(id, t0 + secs(320)).unwrap();
        assert_eq!(
            (session.state, session.reason.as_deref()),
            (State::Failed, Some("boom"))
        );
        assert!(engine.discard(id, t0 + secs(321)).is_err());
        let releases = log
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with("release"))
            .count();
        assert_eq!(releases, 1);
    }

    #[test]
    fn dropping_the_engine_releases_an_active_policy() {
        let (engine, log) = engine(Limits::default());
        active_session(&engine, Instant::now());
        drop(engine);
        assert_eq!(log.0.lock().unwrap().last().unwrap(), "release aa:bb");
    }

    #[test]
    fn observations_are_split_by_phase_and_bounded() {
        let limits = Limits {
            max_domains: 2,
            ..Limits::default()
        };
        let (engine, _) = engine(limits);
        let t0 = Instant::now();
        let id = engine.start("aa:bb", "s", "p", t0).unwrap();
        engine.observe("AA:BB", "A.Example.", t0);
        engine.observe("aa:bb", "b.example", t0);
        engine.observe("aa:bb", "c.example", t0);
        engine.observe("other", "x.example", t0);
        engine.arm(id, t0 + secs(300)).unwrap();
        engine.observe("aa:bb", "a.example", t0 + secs(301));
        engine.activate(id, t0 + secs(310)).unwrap();
        engine.observe("aa:bb", "a.example", t0 + secs(311));
        engine.add_bytes("aa:bb", "a.example", 500, t0 + secs(312));
        let session = engine.get(id, t0 + secs(312)).unwrap();
        assert_eq!(session.observations.len(), 2);
        assert_eq!(session.dropped, 1);
        assert_eq!(
            session.observations["a.example"],
            Observation {
                baseline: 1,
                active: 1,
                early_active: 1,
                bytes: 500
            }
        );
    }

    #[test]
    fn reachability_compares_the_same_device_and_port_in_the_two_phases() {
        let limits = Limits {
            max_domains: 3,
            ..Limits::default()
        };
        let (engine, _) = engine(limits);
        let baseline = Instant::now();
        let id = engine.start("device", "video", "p", baseline).unwrap();
        let active = baseline + limits.baseline;
        let record = |device, host, port, started, now, outcome| {
            engine.record_reachability(device, host, port, started, now, outcome);
        };
        for domain in [
            "valid.example",
            "other-port.example",
            "intermittent.example",
            "over-cap.example",
        ] {
            record(
                "device",
                domain,
                443,
                baseline,
                baseline,
                Reachability::DirectFailed,
            );
        }
        record(
            "device",
            "intermittent.example",
            443,
            baseline,
            baseline,
            Reachability::DirectConnected,
        );
        engine.arm(id, active).unwrap();
        engine.activate(id, active).unwrap();
        record(
            "other-device",
            "valid.example",
            443,
            active,
            active,
            Reachability::ProxyReplied,
        );
        record(
            "device",
            "valid.example",
            443,
            baseline,
            active,
            Reachability::ProxyReplied,
        );
        record(
            "device",
            "other-port.example",
            80,
            active,
            active,
            Reachability::ProxyReplied,
        );
        for domain in ["intermittent.example", "over-cap.example"] {
            record(
                "device",
                domain,
                443,
                active,
                active,
                Reachability::ProxyReplied,
            );
        }
        assert_eq!(
            engine
                .get(id, active)
                .unwrap()
                .blocked_direct_domains()
                .count(),
            0
        );
        record(
            "DEVICE",
            "Valid.Example.",
            443,
            active,
            active,
            Reachability::ProxyReplied,
        );
        let session = engine.get(id, active).unwrap();
        assert_eq!(
            session.blocked_direct_domains().collect::<Vec<_>>(),
            ["valid.example"]
        );
    }

    #[test]
    fn session_count_is_limited() {
        let limits = Limits {
            max_sessions: 1,
            ..Limits::default()
        };
        let (engine, _) = engine(limits);
        let t0 = Instant::now();
        engine.start("a", "s", "p", t0).unwrap();
        assert_eq!(engine.start("b", "s", "p", t0), Err(Error::TooMany));
    }
}
