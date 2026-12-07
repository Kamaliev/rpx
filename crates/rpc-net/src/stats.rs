//! Live connection registry, byte totals and a bounded log ring for the management API.
//! Nothing here runs unless a connection registers; there are no background threads.

use rpc_proto::Counter;
use std::collections::{HashMap, VecDeque};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

const LOG_CAPACITY: usize = 256;

#[derive(Default)]
pub struct Meter {
    up: Arc<Counter>,
    down: Arc<Counter>,
}

impl Meter {
    pub fn shared(&self) -> (Arc<Counter>, Arc<Counter>) {
        (self.up.clone(), self.down.clone())
    }

    pub fn add_up(&self, bytes: u64) {
        self.up.add(bytes);
    }

    pub fn add_down(&self, bytes: u64) {
        self.down.add(bytes);
    }

    pub fn up(&self) -> u64 {
        self.up.get()
    }

    pub fn down(&self) -> u64 {
        self.down.get()
    }
}

pub struct ConnectionInfo {
    pub id: u64,
    pub started: SystemTime,
    pub network: &'static str,
    pub source: Option<SocketAddr>,
    pub destination: String,
    pub host: Option<String>,
    pub identity: Identity,
    chain: Arc<Mutex<Vec<String>>>,
    pub meter: Arc<Meter>,
    closer: Mutex<Option<TcpStream>>,
    /// Set by `close()`; connections without a TCP stream (UDP) poll it through their `Registration`.
    closed: Arc<AtomicBool>,
}

impl ConnectionInfo {
    pub fn chain(&self) -> Vec<String> {
        self.chain.lock().unwrap().clone()
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Some(stream) = self.closer.lock().unwrap().as_ref() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

pub struct Registration {
    pub meter: Arc<Meter>,
    closed: Arc<AtomicBool>,
    id: u64,
    source: Option<SocketAddr>,
    host: Option<String>,
    proxy_target: Option<(u16, Instant)>,
    started: Instant,
}

#[derive(Clone, Copy)]
pub enum Reachability {
    DirectFailed,
    DirectConnected,
    ProxyReplied,
}

type ReachabilityObserver = Box<dyn Fn(SocketAddr, &str, u16, Instant, Reachability) + Send + Sync>;
static REACHABILITY: OnceLock<ReachabilityObserver> = OnceLock::new();

pub fn set_reachability_observer(
    observer: impl Fn(SocketAddr, &str, u16, Instant, Reachability) + Send + Sync + 'static,
) {
    let _ = REACHABILITY.set(Box::new(observer));
}

pub(crate) fn report_reachability(
    source: Option<SocketAddr>,
    host: Option<&str>,
    port: u16,
    started: Instant,
    outcome: Reachability,
) {
    if let (Some(observer), Some(source), Some(host)) = (REACHABILITY.get(), source, host) {
        observer(source, host, port, started, outcome);
    }
}

/// A connection with a known domain starting (`finished == false`) or ending, with its byte total.
pub struct Event<'a> {
    pub source: Option<SocketAddr>,
    pub host: &'a str,
    pub bytes: u64,
    pub finished: bool,
}

type Observer = Box<dyn Fn(&Event<'_>) + Send + Sync>;
static OBSERVER: OnceLock<Observer> = OnceLock::new();

type TrafficObserver = Box<dyn Fn(&[String], bool, u64, std::time::Duration) + Send + Sync>;
static TRAFFIC_OBSERVER: OnceLock<TrafficObserver> = OnceLock::new();

pub fn set_traffic_observer(
    observer: impl Fn(&[String], bool, u64, std::time::Duration) + Send + Sync + 'static,
) {
    let _ = TRAFFIC_OBSERVER.set(Box::new(observer));
}

fn notify_traffic(info: &ConnectionInfo, finished: bool, elapsed: std::time::Duration) {
    let chain = info.chain.lock().unwrap();
    if chain.len() >= 2
        && let Some(observer) = TRAFFIC_OBSERVER.get()
    {
        observer(
            &chain,
            finished,
            info.meter.up() + info.meter.down(),
            elapsed,
        );
    }
}

/// Installs the single connection observer (used by learning). Without one, the hook costs a load.
pub fn set_observer(observer: impl Fn(&Event<'_>) + Send + Sync + 'static) -> bool {
    OBSERVER.set(Box::new(observer)).is_ok()
}

fn notify(source: Option<SocketAddr>, host: Option<&str>, bytes: u64, finished: bool) {
    if let (Some(observer), Some(host)) = (OBSERVER.get(), host) {
        observer(&Event {
            source,
            host,
            bytes,
            finished,
        });
    }
}

impl Registration {
    /// True once the management API asked to close this connection.
    pub fn close_requested(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut state = registry().state.lock().unwrap();
        let info = state.live.remove(&self.id);
        state.closed_up += self.meter.up();
        state.closed_down += self.meter.down();
        drop(state);
        if let Some(info) = info {
            notify_traffic(&info, true, self.started.elapsed());
        }
        if self.meter.down() > 0
            && let Some((port, started)) = self.proxy_target
        {
            report_reachability(
                self.source,
                self.host.as_deref(),
                port,
                started,
                Reachability::ProxyReplied,
            );
        }
        notify(
            self.source,
            self.host.as_deref(),
            self.meter.up() + self.meter.down(),
            true,
        );
    }
}

#[derive(Default)]
struct State {
    live: HashMap<u64, Arc<ConnectionInfo>>,
    closed_up: u64,
    closed_down: u64,
    logs: VecDeque<(u64, &'static str, String)>,
    log_seq: u64,
}

#[derive(Default)]
struct Registry {
    next: Counter,
    state: Mutex<State>,
}

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Registry::default)
}

/// How the domain of a connection was learned and how far it can be trusted (0-100).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub host: Option<String>,
    pub source: &'static str,
    pub confidence: u8,
}

impl Identity {
    /// `sniffed` is a `(source, domain)` pair from ClientHello/Host inspection of an IP-only destination.
    pub fn resolve(
        domain: Option<&str>,
        fake_ip: bool,
        sniffed: Option<(&'static str, &str)>,
    ) -> Self {
        let (host, source, confidence) = match (domain, fake_ip, sniffed) {
            (Some(name), true, _) => (Some(name.to_owned()), "fake-ip", 95),
            (Some(name), false, _) => (Some(name.to_owned()), "client", 100),
            (None, _, Some(("sni", name))) => (Some(name.to_owned()), "sni", 90),
            (None, _, Some((_, name))) => (Some(name.to_owned()), "http-host", 80),
            (None, ..) => (None, "none", 0),
        };
        Self {
            host,
            source,
            confidence,
        }
    }
}

pub struct Descriptor {
    pub network: &'static str,
    pub source: Option<SocketAddr>,
    pub destination: String,
    pub identity: Identity,
    pub chain: Vec<String>,
}

/// Registers an active connection. `client` is cloned so the API can close it.
pub fn register(descriptor: Descriptor, client: Option<&TcpStream>) -> Registration {
    register_observed(descriptor, client, None)
}

pub(crate) fn register_observed(
    descriptor: Descriptor,
    client: Option<&TcpStream>,
    proxy_target: Option<(u16, Instant)>,
) -> Registration {
    register_with_chain(descriptor, client, proxy_target, None)
}

pub(crate) fn register_with_chain(
    descriptor: Descriptor,
    client: Option<&TcpStream>,
    proxy_target: Option<(u16, Instant)>,
    chain: Option<Arc<Mutex<Vec<String>>>>,
) -> Registration {
    let registry = registry();
    let id = registry.next.add(1) + 1;
    let meter = Arc::new(Meter::default());
    let closed = Arc::new(AtomicBool::new(false));
    let info = Arc::new(ConnectionInfo {
        id,
        started: SystemTime::now(),
        network: descriptor.network,
        source: descriptor.source,
        destination: descriptor.destination,
        host: descriptor.identity.host.clone(),
        identity: descriptor.identity,
        chain: chain.unwrap_or_else(|| Arc::new(Mutex::new(descriptor.chain))),
        meter: meter.clone(),
        closer: Mutex::new(client.and_then(|stream| stream.try_clone().ok())),
        closed: closed.clone(),
    });
    let (source, host) = (info.source, info.host.clone());
    registry.state.lock().unwrap().live.insert(id, info.clone());
    notify_traffic(&info, false, std::time::Duration::ZERO);
    notify(source, host.as_deref(), 0, false);
    Registration {
        meter,
        closed,
        id,
        source,
        host,
        proxy_target,
        started: Instant::now(),
    }
}

pub fn connections() -> Vec<Arc<ConnectionInfo>> {
    let state = registry().state.lock().unwrap();
    let mut list: Vec<_> = state.live.values().cloned().collect();
    list.sort_by_key(|info| info.id);
    list
}

pub fn close_connection(id: u64) -> bool {
    let info = registry().state.lock().unwrap().live.get(&id).cloned();
    info.is_some_and(|info| {
        info.close();
        true
    })
}

pub fn close_all() -> usize {
    let list = connections();
    list.iter().for_each(|info| info.close());
    list.len()
}

/// Cumulative (upload, download) bytes of closed and active connections.
pub fn totals() -> (u64, u64) {
    let state = registry().state.lock().unwrap();
    state
        .live
        .values()
        .fold((state.closed_up, state.closed_down), |(up, down), info| {
            (up + info.meter.up(), down + info.meter.down())
        })
}

pub fn log(level: &'static str, message: impl Into<String>) {
    let mut state = registry().state.lock().unwrap();
    state.log_seq += 1;
    let seq = state.log_seq;
    if state.logs.len() == LOG_CAPACITY {
        state.logs.pop_front();
    }
    state.logs.push_back((seq, level, message.into()));
}

/// Returns entries newer than `after` and the latest sequence number.
pub fn logs_after(after: u64) -> (Vec<(&'static str, String)>, u64) {
    let state = registry().state.lock().unwrap();
    let entries = state
        .logs
        .iter()
        .filter(|(seq, _, _)| *seq > after)
        .map(|(_, level, message)| (*level, message.clone()))
        .collect();
    (entries, state.log_seq)
}

static MODE_OVERRIDE: AtomicU8 = AtomicU8::new(0);

/// Runtime relay mode chosen through the API; applies to new connections only.
pub fn set_mode_override(mode: Option<crate::Mode>) {
    MODE_OVERRIDE.store(
        match mode {
            None => 0,
            Some(crate::Mode::Copy) => 1,
            Some(crate::Mode::Splice) => 2,
        },
        Ordering::Relaxed,
    );
}

pub fn effective_mode(configured: crate::Mode) -> crate::Mode {
    match MODE_OVERRIDE.load(Ordering::Relaxed) {
        1 => crate::Mode::Copy,
        2 => crate::Mode::Splice,
        _ => configured,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_flow_is_listed_and_can_be_asked_to_close() {
        let registration = register(
            Descriptor {
                network: "udp",
                source: Some("192.0.2.1:5000".parse().unwrap()),
                destination: "198.51.100.7:53".into(),
                identity: Identity::resolve(Some("dns.test"), false, None),
                chain: vec!["DIRECT".into()],
            },
            None,
        );
        let info = connections()
            .into_iter()
            .find(|c| c.destination == "198.51.100.7:53")
            .expect("udp flow is registered");
        assert_eq!(info.network, "udp");
        assert!(!registration.close_requested());
        assert!(close_connection(info.id));
        assert!(registration.close_requested());
        drop(registration);
        assert!(connections().iter().all(|c| c.id != info.id));
    }

    #[test]
    fn identity_ranks_client_names_above_sniffed_and_unknown() {
        let id = |d, f, s| Identity::resolve(d, f, s);
        assert_eq!((id(Some("a"), false, None).source, 100), ("client", 100));
        assert_eq!(id(Some("a"), true, None).source, "fake-ip");
        let sni = id(None, false, Some(("sni", "b.test")));
        assert_eq!(
            (sni.host.as_deref(), sni.source, sni.confidence),
            (Some("b.test"), "sni", 90)
        );
        assert_eq!(
            id(None, false, Some(("host", "c.test"))).source,
            "http-host"
        );
        let none = id(None, false, None);
        assert_eq!((none.host, none.source, none.confidence), (None, "none", 0));
    }

    #[test]
    fn registration_tracks_bytes_and_folds_them_into_totals_on_drop() {
        let (before_up, before_down) = totals();
        let registration = register(
            Descriptor {
                network: "tcp",
                source: None,
                destination: "example.com:443".into(),
                identity: Identity::resolve(Some("example.com"), false, None),
                chain: vec!["DIRECT".into()],
            },
            None,
        );
        registration.meter.add_up(10);
        registration.meter.add_down(20);
        assert!(
            connections()
                .iter()
                .any(|info| info.destination == "example.com:443")
        );
        let (up, down) = totals();
        assert!(up >= before_up + 10 && down >= before_down + 20);
        drop(registration);
        assert!(
            !connections()
                .iter()
                .any(|info| info.destination == "example.com:443")
        );
        let (up, down) = totals();
        assert!(up >= before_up + 10 && down >= before_down + 20);
    }

    #[test]
    fn log_ring_is_bounded_and_incremental() {
        let (_, start) = logs_after(0);
        for index in 0..(LOG_CAPACITY + 5) {
            log("info", format!("ring-test {index}"));
        }
        // Other tests may log concurrently, so only the bound and the newest entry are exact.
        let (entries, latest) = logs_after(start);
        assert!(entries.len() <= LOG_CAPACITY);
        assert!(latest >= start + (LOG_CAPACITY + 5) as u64);
        assert!(
            entries
                .iter()
                .any(|(_, message)| message == &format!("ring-test {}", LOG_CAPACITY + 4))
        );
        assert!(logs_after(latest + 1_000).0.is_empty());
    }
}
