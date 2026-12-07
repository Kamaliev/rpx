//! UDP and TCP DNS front: answers Fake-IP for matching A queries, forwards everything else to the upstream.

use crate::cache::Cache;
use crate::wire::{self, TYPE_A};
use rpc_route::{Action, Live, Router};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub use crate::fakeip::SharedFakeIp;

/// Suffix matcher: `example.org` matches itself and subdomains; `*` matches everything.
#[derive(Clone, Default)]
pub struct Suffixes(Vec<String>);

impl Suffixes {
    pub fn new<I: IntoIterator<Item = String>>(it: I) -> Self {
        Suffixes(
            it.into_iter()
                .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    }

    pub fn matches(&self, name: &str) -> bool {
        self.0.iter().any(|s| {
            s == "*"
                || name == s
                || name
                    .strip_suffix(s.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    }
}

pub struct DnsConfig {
    pub interface: Option<String>,
    pub upstream: Upstream,
    pub fake: SharedFakeIp,
    pub suffixes: Suffixes,
    pub router: Live,
    pub ttl: u32,
    pub upstream_timeout: Duration,
    pub proxy_mode: ProxyMode,
    pub proxy_sets: Option<Arc<dyn ProxySets>>,
    pub strict_dns: Option<Arc<StrictDns>>,
}

pub type StrictDns = dyn Fn(&str, &[u8]) -> io::Result<Vec<u8>> + Send + Sync;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Forward,
    RealIpProxy,
    Fake,
    Reject,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyMode {
    #[default]
    FakeIp,
    RealIp,
}

pub trait ProxySets: Send + Sync {
    fn sync(&self, addresses: &[(IpAddr, u32)]) -> io::Result<()>;
}

pub struct IpSetProxySets {
    binary: String,
    state: Mutex<SetBatchState>,
    ready: Condvar,
}

#[derive(Default)]
struct SetBatchState {
    pending: Vec<(IpAddr, u32)>,
    next_ticket: u64,
    completed_ticket: u64,
    running: bool,
    error: Option<String>,
}

impl IpSetProxySets {
    pub fn new(binary: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            state: Mutex::new(SetBatchState::default()),
            ready: Condvar::new(),
        }
    }
}

impl Default for IpSetProxySets {
    fn default() -> Self {
        Self::new("ipset")
    }
}

impl ProxySets for IpSetProxySets {
    fn sync(&self, addresses: &[(IpAddr, u32)]) -> io::Result<()> {
        if addresses.is_empty() {
            return Ok(());
        }
        let mut state = self.state.lock().unwrap();
        state.pending.extend_from_slice(addresses);
        state.next_ticket += 1;
        let ticket = state.next_ticket;
        loop {
            if state.completed_ticket >= ticket {
                return state
                    .error
                    .as_ref()
                    .map_or(Ok(()), |error| Err(io::Error::other(error.clone())));
            }
            if !state.running {
                state.running = true;
                break;
            }
            state = self.ready.wait(state).unwrap();
        }
        drop(state);
        thread::sleep(Duration::from_millis(2));
        let mut state = self.state.lock().unwrap();
        let batch = std::mem::take(&mut state.pending);
        let batch_ticket = state.next_ticket;
        drop(state);
        let result = self.restore(&batch);
        let mut state = self.state.lock().unwrap();
        state.completed_ticket = batch_ticket;
        state.error = result.err().map(|error| error.to_string());
        state.running = false;
        let error = state.error.clone();
        self.ready.notify_all();
        debug_assert!(state.completed_ticket >= ticket);
        error.map_or(Ok(()), |error| Err(io::Error::other(error)))
    }
}

impl IpSetProxySets {
    fn restore(&self, batch: &[(IpAddr, u32)]) -> io::Result<()> {
        let input = ipset_restore_batch(batch);
        let mut child = Command::new(&self.binary)
            .arg("restore")
            .arg("-exist")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        child
            .stdin
            .take()
            .expect("ipset stdin was piped")
            .write_all(input.as_bytes())?;
        let status = child.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "ipset restore exited with {status}"
            )))
        }
    }
}

fn ipset_restore_batch(addresses: &[(IpAddr, u32)]) -> String {
    let mut input = String::new();
    for (ip, ttl) in addresses {
        let set = if ip.is_ipv4() {
            "rpc_proxy4"
        } else {
            "rpc_proxy6"
        };
        input.push_str(&format!("add {set} {ip} timeout {}\n", (*ttl).max(1)));
    }
    input
}

impl DnsConfig {
    fn strict_reply(
        &self,
        router: &Router,
        device: &str,
        packet: &[u8],
        question: &wire::Question,
        client: IpAddr,
    ) -> Option<Vec<u8>> {
        if !router.has_egress_rules() {
            return None;
        }
        let (action, _, source) = router.classify_with_source(&rpc_route::RouteContext {
            interface: self.interface.as_deref(),
            source_ip: Some(client),
            device: Some(device),
            domain: Some(&question.name),
            network: Some("dns"),
            ..Default::default()
        });
        if source != rpc_route::DecisionSource::Strict {
            return None;
        }
        match action {
            Action::Strict(node) => {
                let reply = self
                    .strict_dns
                    .as_ref()
                    .and_then(|dial| dial(&node, packet).ok())
                    .filter(|reply| {
                        wire::response_matches(packet, question, reply)
                            && wire::complete_response(reply, question, false)
                    });
                Some(reply.unwrap_or_else(|| wire::servfail(packet, question)))
            }
            _ => Some(wire::error_reply(packet, question, 5)),
        }
    }

    fn policy(&self, router: &Router, device: &str, name: &str, client: IpAddr) -> Policy {
        let context = rpc_route::RouteContext {
            interface: self.interface.as_deref(),
            domain: Some(name),
            source_ip: Some(client),
            device: Some(device),
            network: Some("dns"),
            ..rpc_route::RouteContext::default()
        };
        let (effective, rule_index, source) = router.classify_with_source(&context);
        let explicit_domain = rule_index.is_some_and(|index| router.uses_domain_rule(index))
            || router.domain_rule(name).is_some();
        let overridden = matches!(
            source,
            rpc_route::DecisionSource::DevicePolicy | rpc_route::DecisionSource::TemporaryOverride
        );

        match &effective {
            Action::Direct if !overridden && !explicit_domain && self.suffixes.matches(name) => {
                Policy::Fake
            }
            Action::Direct => Policy::Forward,
            Action::Outbound(_) if self.proxy_mode == ProxyMode::RealIp => Policy::RealIpProxy,
            Action::Outbound(_) => Policy::Fake,
            Action::Reject | Action::Drop | Action::Strict(_) => Policy::Reject,
        }
    }

    fn local_reply(
        &self,
        policy: Policy,
        pkt: &[u8],
        q: &wire::Question,
        edns: Option<wire::Edns>,
        client: IpAddr,
    ) -> Option<Vec<u8>> {
        let mut reply = match policy {
            Policy::Forward | Policy::RealIpProxy => return None,
            Policy::Fake => fake_reply(self, pkt, q, client),
            Policy::Reject => wire::error_reply(pkt, q, 5),
        };
        wire::append_edns(&mut reply, edns, 0);
        Some(reply)
    }
}

// One value per config, so the size of the encrypted variant does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Upstream {
    Plain(SocketAddr),
    Encrypted(crate::encrypted::EncryptedUpstream),
}

const MAX_PACKET: usize = u16::MAX as usize;
const DNS_HEADER_BYTES: usize = 12;
const TCP_FRAME_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_TCP_QUERIES: usize = 64;
const MAX_CLIENTS: usize = 1024;
const RATE: u64 = 50;
const BURST: u64 = 25_000;

struct RateLimit {
    clients: HashMap<IpAddr, (Instant, u64)>,
    swept: Instant,
}

impl RateLimit {
    fn new() -> Self {
        Self {
            clients: HashMap::new(),
            swept: Instant::now(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(self.swept) >= Duration::from_secs(10) {
            self.clients.retain(|_, (last, _)| {
                now.saturating_duration_since(*last) < Duration::from_secs(60)
            });
            self.swept = now;
        }
        let ip = ip.to_canonical();
        if self.clients.len() >= MAX_CLIENTS && !self.clients.contains_key(&ip) {
            return false;
        }
        let (last, credits) = self.clients.entry(ip).or_insert((now, BURST));
        let elapsed = now.saturating_duration_since(*last).as_millis().min(500) as u64;
        *credits = (*credits + elapsed * RATE).min(BURST);
        if elapsed != 0 {
            *last = now;
        }
        if *credits < 1000 {
            return false;
        }
        *credits -= 1000;
        true
    }
}

struct Front {
    cfg: Arc<DnsConfig>,
    mark: u32,
    cache: Mutex<Cache>,
    rate: Mutex<RateLimit>,
}

impl Front {
    fn answer(&self, pkt: &[u8], client: SocketAddr, tcp: bool) -> Option<Vec<u8>> {
        if !self.rate.lock().unwrap().allow(client.ip(), Instant::now()) {
            return None;
        }
        let q = wire::parse_query(pkt)?;
        let edns = wire::query_edns(pkt, &q)?;
        if edns.is_some_and(|opt| opt.version != 0) {
            let mut reply = wire::error_reply(pkt, &q, 0);
            wire::append_edns(&mut reply, edns, 1); // BADVERS
            return Some(reply);
        }
        if matches!(q.qtype, 251 | 252) {
            let mut reply = wire::error_reply(pkt, &q, 5);
            wire::append_edns(&mut reply, edns, 0);
            return Some(reply);
        }
        let device = self.cfg.router.device(client.ip());
        let router = self.cfg.router.get();
        let Some(_admission) = router.admit() else {
            return Some(wire::servfail(pkt, &q));
        };
        // Keep one admitted snapshot through the upstream exchange and cache update.
        if let Some(reply) = self
            .cfg
            .strict_reply(&router, &device, pkt, &q, client.ip())
        {
            let limit = edns.map_or(512, |opt| opt.udp_size);
            return Some(if !tcp && reply.len() > limit {
                wire::truncated(pkt, &q, &reply, edns)
            } else {
                reply
            });
        }
        let policy = self.cfg.policy(&router, &device, &q.name, client.ip());
        if let Some(reply) = self.cfg.local_reply(policy, pkt, &q, edns, client.ip()) {
            return Some(reply);
        }
        let limit = edns.map_or(512, |opt| opt.udp_size);
        let cacheable = !edns.is_some_and(|opt| opt.has_options);
        let cached = cacheable
            .then(|| self.cache.lock().unwrap().get(pkt, &q, Instant::now()))
            .flatten();
        let reply = if let Some(reply) = cached {
            reply
        } else if let Some(mut reply) = forward(&self.cfg, pkt, &q, self.mark, tcp) {
            if cacheable {
                self.cache
                    .lock()
                    .unwrap()
                    .insert(pkt, &q, &mut reply, Instant::now());
            }
            reply
        } else {
            let mut reply = wire::servfail(pkt, &q);
            wire::append_edns(&mut reply, edns, 0);
            reply
        };
        let reply = if policy == Policy::RealIpProxy && !sync_proxy_sets(&self.cfg, &reply, &q) {
            let mut failed = wire::servfail(pkt, &q);
            wire::append_edns(&mut failed, edns, 0);
            failed
        } else {
            reply
        };
        if !tcp && reply.len() > limit {
            Some(wire::truncated(pkt, &q, &reply, edns))
        } else {
            Some(reply)
        }
    }
}

fn sync_proxy_sets(cfg: &DnsConfig, reply: &[u8], q: &wire::Question) -> bool {
    let Some(sets) = &cfg.proxy_sets else {
        eprintln!("warning: real-IP DNS response rejected: proxy sets are not configured");
        return false;
    };
    let Some((addresses, ttl)) = wire::bootstrap_ips(reply, q) else {
        return true;
    };
    let entries: Vec<_> = addresses.into_iter().map(|ip| (ip, ttl)).collect();
    match sets.sync(&entries) {
        Ok(()) => true,
        Err(error) => {
            eprintln!("warning: real-IP DNS set sync failed: {error}");
            false
        }
    }
}

fn fake_reply(cfg: &DnsConfig, pkt: &[u8], q: &wire::Question, client: IpAddr) -> Vec<u8> {
    // Only A gets Fake-IP. Empty answers suppress AAAA and HTTPS/SVCB hints.
    if q.qtype != TYPE_A {
        return wire::synthetic_reply(pkt, q, None, cfg.ttl);
    }
    let ip = cfg.fake.lock().unwrap().issue(&q.name, client, cfg.ttl);
    match ip {
        Some(ip) => wire::synthetic_reply(pkt, q, Some(ip), cfg.ttl),
        None => wire::servfail(pkt, q),
    }
}

/// Resolves one query without a shared transport cache.
pub fn handle(cfg: &DnsConfig, pkt: &[u8]) -> Option<Vec<u8>> {
    let q = wire::parse_query(pkt)?;
    let client = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let device = cfg.router.device(client);
    let router = cfg.router.get();
    let Some(_admission) = router.admit() else {
        return Some(wire::servfail(pkt, &q));
    };
    if let Some(reply) = cfg.strict_reply(&router, &device, pkt, &q, client) {
        return Some(reply);
    }
    let edns = wire::query_edns(pkt, &q)?;
    let policy = cfg.policy(&router, &device, &q.name, client);
    if let Some(reply) = cfg.local_reply(policy, pkt, &q, edns, client) {
        return Some(reply);
    }
    let mut reply = forward(cfg, pkt, &q, 0, false)?;
    if policy == Policy::RealIpProxy && !sync_proxy_sets(cfg, &reply, &q) {
        reply = wire::servfail(pkt, &q);
        wire::append_edns(&mut reply, edns, 0);
    }
    Some(reply)
}

fn forward(
    cfg: &DnsConfig,
    pkt: &[u8],
    q: &wire::Question,
    mark: u32,
    tcp: bool,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + cfg.upstream_timeout;
    if matches!(q.qtype, 251 | 252) {
        return None;
    }
    match &cfg.upstream {
        Upstream::Plain(upstream) => forward_plain(*upstream, pkt, q, mark, tcp, deadline),
        Upstream::Encrypted(upstream) => upstream.exchange(pkt, q, cfg.upstream_timeout).ok(),
    }
}

pub(crate) fn forward_plain(
    upstream: SocketAddr,
    pkt: &[u8],
    q: &wire::Question,
    mark: u32,
    tcp: bool,
    deadline: Instant,
) -> Option<Vec<u8>> {
    if tcp {
        return forward_tcp(upstream, pkt, q, mark, deadline, Vec::new());
    }
    let with_edns = pkt.len() > q.end;
    let s = rpc_platform::udp_outbound(upstream, mark).ok()?;
    s.connect(upstream).ok()?;
    s.set_write_timeout(Some(remaining(deadline).ok()?)).ok()?;
    s.send(pkt).ok()?;
    let mut buf = vec![0u8; MAX_PACKET];
    loop {
        s.set_read_timeout(Some(remaining(deadline).ok()?)).ok()?;
        let n = match s.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        remaining(deadline).ok()?;
        let candidate = &buf[..n];
        if !wire::response_matches(pkt, q, candidate) {
            continue;
        }
        if buf[2] & 2 != 0 {
            return forward_tcp(upstream, pkt, q, mark, deadline, buf);
        }
        if !wire::complete_response(candidate, q, with_edns) {
            continue;
        }
        buf.truncate(n);
        return Some(buf);
    }
}

fn forward_tcp(
    upstream: SocketAddr,
    pkt: &[u8],
    q: &wire::Question,
    mark: u32,
    deadline: Instant,
    mut buf: Vec<u8>,
) -> Option<Vec<u8>> {
    let mut s = rpc_platform::connect_tcp(upstream, remaining(deadline).ok()?, mark).ok()?;
    s.set_nodelay(true).ok()?;
    write_frame(&mut s, pkt, deadline).ok()?;
    read_frame(&mut s, &mut buf, deadline).ok()?;
    (wire::response_matches(pkt, q, &buf)
        && buf[2] & 2 == 0
        && wire::complete_response(&buf, q, pkt.len() > q.end))
    .then_some(buf)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

fn read_exact(s: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        s.set_read_timeout(Some(remaining(deadline)?))?;
        match s.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_frame(s: &mut TcpStream, buf: &mut Vec<u8>, deadline: Instant) -> io::Result<()> {
    let mut len = [0; 2];
    read_exact(s, &mut len, deadline)?;
    let len = usize::from(u16::from_be_bytes(len));
    if len < DNS_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short DNS TCP frame",
        ));
    }
    buf.resize(len, 0);
    read_exact(s, buf, deadline)?;
    remaining(deadline).map(|_| ())
}

fn write_frame(s: &mut TcpStream, pkt: &[u8], deadline: Instant) -> io::Result<()> {
    if pkt.len() < DNS_HEADER_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "short DNS message",
        ));
    }
    let len = u16::try_from(pkt.len())
        .map_err(|_| io::ErrorKind::InvalidInput)?
        .to_be_bytes();
    for mut bytes in [len.as_slice(), pkt] {
        while !bytes.is_empty() {
            s.set_write_timeout(Some(remaining(deadline)?))?;
            match s.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    remaining(deadline).map(|_| ())
}

/// Starts UDP and TCP workers sharing the same cache and per-client rate limiter.
pub fn serve(
    udp: UdpSocket,
    tcp: TcpListener,
    cfg: Arc<DnsConfig>,
    workers: usize,
    mark: u32,
) -> io::Result<()> {
    let front = Arc::new(Front {
        cfg,
        mark,
        cache: Mutex::new(Cache::new()),
        rate: Mutex::new(RateLimit::new()),
    });
    start_udp(udp, front.clone(), workers)?;
    for _ in 0..workers {
        let (front, tcp) = (front.clone(), tcp.try_clone()?);
        thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut buf = Vec::new();
                for mut stream in tcp.incoming().flatten() {
                    let Ok(peer) = stream.peer_addr() else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    for _ in 0..MAX_TCP_QUERIES {
                        if read_frame(&mut stream, &mut buf, Instant::now() + TCP_FRAME_TIMEOUT)
                            .is_err()
                        {
                            break;
                        }
                        let Some(response) = front.answer(&buf, peer, true) else {
                            break;
                        };
                        if write_frame(&mut stream, &response, Instant::now() + TCP_FRAME_TIMEOUT)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            })?;
    }
    Ok(())
}

/// Starts UDP-only workers for callers that manage their own listeners.
pub fn serve_udp(sock: UdpSocket, cfg: Arc<DnsConfig>, workers: usize) -> io::Result<()> {
    serve_udp_marked(sock, cfg, workers, 0)
}

pub fn serve_udp_marked(
    sock: UdpSocket,
    cfg: Arc<DnsConfig>,
    workers: usize,
    mark: u32,
) -> io::Result<()> {
    start_udp(
        sock,
        Arc::new(Front {
            cfg,
            mark,
            cache: Mutex::new(Cache::new()),
            rate: Mutex::new(RateLimit::new()),
        }),
        workers,
    )
}

fn start_udp(sock: UdpSocket, front: Arc<Front>, workers: usize) -> io::Result<()> {
    for _ in 0..workers {
        let (front, sock) = (front.clone(), sock.try_clone()?);
        thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut buf = vec![0; MAX_PACKET];
                loop {
                    let (n, from) = match sock.recv_from(&mut buf) {
                        Ok(data) => data,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    };
                    if let Some(reply) = front.answer(&buf[..n], from, false) {
                        let _ = sock.send_to(&reply, from);
                    }
                }
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakeip::{DEFAULT_BASE, FakeIp};
    use crate::wire::build_query;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct RecordingSets {
        fail: bool,
        called: AtomicBool,
        batch: Mutex<Vec<(IpAddr, u32)>>,
    }

    impl ProxySets for RecordingSets {
        fn sync(&self, addresses: &[(IpAddr, u32)]) -> io::Result<()> {
            self.called.store(true, Ordering::SeqCst);
            self.batch.lock().unwrap().extend_from_slice(addresses);
            if self.fail {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn real_ip_is_added_to_sets_before_reply_and_failure_is_servfail() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = upstream.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0; 512];
            while let Ok((len, peer)) = upstream.recv_from(&mut buffer) {
                let query = wire::parse_query(&buffer[..len]).unwrap();
                let reply = wire::synthetic_reply(
                    &buffer[..len],
                    &query,
                    Some(Ipv4Addr::new(203, 0, 113, 9)),
                    37,
                );
                upstream.send_to(&reply, peer).unwrap();
            }
        });

        for fail in [false, true] {
            let sets = Arc::new(RecordingSets {
                fail,
                called: AtomicBool::new(false),
                batch: Mutex::new(Vec::new()),
            });
            let mut config = cfg(address, &[]);
            let config_mut = Arc::get_mut(&mut config).unwrap();
            config_mut.router = Live::new(rpc_route::Router::all(Action::Outbound("proxy".into())));
            config_mut.proxy_mode = ProxyMode::RealIp;
            config_mut.proxy_sets = Some(sets.clone());

            let reply = handle(
                &config,
                &build_query(10 + fail as u16, "real.example", TYPE_A),
            )
            .unwrap();
            assert!(sets.called.load(Ordering::SeqCst));
            assert_eq!(
                *sets.batch.lock().unwrap(),
                vec![("203.0.113.9".parse().unwrap(), 37)]
            );
            assert_eq!(reply[3] & 15, if fail { 2 } else { 0 });
        }
    }

    #[test]
    fn ipset_restore_batches_v4_v6_with_ttls() {
        assert_eq!(
            ipset_restore_batch(&[
                ("203.0.113.10".parse().unwrap(), 60),
                ("2001:db8::10".parse().unwrap(), 120),
            ]),
            "add rpc_proxy4 203.0.113.10 timeout 60\n\
             add rpc_proxy6 2001:db8::10 timeout 120\n"
        );
    }

    #[test]
    fn exhausted_fake_pool_returns_servfail_without_forwarding() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let mut cfg = cfg(upstream.local_addr().unwrap(), &["*"]);
        Arc::get_mut(&mut cfg).unwrap().fake = Arc::new(Mutex::new(FakeIp::new(DEFAULT_BASE, 1)));
        let first = handle(&cfg, &build_query(1, "first.test", TYPE_A)).unwrap();
        assert_eq!(first[6..8], [0, 1]);
        let failed = handle(&cfg, &build_query(2, "second.test", TYPE_A)).unwrap();
        assert_eq!(failed[3] & 15, 2);
        assert_eq!(cfg.fake.lock().unwrap().stats().exhausted, 1);
        assert_eq!(
            upstream.recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn rate_limit_refills_and_shares_bucket_for_mapped_ipv4() {
        let mut limit = RateLimit::new();
        let now = Instant::now();
        let ip = "192.0.2.2".parse().unwrap();
        for _ in 0..25 {
            assert!(limit.allow(ip, now));
        }
        let mapped = "::ffff:192.0.2.2".parse().unwrap();
        assert!(!limit.allow(mapped, now));
        assert!(limit.allow(mapped, now + Duration::from_millis(20)));
        assert!(!limit.allow(ip, now + Duration::from_millis(20)));
        assert!(limit.allow("192.0.2.3".parse().unwrap(), now));
    }

    fn cfg(upstream: SocketAddr, suffixes: &[&str]) -> Arc<DnsConfig> {
        Arc::new(DnsConfig {
            interface: None,
            upstream: Upstream::Plain(upstream),
            fake: Arc::new(Mutex::new(FakeIp::default())),
            suffixes: Suffixes::new(suffixes.iter().map(|s| s.to_string())),
            router: Live::new(rpc_route::Router::default()),
            ttl: 1,
            upstream_timeout: Duration::from_millis(500),
            proxy_mode: ProxyMode::FakeIp,
            proxy_sets: None,
            strict_dns: None,
        })
    }

    #[test]
    fn suffix_matching() {
        let s = Suffixes::new(["example.org".to_string(), ".Foo.com.".to_string()]);
        assert!(s.matches("example.org") && s.matches("a.b.example.org") && s.matches("x.foo.com"));
        assert!(!s.matches("notexample.org") && !s.matches("example.org.evil.net"));
        assert!(Suffixes::new(["*".to_string()]).matches("anything.test"));
        assert!(!Suffixes::default().matches("a.b"));
    }

    #[test]
    fn fake_for_a_empty_for_aaaa_and_forward_for_rest() {
        // Mock upstream that answers every query with a fixed A record 1.2.3.4.
        let up = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up_addr = up.local_addr().unwrap();
        thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = up.recv_from(&mut b) {
                let q = wire::parse_query(&b[..n]).unwrap();
                let _ = up.send_to(
                    &wire::synthetic_reply(&b[..n], &q, Some(Ipv4Addr::new(1, 2, 3, 4)), 30),
                    from,
                );
            }
        });
        let c = cfg(up_addr, &["example.org"]);

        let r = handle(&c, &build_query(1, "www.example.org", TYPE_A)).unwrap();
        let ip = Ipv4Addr::new(
            r[r.len() - 4],
            r[r.len() - 3],
            r[r.len() - 2],
            r[r.len() - 1],
        );
        assert!(c.fake.lock().unwrap().contains(ip));
        assert_eq!(c.fake.lock().unwrap().lookup(ip), Some("www.example.org"));

        let r = handle(&c, &build_query(2, "www.example.org", 28)).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
        let r = handle(&c, &build_query(3, "www.example.org", 65)).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);

        let r = handle(&c, &build_query(4, "apple.com", TYPE_A)).unwrap();
        assert_eq!(&r[r.len() - 4..], &[1, 2, 3, 4]);
        assert_eq!(&r[..2], &[0, 4]);
    }

    #[test]
    fn mandatory_dns_failures_never_use_plain_upstream_or_fakeip() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let mut config = cfg(upstream.local_addr().unwrap(), &["*"]);
        let mut router = rpc_route::Router::all(Action::Direct);
        router
            .set_egress_rules(
                &[rpc_route::EgressRule {
                    id: "lock".into(),
                    node: "fixed".into(),
                    condition: rpc_route::MatchExpression::leaf("MATCH", ""),
                    block_ipv6: true,
                }],
                &rpc_route::Sources::default(),
            )
            .unwrap();
        Arc::get_mut(&mut config).unwrap().router = Live::new(router);
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = attempts.clone();
        Arc::get_mut(&mut config).unwrap().strict_dns = Some(Arc::new(move |node, _| {
            assert_eq!(node, "fixed");
            calls.fetch_add(1, Ordering::SeqCst);
            Err(io::ErrorKind::ConnectionRefused.into())
        }));
        for id in 1..=3 {
            let reply = handle(&config, &build_query(id, "protected.test", TYPE_A)).unwrap();
            assert_eq!(reply[3] & 15, 2);
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            3,
            "strict DNS must not reuse ordinary cache"
        );
        assert_eq!(
            upstream.recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn strict_publication_waits_for_inflight_plain_dns_on_both_paths() {
        for shared_front in [false, true] {
            let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
            upstream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let config = cfg(upstream.local_addr().unwrap(), &[]);
            let query = build_query(1, "protected.test", TYPE_A);
            let worker_config = config.clone();
            let worker = thread::spawn(move || {
                if shared_front {
                    Front {
                        cfg: worker_config,
                        mark: 0,
                        cache: Mutex::new(Cache::new()),
                        rate: Mutex::new(RateLimit::new()),
                    }
                    .answer(&query, "127.0.0.1:1234".parse().unwrap(), false)
                } else {
                    handle(&worker_config, &query)
                }
            });
            let mut buffer = [0; 512];
            let (len, peer) = upstream.recv_from(&mut buffer).unwrap();
            let question = wire::parse_query(&buffer[..len]).unwrap();
            let reply = wire::synthetic_reply(
                &buffer[..len],
                &question,
                Some(Ipv4Addr::new(203, 0, 113, 9)),
                30,
            );
            let mut strict = Router::all(Action::Direct);
            strict
                .set_egress_rules(
                    &[rpc_route::EgressRule {
                        id: "lock".into(),
                        node: "fixed".into(),
                        condition: rpc_route::MatchExpression::leaf("MATCH", ""),
                        block_ipv6: true,
                    }],
                    &rpc_route::Sources::default(),
                )
                .unwrap();
            let live = config.router.clone();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let writer = thread::spawn(move || {
                started_tx.send(()).unwrap();
                live.set(strict);
                done_tx.send(()).unwrap();
            });
            started_rx.recv().unwrap();
            let blocked = done_rx.recv_timeout(Duration::from_millis(100)).is_err();
            upstream.send_to(&reply, peer).unwrap();
            assert!(worker.join().unwrap().is_some());
            writer.join().unwrap();
            assert!(
                blocked,
                "strict publication raced an in-flight DNS exchange"
            );

            upstream.set_nonblocking(true).unwrap();
            let reply = handle(&config, &build_query(2, "protected.test", TYPE_A)).unwrap();
            assert_eq!(reply[3] & 15, 2);
            assert_eq!(
                upstream.recv_from(&mut buffer).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn unreachable_upstream_yields_no_reply() {
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let c = cfg(dead.local_addr().unwrap(), &[]);
        assert!(handle(&c, &build_query(5, "apple.com", TYPE_A)).is_none());
    }
}
