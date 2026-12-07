//! Transparent UDP. One poll loop owns the associations and uses workers for proxy handshakes.

use crate::serve::{ConnectionSlot, NamedOutbound, Outbounds, route_target_device, unfake};
use crate::socks5::{Target, read_target, reply_err, reply_ok, write_target};
use crate::stats::{self, Descriptor, Identity, Registration};
use rpc_dns::{FakeLease, SharedFakeIp};
use rpc_platform::udp::{self, Poller};
use rpc_route::{Action, Live, Router};
use std::collections::{HashMap, HashSet};
use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const DNS_QUEUE: usize = 8;
const RECEIVE_BATCH: usize = 32;
const SOCKS_IDLE: Duration = Duration::from_secs(60);
const SOCKS_FLOWS_PER_ASSOCIATION: usize = 16;
const SOCKS_FLOWS_TOTAL: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    client: SocketAddr,
    dst: SocketAddr,
}

struct Session {
    policy: Arc<Router>,
    guard: Option<(Outbounds, String, Option<std::net::IpAddr>)>,
    upstream: SessionUpstream,
    reply: Reply,
    seen: Instant,
    _lease: Option<FakeLease>,
    registration: Registration,
    _slot: Option<ConnectionSlot>,
}

enum Reply {
    Transparent(UdpSocket),
    Socks {
        socket: Arc<UdpSocket>,
        packet: Vec<u8>,
        header_len: usize,
    },
}

impl Reply {
    fn send(&mut self, data: &[u8], client: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Transparent(socket) => socket.send_to(data, client),
            Self::Socks {
                socket,
                packet,
                header_len,
            } => {
                packet.truncate(*header_len);
                packet.extend_from_slice(data);
                socket.send_to(packet, client)
            }
        }
    }
}

enum SessionUpstream {
    Direct(UdpSocket),
    Framed(UnixStream, Vec<u8>, Arc<Mutex<Vec<String>>>),
}

impl SessionUpstream {
    fn shared_chain(&self) -> Option<Arc<Mutex<Vec<String>>>> {
        match self {
            Self::Direct(_) => None,
            Self::Framed(_, _, chain) => Some(chain.clone()),
        }
    }
}

impl Session {
    fn send(&mut self, data: &[u8]) {
        let Some(_admission) = self.policy.admit() else {
            return;
        };
        if self.registration.close_requested()
            || self
                .guard
                .as_ref()
                .is_some_and(|(outbounds, node, destination)| {
                    let snapshot = outbounds.snapshot();
                    snapshot
                        .egress
                        .authorize(node, &snapshot, *destination)
                        .is_err()
                })
        {
            return;
        }
        let sent = match &mut self.upstream {
            SessionUpstream::Direct(upstream) => upstream.send(data).is_ok(),
            SessionUpstream::Framed(upstream, _, _) => {
                let size = (data.len() as u16).to_be_bytes();
                upstream
                    .write_vectored(&[IoSlice::new(&size), IoSlice::new(data)])
                    .is_ok_and(|n| n == data.len() + size.len())
            }
        };
        if sent {
            self.seen = Instant::now();
            self.registration.meter.add_up(data.len() as u64);
        }
    }

    fn receive(&mut self, client: SocketAddr, buf: &mut [u8]) -> io::Result<()> {
        let _admission = self.policy.admit().ok_or(io::ErrorKind::PermissionDenied)?;
        if self.registration.close_requested()
            || self
                .guard
                .as_ref()
                .is_some_and(|(outbounds, node, destination)| {
                    let snapshot = outbounds.snapshot();
                    snapshot
                        .egress
                        .authorize(node, &snapshot, *destination)
                        .is_err()
                })
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        match &mut self.upstream {
            SessionUpstream::Direct(upstream) => match upstream.recv(buf) {
                Ok(n) => {
                    let _ = self.reply.send(&buf[..n], client);
                    self.seen = Instant::now();
                    self.registration.meter.add_down(n as u64);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            },
            SessionUpstream::Framed(upstream, pending, _) => {
                match upstream.read(buf) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e),
                }
                while pending.len() >= 2 {
                    let len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
                    if pending.len() < len + 2 {
                        break;
                    }
                    let _ = self.reply.send(&pending[2..len + 2], client);
                    pending.drain(..len + 2);
                    self.seen = Instant::now();
                    self.registration.meter.add_down(len as u64);
                }
            }
        }
        Ok(())
    }

    fn as_fd(&self) -> BorrowedFd<'_> {
        match &self.upstream {
            SessionUpstream::Direct(socket) => socket.as_fd(),
            SessionUpstream::Framed(stream, _, _) => stream.as_fd(),
        }
    }
}

struct Lookup {
    flow: Flow,
    target: (String, u16),
    packet: Vec<u8>,
    lease: Option<FakeLease>,
    policy: Arc<Router>,
}

struct Resolved {
    host: String,
    flow: Flow,
    upstream: Option<UdpSocket>,
    packet: Vec<u8>,
    lease: Option<FakeLease>,
}

struct Resolver {
    requests: SyncSender<Lookup>,
    results: Receiver<Resolved>,
    pending: HashSet<Flow>,
}

impl Resolver {
    fn start(mark: u32) -> io::Result<Self> {
        let (requests, jobs) = mpsc::sync_channel::<Lookup>(DNS_QUEUE);
        let (output, results) = mpsc::sync_channel(DNS_QUEUE);
        thread::Builder::new()
            .name("tproxy-udp-dns".into())
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    let upstream = job.policy.admit().and_then(|_admission| {
                        job.target
                            .to_socket_addrs()
                            .ok()
                            .and_then(|mut addrs| addrs.find_map(|addr| connect(addr, mark).ok()))
                    });
                    if output
                        .send(Resolved {
                            host: job.target.0,
                            flow: job.flow,
                            upstream,
                            packet: job.packet,
                            lease: job.lease,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            requests,
            results,
            pending: HashSet::with_capacity(DNS_QUEUE),
        })
    }

    fn submit(
        &mut self,
        flow: Flow,
        target: (String, u16),
        data: &[u8],
        lease: Option<FakeLease>,
        policy: Arc<Router>,
    ) {
        if self.pending.len() < DNS_QUEUE
            && !self.pending.contains(&flow)
            && self
                .requests
                .try_send(Lookup {
                    flow,
                    target,
                    packet: data.to_vec(),
                    lease,
                    policy,
                })
                .is_ok()
        {
            self.pending.insert(flow);
        }
    }
}

struct Relay {
    mark: u32,
    listen_port: u16,
    sessions: HashMap<Flow, Session>,
    resolver: Option<Resolver>,
    fake: Option<SharedFakeIp>,
    router: Live,
    limit: usize,
    idle: Duration,
    outbounds: Outbounds,
    proxy_workers: Arc<AtomicUsize>,
}

impl Relay {
    fn datagram(&mut self, flow: Flow, data: &[u8]) {
        if let Some(session) = self.sessions.get_mut(&flow) {
            session.send(data);
            return;
        }
        let pending = self.resolver.as_ref().map_or(0, |r| r.pending.len());
        if self.sessions.len() + pending >= self.limit
            || flow.dst.ip().is_multicast()
            || flow.dst.ip().is_unspecified()
            || flow.dst.port() == 0
        {
            return;
        }
        let Ok((target, lease)) = unfake(Target::Ip(flow.dst), &self.fake) else {
            return;
        };
        let device = self.router.device(flow.client.ip());
        let policy = self.router.get();
        let action = route_target_device(&target, Some(flow.client), Some(&device), "udp", &policy);
        let domain = match &target {
            Target::Domain(host, _) => Some(host.clone()),
            Target::Ip(_) => None,
        };
        match action {
            Action::Direct => match target {
                Target::Ip(addr) => {
                    if let Ok(upstream) = connect(addr, self.mark) {
                        self.open(
                            flow,
                            SessionUpstream::Direct(upstream),
                            data,
                            lease,
                            domain.as_deref(),
                            "DIRECT",
                            policy,
                        );
                    }
                }
                Target::Domain(host, port) => {
                    if let Some(resolver) = &mut self.resolver {
                        resolver.submit(flow, (host, port), data, lease, policy);
                    }
                }
            },
            Action::Outbound(name) => {
                let name = name.to_string();
                if let Ok(upstream) = open_proxy(
                    target,
                    name.clone(),
                    &self.outbounds,
                    self.mark,
                    self.listen_port,
                    &self.proxy_workers,
                    NonZeroUsize::new(self.limit).unwrap(),
                    flow.client,
                    policy.clone(),
                ) {
                    self.open(
                        flow,
                        upstream,
                        data,
                        lease,
                        domain.as_deref(),
                        &name,
                        policy,
                    );
                }
            }
            Action::Strict(node) => {
                let snapshot = self.outbounds.snapshot();
                if let Ok((name, mark)) =
                    snapshot
                        .egress
                        .authorize(&node, &snapshot, Some(flow.dst.ip()))
                {
                    let mut pinned = snapshot.into_owned();
                    pinned.routing_mark = mark;
                    if let Ok(upstream) = open_proxy(
                        target,
                        name,
                        &pinned,
                        mark,
                        self.listen_port,
                        &self.proxy_workers,
                        NonZeroUsize::new(self.limit).unwrap(),
                        flow.client,
                        policy.clone(),
                    ) {
                        self.open(
                            flow,
                            upstream,
                            data,
                            lease,
                            domain.as_deref(),
                            &format!("strict:{node}"),
                            policy,
                        );
                    }
                }
            }
            Action::Reject | Action::Drop => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open(
        &mut self,
        flow: Flow,
        upstream: SessionUpstream,
        data: &[u8],
        lease: Option<FakeLease>,
        domain: Option<&str>,
        chain: &str,
        policy: Arc<Router>,
    ) {
        // A packet sent directly to the listener must never create a relay back into it.
        if let SessionUpstream::Direct(upstream_socket) = &upstream
            && upstream_socket
                .peer_addr()
                .ok()
                .zip(upstream_socket.local_addr().ok())
                .is_some_and(|(peer, local)| {
                    peer.port() == self.listen_port && peer.ip() == local.ip()
                })
        {
            return;
        }
        if let Ok(reply) = udp::reply_socket(flow.dst, self.mark) {
            let Some(admission) = policy.admit() else {
                return;
            };
            let registration = stats::register_with_chain(
                Descriptor {
                    network: "udp",
                    source: Some(flow.client),
                    destination: flow.dst.to_string(),
                    identity: Identity::resolve(domain, lease.is_some(), None),
                    chain: vec![chain.to_owned()],
                },
                None,
                None,
                upstream.shared_chain(),
            );
            let mut session = Session {
                policy: policy.clone(),
                guard: chain
                    .strip_prefix("strict:")
                    .map(|node| (self.outbounds.clone(), node.to_owned(), Some(flow.dst.ip()))),
                upstream,
                reply: Reply::Transparent(reply),
                seen: Instant::now(),
                _lease: lease,
                registration,
                _slot: None,
            };
            drop(admission);
            session.send(data);
            self.sessions.insert(flow, session);
        }
    }

    fn ready_lookups(&mut self) {
        while let Some(resolver) = &mut self.resolver {
            let Ok(result) = resolver.results.try_recv() else {
                break;
            };
            resolver.pending.remove(&result.flow);
            if let Some(upstream) = result.upstream {
                let policy = self.router.get();
                let device = self.router.device(result.flow.client.ip());
                if route_target_device(
                    &Target::Domain(result.host.clone(), result.flow.dst.port()),
                    Some(result.flow.client),
                    Some(&device),
                    "udp",
                    &policy,
                ) != Action::Direct
                {
                    continue;
                }
                self.open(
                    result.flow,
                    SessionUpstream::Direct(upstream),
                    &result.packet,
                    result.lease,
                    Some(&result.host),
                    "DIRECT",
                    policy,
                );
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        self.sessions.retain(|_, session| {
            now.duration_since(session.seen) < self.idle && !session.registration.close_requested()
        });
    }

    fn timeout(&self, now: Instant) -> i32 {
        let next = self
            .sessions
            .values()
            .map(|session| self.idle.saturating_sub(now.duration_since(session.seen)))
            .min();
        let expiry_ms = next.map_or(-1, |d| (d.as_millis() + 1).min(i32::MAX as u128) as i32);
        if self
            .resolver
            .as_ref()
            .is_some_and(|r| !r.pending.is_empty())
        {
            // Check for completed DNS lookups promptly while there is work outstanding.
            if expiry_ms == -1 {
                20
            } else {
                expiry_ms.min(20)
            }
        } else {
            expiry_ms
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn open_proxy(
    target: Target,
    name: String,
    outbounds: &Outbounds,
    mark: u32,
    listener_port: u16,
    active: &Arc<AtomicUsize>,
    limit: NonZeroUsize,
    source: SocketAddr,
    policy: Arc<Router>,
) -> io::Result<SessionUpstream> {
    let slot = ConnectionSlot::acquire(active, limit).ok_or(io::ErrorKind::WouldBlock)?;
    let (local, worker) = udp::worker_pair()?;
    let outbounds = outbounds.snapshot().into_owned();
    let strict_node = outbounds
        .egress
        .specs()
        .find(|guard| guard.mark == mark)
        .map(|guard| guard.node.clone());
    let chain = Arc::new(Mutex::new(vec![name.clone()]));
    let worker_chain = chain.clone();
    thread::Builder::new()
        .name("udp-outbound".into())
        .spawn(move || {
            let _slot = slot;
            let Some(admission) = policy.admit() else {
                return;
            };
            let target = if let (Some(node), Target::Domain(host, port)) = (&strict_node, &target) {
                match crate::egress_probe::resolve_ipv4(&outbounds, node, host, *port) {
                    Ok(address) => Target::Ip(address),
                    Err(error) => {
                        eprintln!("strict UDP DNS blocked: {error}");
                        return;
                    }
                }
            } else {
                target
            };
            if let Err(error) = relay_outbound(
                worker,
                &target,
                &name,
                &outbounds,
                (mark, listener_port),
                &worker_chain,
                source,
                &policy,
                admission,
            ) {
                eprintln!("udp outbound stopped: {error}");
            }
        })?;
    Ok(SessionUpstream::Framed(local, Vec::new(), chain))
}

#[allow(clippy::too_many_arguments)]
fn relay_outbound(
    worker: UnixStream,
    target: &Target,
    outbound: &str,
    outbounds: &Outbounds,
    (mark, listener_port): (u32, u16),
    chain: &Mutex<Vec<String>>,
    source: SocketAddr,
    policy: &Router,
    admission: std::sync::RwLockReadGuard<'_, bool>,
) -> io::Result<()> {
    let device = source.ip().to_string();
    let service = match target {
        Target::Domain(host, _) => host.clone(),
        Target::Ip(address) => address.ip().to_string(),
    };
    let candidates = outbounds
        .resolve_for_flow(outbound, true, Some((&device, &service)))
        .map_err(io::Error::other)?;
    let mut last_error = io::ErrorKind::Unsupported.into();
    let connected = |path: Vec<String>, started: Instant| {
        outbounds.record_chain_result(&path, Some(started.elapsed()));
        *chain.lock().unwrap() = path;
    };
    for path in candidates {
        let candidate = &path[0];
        let started = Instant::now();
        last_error = match outbounds.named.get(candidate) {
            Some(NamedOutbound::Vless(vless)) => {
                let (host, port) = match target {
                    Target::Ip(addr) => (addr.ip().to_string(), addr.port()),
                    Target::Domain(host, port) => (host.clone(), *port),
                };
                match vless.connect_xudp_marked(&host, port, mark) {
                    Ok(conn) => {
                        connected(path, started);
                        drop(admission);
                        return conn.relay_guarded(worker, || {
                            policy.admit().ok_or(io::ErrorKind::PermissionDenied.into())
                        });
                    }
                    Err(error) => error,
                }
            }
            Some(NamedOutbound::Socks5(socks)) => match socks.associate_udp(mark) {
                Ok((control, upstream)) => {
                    connected(path, started);
                    drop(admission);
                    return relay_datagrams(worker, upstream, Some((control, target)), policy);
                }
                Err(error) => error,
            },
            None if candidate == "DIRECT" => match connect_target(target, mark, listener_port) {
                Ok(upstream) => {
                    connected(path, started);
                    drop(admission);
                    return relay_datagrams(worker, upstream, None, policy);
                }
                Err(error) => error,
            },
            None if candidate == "REJECT" => return Err(io::ErrorKind::PermissionDenied.into()),
            None => continue,
        };
        outbounds.record_chain_result(&path, None);
    }
    Err(last_error)
}

fn connect_target(target: &Target, mark: u32, listener_port: u16) -> io::Result<UdpSocket> {
    let checked = |addr: SocketAddr| {
        if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = connect(addr, mark)?;
        if addr.port() == listener_port && addr.ip() == socket.local_addr()?.ip() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(socket)
    };
    match target {
        Target::Ip(addr) => checked(*addr),
        Target::Domain(host, port) => (host.as_str(), *port)
            .to_socket_addrs()?
            .find_map(|addr| checked(addr).ok())
            .ok_or(io::ErrorKind::HostUnreachable.into()),
    }
}

fn relay_datagrams(
    mut client: UnixStream,
    upstream: UdpSocket,
    socks: Option<(TcpStream, &Target)>,
    policy: &Router,
) -> io::Result<()> {
    let mut request = Vec::new();
    if let Some((_, target)) = &socks {
        request.extend([0, 0, 0]);
        write_target(&mut request, target)?;
    }
    let header_len = request.len();
    let mut buffer = vec![0; 65_535];
    let mut poller = Poller::default();
    loop {
        let sockets = [client.as_fd(), upstream.as_fd()]
            .into_iter()
            .chain(socks.as_ref().map(|(control, _)| control.as_fd()));
        match poller.wait(sockets, -1) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        }
        if socks.is_some() && poller.ready(2) {
            return Ok(());
        }
        if poller.ready(0) {
            let size = client.read(&mut buffer)?;
            if size == 0 {
                return Ok(());
            }
            let [hi, lo, payload @ ..] = &buffer[..size] else {
                continue;
            };
            if usize::from(u16::from_be_bytes([*hi, *lo])) != payload.len() {
                continue;
            }
            let packet = if socks.is_some() {
                request.truncate(header_len);
                request.extend_from_slice(payload);
                &request
            } else {
                payload
            };
            let _admission = policy.admit().ok_or(io::ErrorKind::PermissionDenied)?;
            if let Err(error) = upstream.send(packet)
                && !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                )
            {
                return Err(error);
            }
        }
        if poller.ready(1) {
            let size = match upstream.recv(&mut buffer) {
                Ok(size) => size,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let packet = &buffer[..size];
            let payload = match &socks {
                Some((_, target)) => socks_udp_payload(packet, target),
                None => Some(packet),
            };
            if let Some(payload) = payload {
                client.write_all(&(payload.len() as u16).to_be_bytes())?;
                client.write_all(payload)?;
            }
        }
    }
}

fn socks_udp_payload<'a>(packet: &'a [u8], target: &Target) -> Option<&'a [u8]> {
    let (address, payload) = parse_socks_udp(packet)?;
    let matches = match (target, address) {
        (Target::Ip(want), Target::Ip(actual)) => *want == actual,
        (Target::Domain(_, want), Target::Ip(actual)) => *want == actual.port(),
        (Target::Domain(want, want_port), Target::Domain(actual, actual_port)) => {
            want.eq_ignore_ascii_case(&actual) && *want_port == actual_port
        }
        (Target::Ip(_), Target::Domain(..)) => false,
    };
    matches.then_some(payload)
}

fn parse_socks_udp(packet: &[u8]) -> Option<(Target, &[u8])> {
    let [0, 0, 0, atyp, payload @ ..] = packet else {
        return None;
    };
    let mut payload = payload;
    Some((read_target(&mut payload, *atyp).ok()?, payload))
}

pub(crate) fn serve_socks_association(
    mut control: TcpStream,
    client_hint: Target,
    router: &Live,
    fake: &Option<SharedFakeIp>,
    outbounds: &Outbounds,
) -> io::Result<()> {
    let peer = control.peer_addr()?;
    let peer_ip = peer.ip().to_canonical();
    let expected_port = match client_hint {
        Target::Ip(addr) if addr.ip().is_unspecified() || addr.ip().to_canonical() == peer_ip => {
            addr.port()
        }
        _ => return reply_err(&mut control, 2),
    };
    let mut address = control.local_addr()?;
    address.set_port(0);
    if let SocketAddr::V6(addr) = address
        && let Some(ip) = addr.ip().to_ipv4_mapped()
    {
        address = (ip, 0).into();
    }
    let socket = match rpc_platform::bind_udp(address, outbounds.routing_mark) {
        Ok(socket) => Arc::new(socket),
        Err(_) => return reply_err(&mut control, 1),
    };
    socket.set_nonblocking(true)?;
    reply_ok(&mut control, socket.local_addr()?)?;
    let mut relay = SocksAssociation {
        socket,
        router,
        fake,
        outbounds,
        device: router.device(peer_ip),
        sessions: HashMap::new(),
    };
    let mut client = None;
    let mut last_packet = Instant::now();
    let mut buffer = vec![0; 65_535];
    let mut poller = Poller::default();
    let mut keys = Vec::new();
    loop {
        if last_packet.elapsed() >= SOCKS_IDLE {
            return Ok(());
        }
        relay.sessions.retain(|_, session| {
            session.seen.elapsed() < SOCKS_IDLE && !session.registration.close_requested()
        });
        keys.clear();
        let flows = relay.sessions.iter().map(|(target, session)| {
            keys.push(target.clone());
            session.as_fd()
        });
        match poller.wait(
            [control.as_fd(), relay.socket.as_fd()]
                .into_iter()
                .chain(flows),
            1000,
        ) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        }
        if poller.ready(0) {
            return Ok(());
        }
        if let Some(client) = client {
            for (index, target) in keys.iter().enumerate() {
                if poller.ready(index + 2)
                    && let Some(session) = relay.sessions.get_mut(target)
                {
                    if session.receive(client, &mut buffer).is_err() {
                        relay.sessions.remove(target);
                    } else {
                        last_packet = last_packet.max(session.seen);
                    }
                }
            }
        }
        if poller.ready(1) {
            for _ in 0..RECEIVE_BATCH {
                let (size, source) = match relay.socket.recv_from(&mut buffer) {
                    Ok(packet) => packet,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                if source.ip().to_canonical() != peer_ip
                    || (expected_port != 0 && source.port() != expected_port)
                    || client.is_some_and(|client| client != source)
                {
                    continue;
                }
                if let Some((target, payload)) = parse_socks_udp(&buffer[..size]) {
                    client = Some(source);
                    if relay.send(source, target, payload).is_ok() {
                        last_packet = Instant::now();
                    }
                }
            }
        }
    }
}

struct SocksAssociation<'a> {
    socket: Arc<UdpSocket>,
    router: &'a Live,
    fake: &'a Option<SharedFakeIp>,
    outbounds: &'a Outbounds,
    device: String,
    sessions: HashMap<Target, Session>,
}

impl SocksAssociation<'_> {
    fn send(&mut self, source: SocketAddr, requested: Target, payload: &[u8]) -> io::Result<()> {
        if let Some(session) = self.sessions.get_mut(&requested) {
            session.send(payload);
            return Ok(());
        }
        if self.sessions.len() >= SOCKS_FLOWS_PER_ASSOCIATION {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (target, lease) = unfake(requested.clone(), self.fake)?;
        let snapshot = self.router.get();
        let admission = snapshot.admit().ok_or(io::ErrorKind::PermissionDenied)?;
        let action =
            route_target_device(&target, Some(source), Some(&self.device), "udp", &snapshot);
        if matches!(action, Action::Reject | Action::Drop) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mark = self.outbounds.routing_mark;
        static ACTIVE: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
        let slot = ConnectionSlot::acquire(
            ACTIVE.get_or_init(|| Arc::new(AtomicUsize::new(0))),
            NonZeroUsize::new(SOCKS_FLOWS_TOTAL).unwrap(),
        )
        .ok_or(io::ErrorKind::WouldBlock)?;
        let local = self.socket.local_addr()?;
        let valid = |addr: SocketAddr| {
            addr.port() != 0
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
                && addr != local
        };
        let domain = match &target {
            Target::Domain(_, 0) => return Err(io::ErrorKind::InvalidInput.into()),
            Target::Domain(host, _) => Some(host.as_str()),
            Target::Ip(addr) if !valid(*addr) => return Err(io::ErrorKind::InvalidInput.into()),
            Target::Ip(_) => None,
        };
        let (upstream, chain) = match action {
            Action::Direct => {
                let socket = match &target {
                    Target::Ip(addr) => connect(*addr, mark)?,
                    Target::Domain(host, port) => (host.as_str(), *port)
                        .to_socket_addrs()?
                        .filter(|addr| valid(*addr))
                        .find_map(|addr| connect(addr, mark).ok())
                        .ok_or(io::ErrorKind::HostUnreachable)?,
                };
                (SessionUpstream::Direct(socket), "DIRECT".to_owned())
            }
            Action::Outbound(name) => {
                let name = name.to_string();
                static WORKERS: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
                let upstream = open_proxy(
                    target.clone(),
                    name.clone(),
                    self.outbounds,
                    mark,
                    local.port(),
                    WORKERS.get_or_init(|| Arc::new(AtomicUsize::new(0))),
                    NonZeroUsize::new(SOCKS_FLOWS_TOTAL).unwrap(),
                    source,
                    snapshot.clone(),
                )?;
                (upstream, name)
            }
            Action::Strict(node) => {
                let outbounds_snapshot = self.outbounds.snapshot();
                let destination = match &target {
                    Target::Ip(address) => Some(address.ip()),
                    _ => None,
                };
                let (name, mark) =
                    outbounds_snapshot
                        .egress
                        .authorize(&node, &outbounds_snapshot, destination)?;
                let mut pinned = outbounds_snapshot.into_owned();
                pinned.routing_mark = mark;
                static WORKERS: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
                let upstream = open_proxy(
                    target.clone(),
                    name,
                    &pinned,
                    mark,
                    local.port(),
                    WORKERS.get_or_init(|| Arc::new(AtomicUsize::new(0))),
                    NonZeroUsize::new(SOCKS_FLOWS_TOTAL).unwrap(),
                    source,
                    snapshot.clone(),
                )?;
                (upstream, format!("strict:{node}"))
            }
            Action::Reject | Action::Drop => unreachable!(),
        };
        let response_target = match (&upstream, &requested) {
            (SessionUpstream::Direct(socket), Target::Domain(..)) => {
                Target::Ip(socket.peer_addr()?)
            }
            _ => requested.clone(),
        };
        let mut packet = vec![0, 0, 0];
        write_target(&mut packet, &response_target)?;
        let header_len = packet.len();
        let shared_chain = upstream.shared_chain();
        let guard = chain.strip_prefix("strict:").map(|node| {
            let destination = match &target {
                Target::Ip(address) => Some(address.ip()),
                _ => None,
            };
            (self.outbounds.clone(), node.to_owned(), destination)
        });
        let mut session = Session {
            policy: snapshot.clone(),
            guard,
            upstream,
            reply: Reply::Socks {
                socket: self.socket.clone(),
                packet,
                header_len,
            },
            seen: Instant::now(),
            _lease: lease,
            registration: stats::register_with_chain(
                Descriptor {
                    network: "udp",
                    source: Some(source),
                    destination: requested.to_string(),
                    identity: Identity::resolve(
                        domain,
                        domain.is_some() && matches!(requested, Target::Ip(_)),
                        None,
                    ),
                    chain: vec![chain],
                },
                None,
                None,
                shared_chain,
            ),
            _slot: Some(slot),
        };
        drop(admission);
        session.send(payload);
        self.sessions.insert(requested, session);
        Ok(())
    }
}

fn connect(addr: SocketAddr, mark: u32) -> io::Result<UdpSocket> {
    let sock = rpc_platform::udp_outbound(addr, mark)?;
    sock.set_nonblocking(true)?;
    sock.connect(addr)?;
    Ok(sock)
}

pub fn serve(
    listener: UdpSocket,
    router: Live,
    fake: Option<SharedFakeIp>,
    limit: NonZeroUsize,
    idle: Duration,
    mark: u32,
    outbounds: Outbounds,
) -> io::Result<()> {
    let mut relay = Relay {
        mark,
        listen_port: listener.local_addr()?.port(),
        sessions: HashMap::new(),
        resolver: fake.as_ref().map(|_| Resolver::start(mark)).transpose()?,
        fake,
        router,
        limit: limit.get(),
        idle,
        outbounds,
        proxy_workers: Arc::new(AtomicUsize::new(0)),
    };
    let mut buf = vec![0; 65_535];
    let mut poller = Poller::default();
    let mut keys = Vec::new();
    loop {
        relay.ready_lookups();
        let now = Instant::now();
        relay.expire(now);
        keys.clear();
        let sockets = relay.sessions.iter().map(|(&flow, session)| {
            keys.push(flow);
            session.as_fd()
        });
        match poller.wait(
            std::iter::once(listener.as_fd()).chain(sockets),
            relay.timeout(now),
        ) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        }
        relay.expire(Instant::now());
        for (i, flow) in keys.iter().enumerate() {
            if poller.ready(i + 1)
                && let Some(session) = relay.sessions.get_mut(flow)
                && session.receive(flow.client, &mut buf).is_err()
            {
                relay.sessions.remove(flow);
            }
        }
        if poller.ready(0) {
            for _ in 0..RECEIVE_BATCH {
                match udp::recv_original(&listener, &mut buf) {
                    Ok((n, client, dst)) => relay.datagram(Flow { client, dst }, &buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::InvalidData
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::NamedOutbound;
    use crate::socks5_client::Socks5Client;
    use std::{net::TcpListener, sync::Arc};

    #[test]
    fn socks5_udp_outbound_relays_datagrams_and_obeys_the_control_connection() {
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let port = relay.local_addr().unwrap().port();
        let link = format!("socks5://{}", control.local_addr().unwrap());
        let mock = thread::spawn(move || {
            let (mut client, _) = control.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut hello = [0; 3];
            client.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5, 0]).unwrap();
            let mut associate = [0; 10];
            client.read_exact(&mut associate).unwrap();
            assert_eq!(associate, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
            reply.extend_from_slice(&port.to_be_bytes());
            client.write_all(&reply).unwrap();
            let mut data = [0; 64];
            let (size, peer) = relay.recv_from(&mut data).unwrap();
            assert_eq!(&data[..size], b"\0\0\0\x03\x09host.test\0\x35ping");
            relay
                .send_to(b"\0\0\x01\x01\x7f\0\0\x01\0\x35bad", peer)
                .unwrap();
            relay
                .send_to(b"\0\0\0\x01\x7f\0\0\x01\0\x35pong", peer)
                .unwrap();
            let _ = client.read(&mut hello).unwrap();
        });

        let outbounds = Outbounds {
            named: Arc::new(HashMap::from([(
                "proxy".to_owned(),
                NamedOutbound::Socks5(Socks5Client::parse_link(&link).unwrap()),
            )])),
            ..Outbounds::default()
        };
        let (mut client, worker) = udp::worker_pair().unwrap();
        client.set_nonblocking(false).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let proxy = thread::spawn(move || {
            let policy = Router::all(Action::Direct);
            relay_outbound(
                worker,
                &Target::Domain("host.test".into(), 53),
                "proxy",
                &outbounds,
                (0, 0),
                &Mutex::new(Vec::new()),
                "127.0.0.1:12345".parse().unwrap(),
                &policy,
                policy.admit().unwrap(),
            )
            .unwrap()
        });
        client.write_all(b"\0\x04ping").unwrap();
        let mut size = [0; 2];
        client.read_exact(&mut size).unwrap();
        assert_eq!(size, [0, 4]);
        let mut data = [0; 4];
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"pong");
        client.write_all(b"\0\0").unwrap();
        drop(client);
        proxy.join().unwrap();
        mock.join().unwrap();
    }

    #[test]
    fn retired_policy_cannot_start_udp_proxy_or_resolver() {
        let live = Live::new(Router::all(Action::Direct));
        let retired = live.get();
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
        live.set(strict);

        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        control.set_nonblocking(true).unwrap();
        let link = format!("socks5://{}", control.local_addr().unwrap());
        let outbounds = Outbounds {
            named: Arc::new(HashMap::from([(
                "proxy".to_owned(),
                NamedOutbound::Socks5(Socks5Client::parse_link(&link).unwrap()),
            )])),
            ..Outbounds::default()
        };
        let upstream = open_proxy(
            Target::Ip("127.0.0.1:53".parse().unwrap()),
            "proxy".into(),
            &outbounds,
            0,
            0,
            &Arc::new(AtomicUsize::new(0)),
            NonZeroUsize::new(1).unwrap(),
            "127.0.0.1:12345".parse().unwrap(),
            retired.clone(),
        )
        .unwrap();
        let SessionUpstream::Framed(mut stream, _, _) = upstream else {
            panic!("expected framed upstream")
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
        assert_eq!(
            control.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut resolver = Resolver::start(0).unwrap();
        let flow = Flow {
            client: "127.0.0.1:12345".parse().unwrap(),
            dst: "127.0.0.1:53".parse().unwrap(),
        };
        resolver.submit(
            flow,
            ("localhost".into(), 53),
            b"query",
            None,
            retired.clone(),
        );
        assert!(
            resolver
                .results
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .upstream
                .is_none()
        );

        let destination = UdpSocket::bind("127.0.0.1:0").unwrap();
        destination
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let socket = connect(destination.local_addr().unwrap(), 0).unwrap();
        let (mut client, worker) = udp::worker_pair().unwrap();
        client.set_nonblocking(false).unwrap();
        let relay = thread::spawn(move || relay_datagrams(worker, socket, None, &retired));
        client.write_all(b"\0\x04ping").unwrap();
        assert_eq!(
            relay.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(matches!(
            destination.recv_from(&mut [0; 8]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn udp_proxy_setup_blocks_publication_but_session_does_not() {
        let control = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        let link = format!("socks5://{}", control.local_addr().unwrap());
        let (started_tx, started_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let mock = thread::spawn(move || {
            let (mut client, _) = control.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut hello = [0; 3];
            client.read_exact(&mut hello).unwrap();
            started_tx.send(()).unwrap();
            resume_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            client.write_all(&[5, 0]).unwrap();
            let mut associate = [0; 10];
            client.read_exact(&mut associate).unwrap();
            let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
            reply.extend_from_slice(&relay_port.to_be_bytes());
            client.write_all(&reply).unwrap();
            let _ = client.read(&mut hello);
        });
        let outbounds = Outbounds {
            named: Arc::new(HashMap::from([(
                "proxy".to_owned(),
                NamedOutbound::Socks5(Socks5Client::parse_link(&link).unwrap()),
            )])),
            ..Outbounds::default()
        };
        let live = Live::new(Router::all(Action::Direct));
        let upstream = open_proxy(
            Target::Ip("127.0.0.1:53".parse().unwrap()),
            "proxy".into(),
            &outbounds,
            0,
            0,
            &Arc::new(AtomicUsize::new(0)),
            NonZeroUsize::new(1).unwrap(),
            "127.0.0.1:12345".parse().unwrap(),
            live.get(),
        )
        .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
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
        let (enter_tx, enter_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let writer = thread::spawn(move || {
            enter_tx.send(()).unwrap();
            live.set(strict);
            done_tx.send(()).unwrap();
        });
        enter_rx.recv().unwrap();
        let blocked = done_rx.recv_timeout(Duration::from_millis(100)).is_err();
        resume_tx.send(()).unwrap();
        let finished = done_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(upstream);
        writer.join().unwrap();
        mock.join().unwrap();
        assert!(blocked, "publication raced UDP proxy setup");
        assert!(finished, "active UDP relay retained the admission barrier");
    }
}
