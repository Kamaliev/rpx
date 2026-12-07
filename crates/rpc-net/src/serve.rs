//! Accept loops dispatch connections to reusable workers and choose an outbound using the routing rules.

use crate::inbound::Credentials;
use crate::sniff::{self, Inspection};
use crate::socks5::{self, Target};
use crate::socks5_client::Socks5Client;
use crate::stats::Identity;
use crate::workers::Workers;
use crate::{Mode, http, relay_metered, stats};
use rpc_dns::{FakeIp, FakeLease, SharedFakeIp};
use rpc_platform::TcpIntercept;
use rpc_proto::{Conn, Vless};
use rpc_route::{Action, Live, RouteContext, Router};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::IpAddr;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub enum NamedOutbound {
    Vless(Vless),
    Socks5(Socks5Client),
}

/// Static configuration with an optional replaceable subscription snapshot.
#[derive(Clone, Default)]
pub struct Outbounds {
    pub live: Option<Arc<std::sync::RwLock<Outbounds>>>,
    pub named: Arc<HashMap<String, NamedOutbound>>,
    pub node_ids: Arc<crate::node::NodeBindings>,
    pub egress: crate::egress::SharedEgressGuards,
    pub strict_dns_server: Option<SocketAddr>,
    pub groups: Arc<HashMap<String, Arc<ProxyGroup>>>,
    pub routing_mark: u32,
    pub health_url: Arc<String>,
    pub health_interval: Duration,
    pub health_timeout: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyGroupKind {
    Select,
    UrlTest,
    Fallback,
    Throughput,
    LeastLoaded,
    Weighted,
    StickyDevice,
    StickyService,
    ConsistentHash,
    Adaptive,
}

pub struct ProxyGroup {
    kind: ProxyGroupKind,
    members: Vec<String>,
    state: Mutex<ProxyGroupState>,
}

#[derive(Default)]
struct ProxyGroupState {
    selected: usize,
    samples: Vec<Option<Duration>>,
    failed: Vec<bool>,
    checked_at: Option<Instant>,
    telemetry: Vec<crate::selector::Sample>,
    switched_at: Option<Instant>,
    sequence: u64,
    weights: Vec<u16>,
}

impl ProxyGroup {
    pub fn new(kind: ProxyGroupKind, members: Vec<String>) -> Self {
        let samples = vec![None; members.len()];
        let failed = vec![false; members.len()];
        let telemetry = vec![crate::selector::Sample::default(); members.len()];
        let weights = vec![1; members.len()];
        Self {
            kind,
            members,
            state: Mutex::new(ProxyGroupState {
                samples,
                failed,
                telemetry,
                weights,
                ..ProxyGroupState::default()
            }),
        }
    }

    pub fn members(&self) -> &[String] {
        &self.members
    }

    pub fn kind(&self) -> ProxyGroupKind {
        self.kind
    }

    pub fn select(&self, member: &str) -> Result<(), String> {
        if self.kind != ProxyGroupKind::Select {
            return Err("only select groups can be changed manually".into());
        }
        let index = self
            .members
            .iter()
            .position(|candidate| candidate == member)
            .ok_or_else(|| format!("group member {member:?} not found"))?;
        self.state.lock().unwrap().selected = index;
        Ok(())
    }

    pub fn selected(&self) -> String {
        self.ordered_members_with_advance(false)
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    fn ordered_members(&self) -> Vec<String> {
        self.ordered_members_with_advance(true)
    }

    fn ordered_members_with_advance(&self, advance: bool) -> Vec<String> {
        let mut state = self.state.lock().unwrap();
        match self.kind {
            ProxyGroupKind::Select => self
                .members
                .get(state.selected)
                .map(|member| vec![member.clone()])
                .unwrap_or_default(),
            ProxyGroupKind::Fallback => {
                let mut order: Vec<_> = self.members.iter().cloned().enumerate().collect();
                order.sort_by_key(|(index, _)| state.failed.get(*index).copied().unwrap_or(false));
                order.into_iter().map(|(_, member)| member).collect()
            }
            ProxyGroupKind::UrlTest => {
                let mut order: Vec<_> = self.members.iter().cloned().enumerate().collect();
                order.sort_by_key(|(index, _)| {
                    state
                        .samples
                        .get(*index)
                        .and_then(|sample| *sample)
                        .unwrap_or(Duration::MAX)
                });
                order.into_iter().map(|(_, member)| member).collect()
            }
            _ => {
                let now = Instant::now();
                let mut order: Vec<_> = (0..self.members.len()).collect();
                order.sort_by(|&a, &b| {
                    let a = state.telemetry.get(a).copied().unwrap_or_default();
                    let b = state.telemetry.get(b).copied().unwrap_or_default();
                    let score = |sample: crate::selector::Sample| match self.kind {
                        ProxyGroupKind::Throughput => {
                            if sample.available(now) {
                                -sample.throughput_bps
                            } else {
                                f64::INFINITY
                            }
                        }
                        ProxyGroupKind::LeastLoaded => {
                            if sample.available(now) {
                                f64::from(sample.active)
                            } else {
                                f64::INFINITY
                            }
                        }
                        _ => sample.score(now),
                    };
                    score(a).total_cmp(&score(b))
                });
                order.retain(|&index| state.telemetry[index].available(now));
                if self.kind == ProxyGroupKind::Adaptive
                    && let Some(&candidate) = order.first()
                {
                    let current = state.selected;
                    let switch = !order.contains(&current)
                        || (state.switched_at.is_none_or(|last| {
                            now.saturating_duration_since(last) >= Duration::from_secs(15)
                        }) && state.telemetry[candidate].score(now)
                            < state.telemetry[current].score(now) * 0.8);
                    if switch && advance {
                        state.selected = candidate;
                        state.switched_at = Some(now);
                    }
                    if let Some(position) = order.iter().position(|&index| index == state.selected)
                    {
                        order.swap(0, position);
                    }
                }
                if self.kind == ProxyGroupKind::Weighted && !order.is_empty() {
                    let total: u64 = order
                        .iter()
                        .map(|&index| u64::from(state.weights[index]))
                        .sum();
                    let mut pick = state.sequence % total;
                    if advance {
                        state.sequence = state.sequence.wrapping_add(1);
                    }
                    let mut selected = 0;
                    for (position, &index) in order.iter().enumerate() {
                        let weight = u64::from(state.weights[index]);
                        if pick < weight {
                            selected = position;
                            break;
                        }
                        pick -= weight;
                    }
                    order.swap(0, selected);
                }
                order
                    .into_iter()
                    .map(|index| self.members[index].clone())
                    .collect()
            }
        }
    }

    fn ordered_for_flow(&self, flow: Option<(&str, &str)>, advance: bool) -> Vec<String> {
        let mut members = if advance {
            self.ordered_members()
        } else {
            self.ordered_members_with_advance(false)
        };
        if matches!(
            self.kind,
            ProxyGroupKind::StickyDevice
                | ProxyGroupKind::StickyService
                | ProxyGroupKind::ConsistentHash
        ) {
            let (device, service) = flow.unwrap_or(("", ""));
            let key = if self.kind == ProxyGroupKind::StickyDevice {
                device
            } else {
                service
            };
            members.sort_by_key(|member| {
                std::cmp::Reverse(crate::selector::rendezvous(key.as_bytes(), member))
            });
        }
        members
    }

    pub fn set_weight(&self, member: &str, weight: u16) -> Result<(), String> {
        if self.kind != ProxyGroupKind::Weighted || weight == 0 {
            return Err("weights require weighted group and a positive u16".into());
        }
        let index = self
            .members
            .iter()
            .position(|candidate| candidate == member)
            .ok_or("weight refers to missing group member")?;
        self.state.lock().unwrap().weights[index] = weight;
        Ok(())
    }

    fn needs_health_check(&self, interval: Duration, now: Instant) -> bool {
        self.kind == ProxyGroupKind::UrlTest
            && self
                .state
                .lock()
                .unwrap()
                .checked_at
                .is_none_or(|checked| now.saturating_duration_since(checked) >= interval)
    }

    fn start_health_check(&self, interval: Duration, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap();
        if state
            .checked_at
            .is_some_and(|checked| now.saturating_duration_since(checked) < interval)
        {
            return false;
        }
        state.checked_at = Some(now);
        true
    }

    fn complete_health_check(&self, samples: Vec<Option<Duration>>) {
        let mut state = self.state.lock().unwrap();
        state.failed = samples.iter().map(Option::is_none).collect();
        state.samples = samples;
    }
}

pub fn start_health_monitor(outbounds: Outbounds) -> io::Result<()> {
    if !outbounds
        .snapshot()
        .groups
        .values()
        .any(|group| group.kind == ProxyGroupKind::UrlTest)
    {
        return Ok(());
    }
    thread::Builder::new()
        .name("outbound-health".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            loop {
                let snapshot = outbounds.snapshot();
                for group in snapshot.groups.values() {
                    let now = Instant::now();
                    if group.needs_health_check(snapshot.health_interval, now)
                        && group.start_health_check(snapshot.health_interval, now)
                    {
                        let samples = group
                            .members()
                            .iter()
                            .map(|member| snapshot.probe(member))
                            .collect();
                        group.complete_health_check(samples);
                    }
                }
                thread::sleep(Duration::from_secs(1));
            }
        })?;
    Ok(())
}

impl Outbounds {
    /// Pin membership for the whole dial, including retries, without holding the update lock.
    pub fn snapshot(&self) -> std::borrow::Cow<'_, Self> {
        match &self.live {
            Some(live) => std::borrow::Cow::Owned(live.read().unwrap().clone()),
            None => std::borrow::Cow::Borrowed(self),
        }
    }

    pub fn contains(&self, name: &str) -> bool {
        let snapshot = self.snapshot();
        name.strip_prefix(crate::node::PREFIX)
            .is_some_and(|id| snapshot.node_ids.target(id).is_some())
            || builtin(name).is_some()
            || snapshot.named.contains_key(name)
            || snapshot.groups.contains_key(name)
    }

    pub fn validate_groups(&self) -> Result<(), String> {
        fn visit<'a>(
            outbounds: &'a Outbounds,
            name: &'a str,
            path: &mut Vec<&'a str>,
            visited: &mut HashMap<&'a str, usize>,
        ) -> Result<usize, String> {
            if let Some(id) = name.strip_prefix(crate::node::PREFIX)
                && outbounds.node_ids.target(id).is_some()
            {
                return Ok(0);
            }
            if let Some(start) = path.iter().position(|ancestor| *ancestor == name) {
                let mut cycle = path[start..].to_vec();
                cycle.push(name);
                return Err(format!("proxy group cycle: {}", cycle.join(" -> ")));
            }
            if builtin(name).is_some() || outbounds.named.contains_key(name) {
                return Ok(0);
            }
            if let Some(depth) = visited.get(name) {
                if path.len() + depth > 64 {
                    return Err(format!("proxy group nesting exceeds 64 levels at {name:?}"));
                }
                return Ok(*depth);
            }
            let group = outbounds.groups.get(name).ok_or_else(|| {
                format!(
                    "proxy group {:?} uses undefined outbound or group {name:?}",
                    path.last().copied().unwrap_or(name)
                )
            })?;
            if path.len() == 64 {
                return Err(format!("proxy group nesting exceeds 64 levels at {name:?}"));
            }
            path.push(name);
            let mut depth = 1;
            for member in group.members() {
                depth = depth.max(1 + visit(outbounds, member, path, visited)?);
            }
            path.pop();
            visited.insert(name, depth);
            Ok(depth)
        }
        let mut names: Vec<_> = self.groups.keys().map(String::as_str).collect();
        for (_, name) in self.node_ids.iter() {
            if builtin(name).is_some() || self.groups.contains_key(name) {
                return Err(format!(
                    "node identity target {name:?} is not a concrete node"
                ));
            }
        }
        for (id, _) in self.node_ids.iter() {
            let alias = format!("{}{}", crate::node::PREFIX, id.as_str());
            if self.named.contains_key(&alias) || self.groups.contains_key(&alias) {
                return Err(format!(
                    "explicit node identity {alias:?} conflicts with an outbound"
                ));
            }
        }
        names.sort_unstable();
        let mut visited = HashMap::new();
        for name in names {
            if self.named.contains_key(name) {
                return Err(format!("proxy group {name:?} conflicts with outbound"));
            }
            visit(self, name, &mut Vec::new(), &mut visited)?;
        }
        Ok(())
    }

    pub fn candidates(&self, name: &str) -> Result<Vec<String>, String> {
        self.resolve_candidates(name, true)
            .map(|paths| paths.into_iter().map(|path| path[0].clone()).collect())
    }

    /// The leaf comes first, followed by its groups, matching the Clash connection API.
    pub(crate) fn resolve_candidates(
        &self,
        name: &str,
        check_health: bool,
    ) -> Result<Vec<Vec<String>>, String> {
        self.resolve_for_flow(name, check_health, None)
    }

    pub(crate) fn resolve_for_flow(
        &self,
        name: &str,
        check_health: bool,
        flow: Option<(&str, &str)>,
    ) -> Result<Vec<Vec<String>>, String> {
        let mut paths = Vec::new();
        self.collect_candidates(
            name,
            check_health,
            flow,
            &mut Vec::new(),
            &mut std::collections::HashSet::new(),
            &mut paths,
        )?;
        Ok(paths)
    }

    fn collect_candidates(
        &self,
        name: &str,
        check_health: bool,
        flow: Option<(&str, &str)>,
        ancestors: &mut Vec<String>,
        visited: &mut std::collections::HashSet<String>,
        paths: &mut Vec<Vec<String>>,
    ) -> Result<(), String> {
        if let Some(id) = name.strip_prefix(crate::node::PREFIX)
            && self.node_ids.target(id).is_some()
        {
            let (target, _) = self.node_ids.resolve(id, &self.named)?;
            if visited.insert(target.to_owned()) {
                paths.push(
                    std::iter::once(target.to_owned())
                        .chain(std::iter::once(name.to_owned()))
                        .chain(ancestors.iter().rev().cloned())
                        .collect(),
                );
            }
            return Ok(());
        }
        if ancestors.iter().any(|ancestor| ancestor == name) {
            return Err(format!("proxy group recursion at {name:?}"));
        }
        if !visited.insert(name.to_owned()) {
            return Ok(());
        }
        if builtin(name).is_some() || self.named.contains_key(name) {
            paths.push(
                std::iter::once(builtin(name).unwrap_or(name).to_owned())
                    .chain(ancestors.iter().rev().cloned())
                    .collect(),
            );
            return Ok(());
        }
        if ancestors.len() >= 64 {
            return Err(format!("proxy group nesting exceeds 64 levels at {name:?}"));
        }
        let group = self
            .groups
            .get(name)
            .ok_or_else(|| format!("outbound or proxy group {name:?} not found"))?;
        ancestors.push(name.to_owned());
        for member in group.ordered_for_flow(flow, check_health) {
            self.collect_candidates(&member, check_health, flow, ancestors, visited, paths)?;
            if paths
                .last()
                .is_some_and(|path| matches!(path[0].as_str(), "PASS" | "REJECT"))
            {
                break;
            }
        }
        ancestors.pop();
        Ok(())
    }

    pub fn bind_rule_groups(&self, router: &Router) {
        let snapshot = self.snapshot();
        if snapshot
            .groups
            .values()
            .any(|group| group.members().iter().any(|name| name == "PASS"))
        {
            let outbounds = self.clone();
            router.set_group_bypass(move |name| {
                outbounds
                    .preview_chain(name)
                    .is_ok_and(|path| path.last().is_some_and(|name| name == "PASS"))
            });
        }
    }

    pub fn preview_chain(&self, name: &str) -> Result<Vec<String>, String> {
        let snapshot = self.snapshot();
        let mut path = snapshot
            .resolve_candidates(name, false)?
            .into_iter()
            .next()
            .ok_or_else(|| format!("outbound group {name:?} has no usable member"))?;
        path.reverse();
        Ok(path)
    }

    pub(crate) fn record_chain_result(&self, path: &[String], latency: Option<Duration>) {
        for edge in path.windows(2) {
            self.record_result(&edge[1], &edge[0], latency);
        }
    }

    pub fn record_traffic(&self, chain: &[String], finished: bool, bytes: u64, elapsed: Duration) {
        let snapshot = self.snapshot();
        for edge in chain.windows(2) {
            let Some(group) = snapshot.groups.get(&edge[1]) else {
                continue;
            };
            let Some(index) = group.members.iter().position(|member| member == &edge[0]) else {
                continue;
            };
            let mut state = group.state.lock().unwrap();
            let sample = &mut state.telemetry[index];
            if finished {
                sample.active = sample.active.saturating_sub(1);
                sample.transferred(bytes, elapsed);
            } else {
                sample.active = sample.active.saturating_add(1);
            }
        }
    }

    pub fn passive_metrics(&self) -> Vec<(String, Vec<(String, crate::selector::Sample)>)> {
        let snapshot = self.snapshot();
        let mut result: Vec<_> = snapshot
            .groups
            .iter()
            .map(|(name, group)| {
                let state = group.state.lock().unwrap();
                (
                    name.clone(),
                    group
                        .members
                        .iter()
                        .cloned()
                        .zip(state.telemetry.iter().copied())
                        .collect(),
                )
            })
            .collect();
        result.sort_by(|a, b| a.0.cmp(&b.0));
        result
    }

    pub fn vless_candidates(&self, name: &str) -> Vec<Vless> {
        let snapshot = self.snapshot();
        snapshot
            .candidates(name)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|member| match snapshot.named.get(&member)? {
                NamedOutbound::Vless(vless) => Some(vless.clone()),
                NamedOutbound::Socks5(_) => None,
            })
            .collect()
    }

    pub fn record_result(&self, name: &str, member: &str, latency: Option<Duration>) {
        let Some(group) = self.groups.get(name) else {
            return;
        };
        let Some(index) = group.members.iter().position(|value| value == member) else {
            return;
        };
        let mut state = group.state.lock().unwrap();
        if state.samples.len() != group.members.len() {
            state.samples = vec![None; group.members.len()];
            state.failed = vec![false; group.members.len()];
        }
        state.samples[index] = latency;
        state.failed[index] = latency.is_none();
        if let Some(sample) = state.telemetry.get_mut(index) {
            sample.connected(latency, Instant::now());
        }
    }

    fn probe(&self, name: &str) -> Option<Duration> {
        self.probe_url(name, &self.health_url, self.health_timeout)
    }

    /// Connects through the named outbound to `url`'s host and returns the connect latency.
    pub fn probe_url(&self, name: &str, url: &str, timeout: Duration) -> Option<Duration> {
        let target = parse_health_target(url)?;
        let target = match target.0.parse::<IpAddr>() {
            Ok(ip) => Target::Ip((ip, target.1).into()),
            Err(_) => Target::Domain(target.0, target.1),
        };
        let started = Instant::now();
        let deadline = started + timeout;
        for path in self.resolve_candidates(name, false).ok()? {
            let member = &path[0];
            let ok = match self.named.get(member) {
                Some(NamedOutbound::Vless(vless)) => {
                    let host = match &target {
                        Target::Ip(addr) => addr.ip().to_string(),
                        Target::Domain(host, _) => host.clone(),
                    };
                    vless
                        .connect_until(&host, target_port(&target), self.routing_mark, deadline)
                        .is_ok()
                }
                Some(NamedOutbound::Socks5(socks)) => socks
                    .connect_until(&target, self.routing_mark, deadline)
                    .is_ok(),
                None if member == "DIRECT" => {
                    socks5::connect_direct_until(&target, self.routing_mark, deadline).is_ok()
                }
                None => return None,
            };
            if ok {
                return Some(started.elapsed());
            }
        }
        None
    }
}

fn builtin(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("DIRECT") {
        Some("DIRECT")
    } else if name.eq_ignore_ascii_case("REJECT") {
        Some("REJECT")
    } else if name.eq_ignore_ascii_case("PASS") {
        Some("PASS")
    } else {
        None
    }
}

fn parse_health_target(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let host = &bracketed[..close];
        let tail = &bracketed[close + 1..];
        let port = match tail {
            "" => port,
            suffix => suffix.strip_prefix(':')?.parse().ok()?,
        };
        return (!host.is_empty()).then(|| (host.into(), port));
    }
    if let Some((host, explicit_port)) = authority.rsplit_once(':') {
        return (!host.is_empty()).then_some((host.into(), explicit_port.parse().ok()?));
    }
    Some((authority.into(), port))
}

pub fn validate_health_url(url: &str) -> Result<(), String> {
    parse_health_target(url)
        .map(|_| ())
        .ok_or_else(|| "proxy-health-url must be http:// or https:// with a valid authority".into())
}

pub fn dns_dial(
    outbounds: Outbounds,
    via: Option<&str>,
) -> Result<rpc_dns::encrypted::Dial, String> {
    let name = via
        .filter(|name| !name.eq_ignore_ascii_case("DIRECT"))
        .map(str::to_owned);
    if let Some(name) = &name
        && !outbounds.contains(name)
    {
        return Err(format!(
            "dns-upstream-via names undefined outbound {name:?}"
        ));
    }
    Ok(Arc::new(move |address, deadline| {
        use rpc_dns::encrypted::Stream;
        let Some(name) = &name else {
            let timeout = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(io::ErrorKind::TimedOut)?;
            return rpc_platform::connect_tcp(address, timeout, outbounds.routing_mark)
                .map(Stream::Tcp);
        };
        let outbounds = outbounds.snapshot();
        let candidates = outbounds
            .resolve_candidates(name, true)
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;
        let mut last = None;
        for path in candidates {
            let member = &path[0];
            let started = Instant::now();
            let result = match outbounds.named.get(member) {
                Some(NamedOutbound::Socks5(proxy)) => proxy
                    .connect_until(&Target::Ip(address), outbounds.routing_mark, deadline)
                    .map(|(stream, _)| Stream::Tcp(stream)),
                Some(NamedOutbound::Vless(proxy)) => proxy
                    .connect_until(
                        &address.ip().to_string(),
                        address.port(),
                        outbounds.routing_mark,
                        deadline,
                    )
                    .and_then(|conn| {
                        let (local, relay) = std::os::unix::net::UnixStream::pair()?;
                        thread::Builder::new()
                            .name("dns-vless".into())
                            .stack_size(CONN_STACK)
                            .spawn(move || {
                                let _ = conn.relay_dns(relay);
                            })?;
                        Ok(Stream::Unix(local))
                    }),
                None if member == "DIRECT" => socks5::connect_direct_until(
                    &Target::Ip(address),
                    outbounds.routing_mark,
                    deadline,
                )
                .map(Stream::Tcp),
                None if member == "REJECT" => return Err(io::ErrorKind::PermissionDenied.into()),
                None => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound {member:?} not available"),
                )),
            };
            outbounds.record_chain_result(&path, result.is_ok().then(|| started.elapsed()));
            match result {
                Ok(stream) => return Ok(stream),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| io::ErrorKind::HostUnreachable.into()))
    }))
}

enum Upstream {
    Direct(TcpStream),
    Socks5(TcpStream, Target),
    Vless(Box<Conn>),
}

const CONN_STACK: usize = 128 * 1024;

fn spawn_conn(f: impl FnOnce() + Send + 'static) {
    static WORKERS: OnceLock<Workers> = OnceLock::new();
    let pool = WORKERS.get_or_init(|| Workers::new(CONN_STACK));
    if let Err(e) = pool.spawn(f) {
        eprintln!("cannot dispatch connection: {e}");
    }
}

/// Replaces a Fake-IP destination with the domain it was handed out for. An address that looks fake but has
/// no mapping (evicted or from a previous run) cannot be reached, so the connection is refused.
pub(crate) fn unfake(
    t: Target,
    fake: &Option<SharedFakeIp>,
) -> io::Result<(Target, Option<FakeLease>)> {
    let (Some(fake), Target::Ip(a)) = (fake, &t) else {
        return Ok((t, None));
    };
    let IpAddr::V4(v4) = a.ip().to_canonical() else {
        return Ok((t, None));
    };
    if !fake.lock().unwrap().contains(v4) {
        return Ok((t, None));
    }
    match FakeIp::acquire(fake, v4) {
        Some((name, lease)) => Ok((Target::Domain(name, a.port()), Some(lease))),
        None => Err(io::Error::new(
            io::ErrorKind::HostUnreachable,
            "unknown fake ip",
        )),
    }
}

pub(crate) fn route_target_device(
    target: &Target,
    source: Option<SocketAddr>,
    device: Option<&str>,
    network: &str,
    router: &Router,
) -> Action {
    let (domain, destination_ip, destination_port) = match target {
        Target::Ip(address) => (None, Some(address.ip()), address.port()),
        Target::Domain(domain, port) => (Some(domain.as_str()), None, *port),
    };
    router.route(&RouteContext {
        domain,
        destination_ip,
        source_ip: source.map(|address| address.ip()),
        destination_port: Some(destination_port),
        source_port: source.map(|address| address.port()),
        network: Some(network),
        device,
        ..RouteContext::default()
    })
}

/// Picks the outbound for a target by the rules and connects. Also returns the Clash-style chain:
/// the node that carries the connection first, then the group the rule selected (if different).
fn dial(
    t: &Target,
    source: Option<SocketAddr>,
    device: Option<&str>,
    host: Option<&str>,
    router: &Router,
    outbounds: &Outbounds,
) -> io::Result<(Upstream, Vec<String>)> {
    let _admission = router.admit().ok_or(io::ErrorKind::PermissionDenied)?;
    dial_action(
        t,
        route_target_device(t, source, device, "tcp", router),
        outbounds,
        source.zip(host),
    )
}

/// Adaptive routing hook: may redirect a DIRECT domain to an outbound and is told about direct failures.
pub trait AdaptiveHook: Send + Sync {
    fn override_for(&self, domain: &str) -> Option<String>;
    fn direct_failed(&self, domain: &str);
}

static ADAPTIVE: std::sync::OnceLock<Box<dyn AdaptiveHook>> = std::sync::OnceLock::new();

pub fn set_adaptive_hook(hook: impl AdaptiveHook + 'static) -> bool {
    ADAPTIVE.set(Box::new(hook)).is_ok()
}

fn dial_action(
    t: &Target,
    action: Action,
    outbounds: &Outbounds,
    observation: Option<(SocketAddr, &str)>,
) -> io::Result<(Upstream, Vec<String>)> {
    match action {
        Action::Strict(node) => {
            let snapshot = outbounds.snapshot();
            let ip = match t {
                Target::Ip(address) => Some(address.ip()),
                _ => None,
            };
            let (name, mark) = snapshot.egress.authorize(&node, &snapshot, ip)?;
            let mut pinned = snapshot.into_owned();
            pinned.routing_mark = mark;
            let resolved;
            let target = match t {
                Target::Domain(domain, port) => {
                    resolved = Target::Ip(crate::egress_probe::resolve_ipv4(
                        &pinned, &node, domain, *port,
                    )?);
                    &resolved
                }
                _ => t,
            };
            pinned.egress.authorize(&node, &pinned, ip)?;
            let upstream = dial_named(target, &name, &pinned)?;
            pinned.egress.authorize(&node, &pinned, ip)?;
            Ok((upstream, vec![name, format!("strict:{node}")]))
        }
        Action::Direct => {
            let domain = match (t, ADAPTIVE.get()) {
                (Target::Domain(domain, _), Some(hook)) => Some((domain, hook)),
                _ => None,
            };
            if let Some((domain, hook)) = domain
                && let Some(name) = hook.override_for(domain)
            {
                return dial_action(t, Action::Outbound(name.into()), outbounds, observation);
            }
            let started = observation.map(|_| Instant::now());
            let result = socks5::connect_direct_marked(t, outbounds.routing_mark);
            if let Some(((peer, host), started)) = observation.zip(started) {
                let outcome = if result.is_ok() {
                    stats::Reachability::DirectConnected
                } else {
                    stats::Reachability::DirectFailed
                };
                stats::report_reachability(
                    Some(peer),
                    Some(host),
                    target_port(t),
                    started,
                    outcome,
                );
            }
            if let (Err(_), Some((domain, hook))) = (&result, domain) {
                hook.direct_failed(domain);
            }
            result.map(|stream| (Upstream::Direct(stream), vec!["DIRECT".to_owned()]))
        }
        Action::Reject | Action::Drop => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "rejected by rule",
        )),
        Action::Outbound(n) => {
            let outbounds = outbounds.snapshot();
            let device = observation
                .map(|(source, _)| source.ip().to_string())
                .unwrap_or_default();
            let service = match t {
                Target::Domain(host, _) => host.clone(),
                Target::Ip(address) => address.ip().to_string(),
            };
            let candidates = outbounds
                .resolve_for_flow(&n, true, Some((&device, &service)))
                .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;
            let mut last_error = None;
            for chain in candidates {
                let member = &chain[0];
                let started = Instant::now();
                let result = match member.as_str() {
                    "DIRECT" => socks5::connect_direct_marked(t, outbounds.routing_mark)
                        .map(Upstream::Direct),
                    "REJECT" => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "rejected by group",
                        ));
                    }
                    _ => dial_named(t, member, &outbounds),
                };
                outbounds.record_chain_result(&chain, result.is_ok().then(|| started.elapsed()));
                match result {
                    Ok(upstream) => return Ok((upstream, chain)),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(last_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound group {n:?} has no usable member"),
                )
            }))
        }
    }
}

fn dial_named(t: &Target, name: &str, outbounds: &Outbounds) -> io::Result<Upstream> {
    let outbound = outbounds.named.get(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("outbound {name:?} not available"),
        )
    })?;
    match outbound {
        NamedOutbound::Socks5(socks) => socks
            .connect(t, outbounds.routing_mark)
            .map(|(stream, bound)| Upstream::Socks5(stream, bound)),
        NamedOutbound::Vless(vless) => {
            let (host, port) = match t {
                Target::Ip(address) => (address.ip().to_string(), address.port()),
                Target::Domain(domain, port) => (domain.clone(), *port),
            };
            vless
                .connect_marked(&host, port, outbounds.routing_mark)
                .map(|conn| Upstream::Vless(Box::new(conn)))
        }
    }
}

fn describe(
    peer: Option<SocketAddr>,
    target: &Target,
    up: &Upstream,
    identity: &Identity,
    chain: Vec<String>,
) -> stats::Descriptor {
    stats::Descriptor {
        network: "tcp",
        source: peer,
        destination: target.to_string(),
        identity: identity.clone(),
        chain: if chain.is_empty() {
            vec![
                match up {
                    Upstream::Direct(_) => "DIRECT",
                    Upstream::Socks5(..) => "SOCKS5",
                    Upstream::Vless(_) => "VLESS",
                }
                .into(),
            ]
        } else {
            chain
        },
    }
}

fn target_port(target: &Target) -> u16 {
    match target {
        Target::Ip(addr) => addr.port(),
        Target::Domain(_, port) => *port,
    }
}

fn register_tcp(
    client: &TcpStream,
    upstream: &Upstream,
    peer: Option<SocketAddr>,
    target: &Target,
    identity: &Identity,
    chain: Vec<String>,
    router: &Router,
) -> io::Result<stats::Registration> {
    let _admission = router.admit().ok_or(io::ErrorKind::PermissionDenied)?;
    let proxy_target = (!matches!(upstream, Upstream::Direct(_)) && identity.host.is_some())
        .then(|| (target_port(target), Instant::now()));
    Ok(stats::register_observed(
        describe(peer, target, upstream, identity, chain),
        Some(client),
        proxy_target,
    ))
}

#[allow(clippy::too_many_arguments)]
fn run(
    c: TcpStream,
    up: Upstream,
    mode: Mode,
    peer: Option<SocketAddr>,
    target: &Target,
    identity: &Identity,
    chain: Vec<String>,
    router: &Router,
) -> io::Result<(u64, u64)> {
    let mode = stats::effective_mode(mode);
    let registration = register_tcp(&c, &up, peer, target, identity, chain, router)?;
    let meter = registration.meter.clone();
    match up {
        Upstream::Direct(up) | Upstream::Socks5(up, _) => {
            let _ = (c.set_nodelay(true), up.set_nodelay(true));
            relay_metered(c, up, mode, meter)
        }
        Upstream::Vless(mut conn) => {
            let _ = c.set_nodelay(true);
            let (up, down) = meter.shared();
            conn.set_meter(up, down);
            (*conn).relay(c)
        }
    }
}

fn log_result(kind: &str, peer: Option<SocketAddr>, target: &Target, r: io::Result<(u64, u64)>) {
    match r {
        Ok((up, down)) => {
            let line = format!("{kind} {peer:?} -> {target} up={up} down={down}");
            println!("{line}");
            stats::log("info", line);
        }
        Err(e) => {
            let line = format!("{kind} {peer:?} -> {target} error: {e}");
            println!("{line}");
            stats::log("warning", line);
        }
    }
}

/// Limit for callers that do not need one (tests, embedding).
pub const UNLIMITED: NonZeroUsize = NonZeroUsize::new(usize::MAX).unwrap();

/// Takes a slot or resets the connection when `limit` is reached; logs the rejected total sparsely.
fn admit(
    c: TcpStream,
    active: &Arc<AtomicUsize>,
    limit: NonZeroUsize,
    kind: &str,
    rejected: &mut u64,
) -> Option<(TcpStream, ConnectionSlot)> {
    match ConnectionSlot::acquire(active, limit) {
        Some(slot) => Some((c, slot)),
        None => {
            *rejected = rejected.saturating_add(1);
            let reset = rpc_platform::reset_tcp(c);
            if rejected.is_power_of_two() {
                eprintln!("{kind} max_connections={limit} rejected={rejected} reset={reset:?}");
            }
            None
        }
    }
}

pub fn serve_socks5(
    l: TcpListener,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
) {
    serve_socks5_auth(l, mode, fake, router, outbounds, None, UNLIMITED);
}

pub fn serve_socks5_auth(
    l: TcpListener,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    auth: Option<Arc<Credentials>>,
    max_connections: NonZeroUsize,
) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut rejected = 0u64;
    for c in l.incoming().flatten() {
        let Some((c, slot)) = admit(c, &active, max_connections, "socks5", &mut rejected) else {
            continue;
        };
        let (fake, router, outbounds) = (fake.clone(), router.clone(), outbounds.clone());
        let auth = auth.clone();
        spawn_conn(move || {
            let _slot = slot;
            handle_socks5(c, mode, fake, router, outbounds, auth.as_deref())
        });
    }
}

fn handle_socks5(
    mut c: TcpStream,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    auth: Option<&Credentials>,
) {
    let peer = c.peer_addr().ok();
    let target = match socks5::accept_request(&mut c, auth, cfg!(target_os = "linux")) {
        Ok(socks5::Request::Connect(target)) => target,
        Ok(socks5::Request::UdpAssociate(client)) => {
            #[cfg(target_os = "linux")]
            if let Err(error) =
                crate::udp::serve_socks_association(c, client, &router, &fake, &outbounds)
            {
                stats::log("warning", format!("socks5 UDP {peer:?}: {error}"));
            }
            #[cfg(not(target_os = "linux"))]
            let _ = client;
            return;
        }
        Err(e) => {
            println!("socks5 {peer:?} handshake error: {e}");
            return;
        }
    };
    let (target, lease) = match unfake(target, &fake) {
        Ok(t) => t,
        Err(e) => {
            let _ = socks5::reply_err(&mut c, socks5::error_code(&e));
            println!("socks5 {peer:?} {e}");
            return;
        }
    };
    let identity = Identity::resolve(
        match &target {
            Target::Domain(domain, _) => Some(domain.as_str()),
            Target::Ip(_) => None,
        },
        lease.is_some(),
        None,
    );
    let device = peer.map(|peer| router.device(peer.ip()));
    let snapshot = router.get();
    let (up, chain) = match dial(
        &target,
        peer,
        device.as_deref(),
        identity.host.as_deref(),
        &snapshot,
        &outbounds,
    ) {
        Ok(dialed) => dialed,
        Err(e) => {
            let _ = socks5::reply_err(&mut c, socks5::error_code(&e));
            log_result("socks5", peer, &target, Err(e));
            return;
        }
    };
    let reply = match &up {
        Upstream::Direct(s) => socks5::reply_ok(
            &mut c,
            s.local_addr().unwrap_or_else(|_| ([0, 0, 0, 0], 0).into()),
        ),
        Upstream::Socks5(_, bound) => socks5::reply_bound(&mut c, bound),
        Upstream::Vless(_) => socks5::reply_ok(&mut c, ([0, 0, 0, 0], 0).into()),
    };
    if reply.is_err() {
        return;
    }
    log_result(
        "socks5",
        peer,
        &target,
        run(c, up, mode, peer, &target, &identity, chain, &snapshot),
    );
}

pub fn serve_http(
    l: TcpListener,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    auth: Option<Arc<Credentials>>,
    max_connections: NonZeroUsize,
) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut rejected = 0u64;
    for c in l.incoming().flatten() {
        let Some((c, slot)) = admit(c, &active, max_connections, "http", &mut rejected) else {
            continue;
        };
        let (fake, router, outbounds, auth) = (
            fake.clone(),
            router.clone(),
            outbounds.clone(),
            auth.clone(),
        );
        spawn_conn(move || {
            let _slot = slot;
            handle_http(c, mode, fake, router, outbounds, auth.as_deref())
        });
    }
}

fn handle_http(
    mut c: TcpStream,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    auth: Option<&Credentials>,
) {
    let peer = c.peer_addr().ok();
    let req = match http::accept(&mut c, auth) {
        Ok(req) => req,
        Err(status) => {
            let _ = http::fail(&mut c, status);
            return;
        }
    };
    let (target, lease) = match unfake(req.target, &fake) {
        Ok(t) => t,
        Err(_) => {
            let _ = http::fail(&mut c, "502 Bad Gateway");
            return;
        }
    };
    let identity = Identity::resolve(
        match &target {
            Target::Domain(domain, _) => Some(domain.as_str()),
            Target::Ip(_) => None,
        },
        lease.is_some(),
        None,
    );
    let device = peer.map(|peer| router.device(peer.ip()));
    let snapshot = router.get();
    let (up, chain) = match dial(
        &target,
        peer,
        device.as_deref(),
        identity.host.as_deref(),
        &snapshot,
        &outbounds,
    ) {
        Ok(up) => up,
        Err(e) => {
            let status = match e.kind() {
                io::ErrorKind::PermissionDenied => "403 Forbidden",
                io::ErrorKind::TimedOut => "504 Gateway Timeout",
                _ => "502 Bad Gateway",
            };
            let _ = http::fail(&mut c, status);
            log_result("http", peer, &target, Err(e));
            return;
        }
    };
    let result = if let Some(plain) = req.plain {
        let _ = c.set_nodelay(true);
        let registration = match register_tcp(&c, &up, peer, &target, &identity, chain, &snapshot) {
            Ok(registration) => registration,
            Err(error) => {
                log_result("http", peer, &target, Err(error));
                return;
            }
        };
        let meter = registration.meter.clone();
        let result = match up {
            Upstream::Direct(up) | Upstream::Socks5(up, _) => {
                let _ = up.set_nodelay(true);
                http::relay_plain(c, up, stats::effective_mode(mode), plain)
            }
            Upstream::Vless(mut conn) => {
                let (up, down) = meter.shared();
                conn.set_meter(up, down);
                (*conn).relay_http(c, plain.head, plain.body_len)
            }
        };
        if let (Ok((up, down)), true) = (&result, meter.up() == 0 && meter.down() == 0) {
            meter.add_up(*up);
            meter.add_down(*down);
        }
        result
    } else {
        c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .and_then(|_| run(c, up, mode, peer, &target, &identity, chain, &snapshot))
    };
    log_result("http", peer, &target, result);
}

pub(crate) struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    pub(crate) fn acquire(active: &Arc<AtomicUsize>, limit: NonZeroUsize) -> Option<Self> {
        let mut count = active.load(Ordering::Relaxed);
        while count < limit.get() {
            match active.compare_exchange_weak(
                count,
                count + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self(active.clone())),
                Err(current) => count = current,
            }
        }
        None
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn serve_tproxy(
    l: TcpListener,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    max_connections: NonZeroUsize,
) {
    serve_intercept(
        l,
        mode,
        fake,
        router,
        outbounds,
        InterceptOptions {
            max_connections,
            backend: TcpIntercept::Tproxy,
            sniff_timeout: Duration::from_millis(300),
        },
    );
}

#[derive(Clone, Copy)]
pub struct InterceptOptions {
    pub max_connections: NonZeroUsize,
    pub backend: TcpIntercept,
    pub sniff_timeout: Duration,
}

/// Uses the same routing and connection limit for transparent TCP and NAT REDIRECT.
pub fn serve_intercept(
    l: TcpListener,
    mode: Mode,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    options: InterceptOptions,
) {
    let me = l.local_addr().ok();
    let InterceptOptions {
        backend,
        max_connections,
        sniff_timeout,
    } = options;
    let kind = backend.name();
    let active = Arc::new(AtomicUsize::new(0));
    let mut rejected = 0u64;
    for c in l.incoming().flatten() {
        let Some(slot) = ConnectionSlot::acquire(&active, max_connections) else {
            rejected = rejected.saturating_add(1);
            let reset = rpc_platform::reset_tcp(c);
            // Report the cumulative total without writing a log line for every rejected connection.
            if rejected.is_power_of_two() {
                eprintln!(
                    "{kind} max_connections={max_connections} rejected={rejected} reset={reset:?}"
                );
            }
            continue;
        };
        let (fake, router, outbounds) = (fake.clone(), router.clone(), outbounds.clone());
        spawn_conn(move || {
            let _slot = slot;
            handle_intercept(c, mode, me, fake, router, outbounds, backend, sniff_timeout);
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_intercept(
    c: TcpStream,
    mode: Mode,
    listener: Option<SocketAddr>,
    fake: Option<SharedFakeIp>,
    router: Live,
    outbounds: Outbounds,
    backend: TcpIntercept,
    sniff_timeout: Duration,
) {
    let peer = c.peer_addr().ok();
    let kind = backend.name();
    let Ok(dst) = backend.destination(&c) else {
        return;
    };
    // A connection addressed to the listener itself means the rules are misconfigured; relaying would loop.
    if Some(dst) == listener {
        println!("{kind} {peer:?} -> {dst} dropped: destination is the listener");
        return;
    }
    let (target, lease) = match unfake(Target::Ip(dst), &fake) {
        Ok(t) => t,
        Err(e) => {
            println!("{kind} {peer:?} -> {dst} {e}");
            return;
        }
    };
    let device = peer.map(|peer| router.device(peer.ip()));
    let router_snapshot = router.get();
    let mut sniffed: Option<(&'static str, String)> = None;
    let selected = if matches!(target, Target::Ip(_)) && router_snapshot.has_domain_rules() {
        match sniff::peek(&c, sniff_timeout) {
            Ok(Inspection::Found { source, domain }) => {
                println!("{kind} {peer:?} -> {dst} {source}={domain}");
                sniffed = Some((source, domain.clone()));
                // SNI/Host provides routing context only. Keep the intercepted destination.
                router_snapshot.route(&RouteContext {
                    domain: Some(&domain),
                    destination_ip: Some(dst.ip()),
                    source_ip: peer.map(|address| address.ip()),
                    destination_port: Some(dst.port()),
                    source_port: peer.map(|address| address.port()),
                    network: Some("tcp"),
                    device: device.as_deref(),
                    ..RouteContext::default()
                })
            }
            Ok(_) => route_target_device(&target, peer, device.as_deref(), "tcp", &router_snapshot),
            Err(e) => {
                log_result(kind, peer, &target, Err(e));
                return;
            }
        }
    } else {
        route_target_device(&target, peer, device.as_deref(), "tcp", &router_snapshot)
    };
    let identity = Identity::resolve(
        match &target {
            Target::Domain(domain, _) => Some(domain.as_str()),
            Target::Ip(_) => None,
        },
        lease.is_some(),
        sniffed
            .as_ref()
            .map(|(source, domain)| (*source, domain.as_str())),
    );
    let dialed = {
        let Some(_admission) = router_snapshot.admit() else {
            return;
        };
        dial_action(
            &target,
            selected,
            &outbounds,
            peer.zip(identity.host.as_deref()),
        )
    };
    let (up, chain) = match dialed {
        Ok(s) => s,
        Err(e) => {
            log_result(kind, peer, &target, Err(e));
            return;
        }
    };
    log_result(
        kind,
        peer,
        &target,
        run(
            c,
            up,
            mode,
            peer,
            &target,
            &identity,
            chain,
            &router_snapshot,
        ),
    );
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingHook(&'static AtomicUsize);

    impl AdaptiveHook for CountingHook {
        fn override_for(&self, _: &str) -> Option<String> {
            None
        }

        fn direct_failed(&self, domain: &str) {
            if domain == "adaptive-failure.test" {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn failed_direct_domain_dial_reaches_adaptive_hook() {
        static FAILURES: AtomicUsize = AtomicUsize::new(0);
        assert!(set_adaptive_hook(CountingHook(&FAILURES)));
        // Port zero is never a connectable TCP endpoint. Unlike a freshly closed
        // ephemeral port, it cannot be turned into a successful connection by a
        // host-level transparent proxy, so this exercises the failure hook
        // deterministically without depending on external network behavior.
        let target = Target::Domain("adaptive-failure.test".into(), 0);
        let _ = dial_action(&target, Action::Direct, &Outbounds::default(), None);
        let counted = FAILURES.load(Ordering::SeqCst);
        let _ = dial_action(
            &Target::Domain("localhost".into(), 0),
            Action::Direct,
            &Outbounds::default(),
            None,
        );
        assert_eq!(
            FAILURES.load(Ordering::SeqCst),
            counted,
            "other domains are not reported"
        );
        assert_eq!(counted, 1, "a failed direct dial counts as a failure");
    }
    use super::*;
    use std::io::{Read, Write};
    use std::net::Shutdown;

    #[test]
    fn proxy_group_select_fallback_and_url_test_ordering() {
        let members = vec!["a".into(), "b".into(), "c".into()];
        let select = ProxyGroup::new(ProxyGroupKind::Select, members.clone());
        assert_eq!(select.ordered_members(), ["a"]);
        select.select("c").unwrap();
        assert_eq!(select.ordered_members(), ["c"]);
        assert!(select.select("missing").is_err());

        let fallback = ProxyGroup::new(ProxyGroupKind::Fallback, members.clone());
        {
            let mut state = fallback.state.lock().unwrap();
            state.failed[0] = true;
            state.failed[2] = true;
        }
        assert_eq!(fallback.ordered_members(), ["b", "a", "c"]);

        let url_test = ProxyGroup::new(ProxyGroupKind::UrlTest, members);
        url_test.complete_health_check(vec![
            Some(Duration::from_millis(90)),
            Some(Duration::from_millis(20)),
            None,
        ]);
        assert_eq!(url_test.ordered_members(), ["b", "a", "c"]);
    }

    #[test]
    fn url_test_check_is_demand_driven_and_not_started_in_background() {
        let group = ProxyGroup::new(ProxyGroupKind::UrlTest, vec!["a".into(), "b".into()]);
        let now = Instant::now();
        assert!(group.needs_health_check(Duration::from_secs(60), now));
        assert_eq!(group.state.lock().unwrap().checked_at, None);
        assert!(group.start_health_check(Duration::from_secs(60), now));
        assert!(!group.needs_health_check(Duration::from_secs(60), now));
    }

    #[test]
    fn explicit_node_selects_one_leaf_and_does_not_resolve_a_group() {
        let mut outbounds = Outbounds {
            node_ids: Arc::new(
                crate::node::NodeBindings::compile(&[("dedicated".into(), "edge".into())]).unwrap(),
            ),
            named: Arc::new(HashMap::from([(
                "edge".into(),
                NamedOutbound::Socks5(Socks5Client::parse_link("socks5://127.0.0.1:1080").unwrap()),
            )])),
            ..Default::default()
        };
        assert_eq!(
            outbounds
                .resolve_candidates("node:dedicated", false)
                .unwrap(),
            [vec!["edge".to_owned(), "node:dedicated".to_owned()]]
        );
        Arc::make_mut(&mut outbounds.named).remove("edge");
        assert!(
            outbounds
                .resolve_candidates("node:dedicated", false)
                .is_err()
        );
        Arc::make_mut(&mut outbounds.groups).insert(
            "edge".into(),
            Arc::new(ProxyGroup::new(
                ProxyGroupKind::Fallback,
                vec!["DIRECT".into()],
            )),
        );
        assert!(outbounds.validate_groups().is_err());
        assert!(
            outbounds
                .resolve_candidates("node:dedicated", false)
                .is_err()
        );
    }

    #[test]
    fn weighted_and_sticky_selection_are_deterministic_and_previews_are_read_only() {
        let weighted = ProxyGroup::new(ProxyGroupKind::Weighted, vec!["a".into(), "b".into()]);
        weighted.set_weight("b", 3).unwrap();
        let first = weighted.selected();
        for _ in 0..10 {
            assert_eq!(weighted.selected(), first);
        }
        let picks: Vec<_> = (0..4)
            .map(|_| weighted.ordered_members()[0].clone())
            .collect();
        assert_eq!(picks, ["a", "b", "b", "b"]);
        assert!(weighted.set_weight("a", 0).is_err());
        let sticky = ProxyGroup::new(
            ProxyGroupKind::StickyDevice,
            vec!["a".into(), "b".into(), "c".into()],
        );
        let first = sticky.ordered_for_flow(Some(("device-a", "one.test")), true);
        assert_eq!(
            first,
            sticky.ordered_for_flow(Some(("device-a", "other.test")), true)
        );
        let service = ProxyGroup::new(
            ProxyGroupKind::StickyService,
            vec!["a".into(), "b".into(), "c".into()],
        );
        assert_eq!(
            service.ordered_for_flow(Some(("device-a", "video.test")), true),
            service.ordered_for_flow(Some(("device-b", "video.test")), true)
        );
    }

    #[test]
    fn adaptive_hysteresis_cooldown_and_passive_load_do_not_conflate_rtt_and_throughput() {
        let group = Arc::new(ProxyGroup::new(
            ProxyGroupKind::Adaptive,
            vec!["a".into(), "b".into()],
        ));
        let now = Instant::now();
        {
            let mut state = group.state.lock().unwrap();
            state.telemetry = [100.0, 95.0]
                .into_iter()
                .map(|rtt| crate::selector::Sample {
                    rtt_ms: rtt,
                    success_rate: 1.0,
                    measured: Some(now),
                    ..Default::default()
                })
                .collect();
        }
        assert_eq!(
            group.ordered_members()[0],
            "a",
            "small improvements must not oscillate"
        );
        group.state.lock().unwrap().telemetry[1].rtt_ms = 20.0;
        assert_eq!(group.ordered_members()[0], "b");
        group.state.lock().unwrap().telemetry[0].rtt_ms = 1.0;
        assert_eq!(group.ordered_members()[0], "b", "switch cooldown must hold");
        group.state.lock().unwrap().switched_at = Some(now - Duration::from_secs(16));
        assert_eq!(group.ordered_members()[0], "a");
        let outbounds = Outbounds {
            groups: Arc::new(HashMap::from([("adaptive".into(), group.clone())])),
            ..Default::default()
        };
        let chain = vec!["a".into(), "adaptive".into()];
        outbounds.record_traffic(&chain, false, 0, Duration::ZERO);
        assert_eq!(group.state.lock().unwrap().telemetry[0].active, 1);
        outbounds.record_traffic(&chain, true, 1_000_000, Duration::from_secs(1));
        let sample = group.state.lock().unwrap().telemetry[0];
        assert_eq!(sample.active, 0);
        assert_eq!(sample.rtt_ms, 1.0);
        assert!(sample.throughput_bps > 0.0);
        for _ in 0..3 {
            outbounds.record_result("adaptive", "a", None);
        }
        assert!(!group.ordered_members().contains(&"a".into()));
    }

    #[test]
    fn validates_health_target_syntax() {
        assert_eq!(
            parse_health_target("https://example.com/path").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_health_target("http://[2001:db8::1]:8080/204").unwrap(),
            ("2001:db8::1".into(), 8080)
        );
        assert!(validate_health_url("ftp://example.com").is_err());
        assert!(validate_health_url("https:///path").is_err());
    }

    #[test]
    fn socks5_keeps_fake_mapping_pinned_until_relay_finishes() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let fake = Arc::new(std::sync::Mutex::new(FakeIp::new(
            rpc_dns::fakeip::DEFAULT_BASE,
            1,
        )));
        let ip = fake.lock().unwrap().alloc("localhost").unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(proxy.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = proxy.accept().unwrap().0;
        let store = fake.clone();
        let relay = thread::spawn(move || {
            handle_socks5(
                server,
                Mode::Copy,
                Some(store),
                direct(),
                Outbounds::default(),
                None,
            );
        });

        client.write_all(&[5, 1, 0, 5, 1, 0, 1]).unwrap();
        client.write_all(&ip.octets()).unwrap();
        client.write_all(&port.to_be_bytes()).unwrap();
        let mut reply = [0; 12];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[5, 0, 5, 0]);
        let (origin, _) = upstream.accept().unwrap();
        assert!(fake.lock().unwrap().alloc("other.test").is_none());
        client.shutdown(Shutdown::Both).unwrap();
        drop(origin);
        relay.join().unwrap();
        assert_eq!(fake.lock().unwrap().alloc("other.test"), Some(ip));
    }

    fn direct() -> Live {
        Live::new(Router::all(Action::Direct))
    }

    #[test]
    fn tproxy_slot_is_reusable_after_release() {
        let active = Arc::new(AtomicUsize::new(0));
        let limit = NonZeroUsize::MIN;
        let slot = ConnectionSlot::acquire(&active, limit).unwrap();
        assert!(ConnectionSlot::acquire(&active, limit).is_none());
        drop(slot);
        assert!(ConnectionSlot::acquire(&active, limit).is_some());
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn socks5_connect_to_domain_and_ip() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            for mut s in echo.incoming().flatten() {
                thread::spawn(move || {
                    let mut b = Vec::new();
                    s.read_to_end(&mut b).unwrap();
                    s.write_all(&b).unwrap();
                });
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        thread::spawn(move || {
            serve_socks5(proxy, Mode::Copy, None, direct(), Outbounds::default())
        });

        for domain in [false, true] {
            let mut c = TcpStream::connect(proxy_addr).unwrap();
            c.write_all(&[5, 1, 0]).unwrap();
            let mut r = [0u8; 2];
            c.read_exact(&mut r).unwrap();
            assert_eq!(r, [5, 0]);
            let mut req = vec![5, 1, 0];
            if domain {
                req.extend_from_slice(&[3, 9]);
                req.extend_from_slice(b"localhost");
            } else {
                req.extend_from_slice(&[1, 127, 0, 0, 1]);
            }
            req.extend_from_slice(&echo_addr.port().to_be_bytes());
            c.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).unwrap();
            assert_eq!(rep[1], 0, "reply code");
            c.write_all(b"ping").unwrap();
            c.shutdown(Shutdown::Write).unwrap();
            let mut back = Vec::new();
            c.read_to_end(&mut back).unwrap();
            assert_eq!(back, b"ping");
        }
    }

    #[test]
    fn explicit_proxy_resets_connections_over_the_limit_and_frees_slots() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = proxy.local_addr().unwrap();
        thread::spawn(move || {
            serve_socks5_auth(
                proxy,
                Mode::Copy,
                None,
                direct(),
                Outbounds::default(),
                None,
                NonZeroUsize::new(1).unwrap(),
            )
        });
        let greet = |c: &mut TcpStream, timeout: Duration| {
            c.set_read_timeout(Some(timeout))?;
            c.set_write_timeout(Some(timeout))?;
            c.write_all(&[5, 1, 0])?;
            let mut r = [0u8; 2];
            c.read_exact(&mut r).map(|_| r)
        };
        let timeout = Duration::from_secs(5);
        let mut first = TcpStream::connect(addr).unwrap();
        assert_eq!(greet(&mut first, timeout).unwrap(), [5, 0]);
        let rejected = TcpStream::connect(addr).and_then(|mut c| {
            c.set_read_timeout(Some(timeout))?;
            c.read_exact(&mut [0])
        });
        assert_eq!(rejected.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        drop(first);
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "connection slot was not released");
            let result = TcpStream::connect_timeout(&addr, remaining)
                .and_then(|mut c| greet(&mut c, remaining));
            match result {
                Ok(reply) => {
                    assert_eq!(reply, [5, 0]);
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("unexpected error while waiting for the connection slot: {e}"),
            }
        }
    }

    #[test]
    fn socks5_rejects_unsupported_command_and_refused_target() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        thread::spawn(move || {
            serve_socks5(proxy, Mode::Copy, None, direct(), Outbounds::default())
        });

        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let try_req = |cmd: u8| {
            let mut c = TcpStream::connect(proxy_addr).unwrap();
            c.write_all(&[5, 1, 0]).unwrap();
            let mut r = [0u8; 2];
            c.read_exact(&mut r).unwrap();
            let mut req = vec![5, cmd, 0, 1, 127, 0, 0, 1];
            req.extend_from_slice(&closed_port.to_be_bytes());
            c.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).unwrap();
            rep[1]
        };
        assert_eq!(try_req(2), 7); // BIND not supported
        assert_eq!(try_req(1), 5); // connection refused
    }

    #[test]
    fn socks5_to_fake_ip_connects_to_the_domain() {
        use rpc_dns::FakeIp;
        use std::sync::{Arc, Mutex};
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = echo.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in echo.incoming().flatten() {
                let mut b = Vec::new();
                s.read_to_end(&mut b).unwrap();
                s.write_all(&b).unwrap();
            }
        });
        let fake = Arc::new(Mutex::new(FakeIp::default()));
        let ip = fake.lock().unwrap().alloc("localhost").unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let f2 = Some(fake.clone());
        thread::spawn(move || serve_socks5(proxy, Mode::Copy, f2, direct(), Outbounds::default()));

        let connect = |ip: std::net::Ipv4Addr| {
            let mut c = TcpStream::connect(proxy_addr).unwrap();
            c.write_all(&[5, 1, 0]).unwrap();
            let mut r = [0u8; 2];
            c.read_exact(&mut r).unwrap();
            let mut req = vec![5, 1, 0, 1];
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
            c.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).unwrap();
            (c, rep[1])
        };
        let (mut c, code) = connect(ip);
        assert_eq!(code, 0);
        c.write_all(b"fake").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        c.read_to_end(&mut back).unwrap();
        assert_eq!(back, b"fake");

        // Inside the range but never handed out: refused rather than connected to a bogus address.
        let (_, code) = connect(std::net::Ipv4Addr::new(198, 18, 200, 1));
        assert_eq!(code, 4);
    }

    #[test]
    fn rules_reject_and_unavailable_outbound_are_refused() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let rules = "DOMAIN,blocked.test,REJECT\nDOMAIN,viaproxy.test,hk\nMATCH,DIRECT";
        let router = Live::new(Router::parse(rules).unwrap());
        thread::spawn(move || serve_socks5(proxy, Mode::Copy, None, router, Outbounds::default()));
        let ask = |host: &str| {
            let mut c = TcpStream::connect(proxy_addr).unwrap();
            c.write_all(&[5, 1, 0]).unwrap();
            let mut r = [0u8; 2];
            c.read_exact(&mut r).unwrap();
            let mut req = vec![5, 1, 0, 3, host.len() as u8];
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&80u16.to_be_bytes());
            c.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).unwrap();
            rep[1]
        };
        assert_eq!(ask("blocked.test"), 2);
        assert_eq!(ask("viaproxy.test"), 1);
    }
}
