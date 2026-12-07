use crate::serve::{NamedOutbound, Outbounds};
use crate::socks5::Target;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardSpec {
    pub node: String,
    pub endpoint: SocketAddr,
    pub expected_ips: Vec<IpAddr>,
    pub ttl: Duration,
    pub mark: u32,
    pub block_ipv6: bool,
    pub verification_url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardStatus {
    Active,
    Unknown,
    NodeOffline,
    EndpointMismatch,
    IpMismatch,
    VerificationExpired,
    DnsUnavailable,
    FirewallError,
    Unsupported,
}

impl GuardStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Unknown => "UNKNOWN",
            Self::NodeOffline => "NODE OFFLINE",
            Self::EndpointMismatch => "ENDPOINT MISMATCH",
            Self::IpMismatch => "IP MISMATCH",
            Self::VerificationExpired => "VERIFICATION EXPIRED",
            Self::DnsUnavailable => "DNS UNAVAILABLE",
            Self::FirewallError => "FIREWALL ERROR",
            Self::Unsupported => "UNSUPPORTED",
        }
    }
}

#[derive(Default)]
struct Verification {
    observed: Option<IpAddr>,
    verified: Option<Instant>,
    dns_ready: bool,
    firewall_ready: bool,
    supported: bool,
}

struct Guard {
    spec: GuardSpec,
    verification: Mutex<Verification>,
}

pub struct Observation {
    pub observed: Option<IpAddr>,
    pub age: Option<Duration>,
    pub expires_in: Option<Duration>,
}

#[derive(Default)]
pub struct EgressGuards {
    nodes: HashMap<String, Guard>,
    blocks: AtomicUsize,
    mismatches: AtomicUsize,
    failures: AtomicUsize,
}

impl EgressGuards {
    pub fn compile(specs: &[GuardSpec]) -> Result<Self, String> {
        if specs.len() > 256 {
            return Err("at most 256 locked nodes are supported".into());
        }
        let mut nodes = HashMap::new();
        let mut marks = std::collections::HashSet::new();
        for spec in specs {
            crate::node::NodeId::parse(&spec.node)?;
            if spec.expected_ips.is_empty()
                || spec.expected_ips.len() > 16
                || spec
                    .expected_ips
                    .iter()
                    .any(|ip| ip.is_unspecified() || ip.is_multicast())
                || spec.ttl.is_zero()
                || spec.ttl > Duration::from_secs(86400)
                || spec.mark == 0
                || !marks.insert(spec.mark)
                || spec.endpoint.port() == 0
                || spec.endpoint.ip().is_unspecified()
                || spec.endpoint.ip().is_multicast()
            {
                return Err("invalid egress constraints, TTL, endpoint or routing mark".into());
            }
            if nodes
                .insert(
                    spec.node.clone(),
                    Guard {
                        spec: spec.clone(),
                        verification: Mutex::new(Verification::default()),
                    },
                )
                .is_some()
            {
                return Err("duplicate locked node; merge its constraints explicitly".into());
            }
        }
        Ok(Self {
            nodes,
            ..Default::default()
        })
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn specs(&self) -> impl Iterator<Item = &GuardSpec> {
        self.nodes.values().map(|guard| &guard.spec)
    }

    pub fn counters(&self) -> (usize, usize, usize) {
        (
            self.blocks.load(Ordering::Relaxed),
            self.mismatches.load(Ordering::Relaxed),
            self.failures.load(Ordering::Relaxed),
        )
    }

    pub fn observation(&self, node: &str) -> Option<Observation> {
        let guard = self.nodes.get(node)?;
        let state = guard.verification.lock().unwrap();
        let age = state
            .verified
            .map(|time| Instant::now().saturating_duration_since(time));
        Some(Observation {
            observed: state.observed,
            age,
            expires_in: age.map(|age| guard.spec.ttl.saturating_sub(age)),
        })
    }

    pub fn record_verification(&self, node: &str, observed: Option<IpAddr>, dns_ready: bool) {
        if let Some(guard) = self.nodes.get(node) {
            if observed.is_some_and(|ip| !guard.spec.expected_ips.contains(&ip)) {
                self.mismatches.fetch_add(1, Ordering::Relaxed);
            }
            if observed.is_none() || !dns_ready {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
            let mut state = guard.verification.lock().unwrap();
            state.observed = observed;
            state.verified = observed.map(|_| Instant::now());
            state.dns_ready = dns_ready;
        }
    }

    pub fn firewall_state(&self, ready: bool, supported: bool) {
        for guard in self.nodes.values() {
            let mut state = guard.verification.lock().unwrap();
            state.firewall_ready = ready;
            state.supported = supported;
        }
    }

    pub fn status(&self, node: &str, outbounds: &Outbounds, now: Instant) -> GuardStatus {
        let Some(guard) = self.nodes.get(node) else {
            return GuardStatus::Unsupported;
        };
        if Self::endpoint_node(&guard.spec, outbounds).is_err() {
            return if outbounds.node_ids.resolve(node, &outbounds.named).is_err() {
                GuardStatus::NodeOffline
            } else {
                GuardStatus::EndpointMismatch
            };
        }
        let state = guard.verification.lock().unwrap();
        if !state.supported {
            return GuardStatus::Unsupported;
        }
        if !state.firewall_ready {
            return GuardStatus::FirewallError;
        }
        if state.verified.is_none() {
            return GuardStatus::Unknown;
        }
        if !state.dns_ready {
            return GuardStatus::DnsUnavailable;
        }
        if state
            .verified
            .is_none_or(|verified| now.saturating_duration_since(verified) >= guard.spec.ttl)
        {
            return GuardStatus::VerificationExpired;
        }
        if state
            .observed
            .is_none_or(|ip| !guard.spec.expected_ips.contains(&ip))
        {
            return GuardStatus::IpMismatch;
        }
        GuardStatus::Active
    }

    pub fn authorize(
        &self,
        node: &str,
        outbounds: &Outbounds,
        destination: Option<IpAddr>,
    ) -> io::Result<(String, u32)> {
        let status = self.status(node, outbounds, Instant::now());
        if status != GuardStatus::Active {
            self.blocks.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                status.as_str(),
            ));
        }
        let spec = &self.nodes[node].spec;
        if spec.block_ipv6 && destination.is_some_and(|ip| ip.to_canonical().is_ipv6()) {
            self.blocks.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "strict IPv6 blocked",
            ));
        }
        let (name, _) = Self::endpoint_node(spec, outbounds)?;
        Ok((name.to_owned(), spec.mark))
    }

    fn endpoint_node<'a>(
        spec: &GuardSpec,
        outbounds: &'a Outbounds,
    ) -> io::Result<(&'a str, &'a NamedOutbound)> {
        let (name, outbound) = outbounds
            .node_ids
            .resolve(&spec.node, &outbounds.named)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
        let endpoint = match outbound {
            NamedOutbound::Socks5(client) => match client.server() {
                Target::Ip(address) => Some(*address),
                Target::Domain(_, _) => None,
            },
            NamedOutbound::Vless(client) => client.server().parse::<SocketAddr>().ok(),
        };
        if endpoint != Some(spec.endpoint) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "locked endpoint changed or is not pinned to a numeric address",
            ));
        }
        Ok((name, outbound))
    }

    pub fn unverified_node<'a>(
        &self,
        node: &str,
        outbounds: &'a Outbounds,
    ) -> io::Result<(&'a str, u32)> {
        let guard = self
            .nodes
            .get(node)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let (name, _) = Self::endpoint_node(&guard.spec, outbounds)?;
        Ok((name, rpc_platform::strict::control_mark(guard.spec.mark)))
    }
}

pub type SharedEgressGuards = Arc<EgressGuards>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::NodeBindings;
    use crate::socks5_client::Socks5Client;

    #[test]
    fn cached_verification_never_authorizes_changed_deleted_or_expired_nodes() {
        let mut outbounds = Outbounds {
            named: Arc::new(HashMap::from([(
                "edge".into(),
                NamedOutbound::Socks5(Socks5Client::parse_link("socks5://127.0.0.1:1080").unwrap()),
            )])),
            node_ids: Arc::new(NodeBindings::compile(&[("fixed".into(), "edge".into())]).unwrap()),
            ..Default::default()
        };
        let guards = EgressGuards::compile(&[GuardSpec {
            node: "fixed".into(),
            endpoint: "127.0.0.1:1080".parse().unwrap(),
            expected_ips: vec!["203.0.113.1".parse().unwrap()],
            ttl: Duration::from_secs(60),
            mark: 0x6000,
            block_ipv6: true,
            verification_url: String::new(),
        }])
        .unwrap();
        assert!(guards.authorize("fixed", &outbounds, None).is_err());
        guards.firewall_state(true, true);
        assert_eq!(
            guards.status("fixed", &outbounds, Instant::now()),
            GuardStatus::Unknown
        );
        guards.record_verification("fixed", Some("203.0.113.1".parse().unwrap()), true);
        assert!(guards.authorize("fixed", &outbounds, None).is_ok());
        assert_eq!(
            guards.status(
                "fixed",
                &outbounds,
                Instant::now() + Duration::from_secs(61)
            ),
            GuardStatus::VerificationExpired
        );
        guards.record_verification("fixed", Some("203.0.113.2".parse().unwrap()), true);
        assert_eq!(
            guards.status("fixed", &outbounds, Instant::now()),
            GuardStatus::IpMismatch
        );
        guards.record_verification("fixed", Some("203.0.113.1".parse().unwrap()), false);
        assert!(guards.authorize("fixed", &outbounds, None).is_err());
        assert_eq!(guards.counters(), (2, 1, 1));
        Arc::make_mut(&mut outbounds.named).insert(
            "edge".into(),
            NamedOutbound::Socks5(Socks5Client::parse_link("socks5://127.0.0.1:1081").unwrap()),
        );
        assert_eq!(
            guards.status("fixed", &outbounds, Instant::now()),
            GuardStatus::EndpointMismatch
        );
        Arc::make_mut(&mut outbounds.named).remove("edge");
        assert_eq!(
            guards.status("fixed", &outbounds, Instant::now()),
            GuardStatus::NodeOffline
        );
    }
}
