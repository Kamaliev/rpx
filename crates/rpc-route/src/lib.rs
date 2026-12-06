//! Rule-based routing. First matching rule wins, as in Clash/Mihomo rule lists.
//!
//! Text format, one rule per line (`#` starts a comment):
//! `DOMAIN,host,ACTION` `DOMAIN-SUFFIX,suffix,ACTION` `DOMAIN-KEYWORD,word,ACTION`
//! `IP-CIDR,1.2.3.0/24,ACTION` `IP-CIDR6,fd00::/8,ACTION` `MATCH,ACTION`
//! `SRC-IP-CIDR,CIDR,ACTION` `DST-PORT,443,ACTION` `SRC-PORT,1000-2000,ACTION`
//! `NETWORK,tcp,ACTION` `DEVICE,mac,ACTION` `GEOIP,US,ACTION`
//! `GEOSITE,ads,ACTION` `ASN,13335,ACTION` `RULE-SET,set,ACTION`
//! ACTION is `DIRECT`, `REJECT` or the name of an outbound.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
mod sources;
pub use sources::{RuleReferences, Sources};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Direct,
    Reject,
    Outbound(String),
}

impl Action {
    fn parse(s: &str) -> Action {
        match s.trim().to_ascii_uppercase().as_str() {
            "DIRECT" => Action::Direct,
            "REJECT" => Action::Reject,
            _ => Action::Outbound(s.trim().to_string()),
        }
    }
}

/// Process-wide temporary device overrides (learning sessions). They live only in memory and carry their own
/// expiry, so they vanish on timeout and with the process; nothing needs cleaning up after a crash.
pub mod temporary {
    use super::Action;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    static COUNT: AtomicUsize = AtomicUsize::new(0);
    static TABLE: Mutex<Option<HashMap<String, (Action, Instant)>>> = Mutex::new(None);

    pub fn set(device: &str, action: Action, ttl: Duration) {
        let mut table = TABLE.lock().unwrap();
        let table = table.get_or_insert_with(HashMap::new);
        table.insert(device.to_ascii_lowercase(), (action, Instant::now() + ttl));
        COUNT.store(table.len(), Ordering::Release);
    }

    pub fn clear(device: &str) {
        if let Some(table) = TABLE.lock().unwrap().as_mut() {
            table.remove(&device.to_ascii_lowercase());
            COUNT.store(table.len(), Ordering::Release);
        }
    }

    /// Lock-free when no override exists, which is the normal case on the hot path.
    pub fn lookup(device: &str) -> Option<Action> {
        if COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut guard = TABLE.lock().unwrap();
        let table = guard.as_mut()?;
        let key = device.to_ascii_lowercase();
        let (action, expires) = table.get(&key)?;
        if *expires <= Instant::now() {
            table.remove(&key);
            COUNT.store(table.len(), Ordering::Release);
            return None;
        }
        Some(action.clone())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rules line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    addr: u128,
    mask: u128,
    v6: bool,
}

impl Cidr {
    fn parse(s: &str) -> Option<Cidr> {
        let (ip, len) = s.split_once('/')?;
        let ip: IpAddr = ip.parse().ok()?;
        let len: u32 = len.parse().ok()?;
        let (addr, bits, v6) = match ip {
            IpAddr::V4(a) => (u32::from(a) as u128, 32, false),
            IpAddr::V6(a) => (u128::from(a), 128, true),
        };
        if len > bits {
            return None;
        }
        let mask = if len == 0 {
            0
        } else {
            (u128::MAX << (bits - len)) & (u128::MAX >> (128 - bits))
        };
        Some(Cidr {
            addr: addr & mask,
            mask,
            v6,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let (a, v6) = match ip {
            IpAddr::V4(a) => (u32::from(a) as u128, false),
            IpAddr::V6(a) => (u128::from(a), true),
        };
        v6 == self.v6 && a & self.mask == self.addr
    }

    fn overlaps(self, other: Cidr) -> bool {
        self.v6 == other.v6
            && (self.addr & other.mask == other.addr || other.addr & self.mask == self.addr)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    fn parse(value: &str) -> Option<Self> {
        let (start, end) = match value.split_once('-') {
            Some((start, end)) => (start, end),
            None => (value, value),
        };
        let start = start.parse().ok()?;
        let end = end.parse().ok()?;
        (start <= end).then_some(Self { start, end })
    }

    fn contains(self, port: Option<u16>) -> bool {
        port.is_some_and(|port| self.start <= port && port <= self.end)
    }
}

#[derive(Clone, Debug, Default)]
pub struct RouteContext<'a> {
    pub domain: Option<&'a str>,
    pub destination_ip: Option<IpAddr>,
    pub source_ip: Option<IpAddr>,
    pub destination_port: Option<u16>,
    pub source_port: Option<u16>,
    pub network: Option<&'a str>,
    pub device: Option<&'a str>,
    pub geoip: &'a [String],
    pub geosite: &'a [String],
    pub asn: &'a [u32],
    pub rule_sets: &'a [String],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainStep {
    pub rule_index: usize,
    pub line: usize,
    pub kind: String,
    pub matched: bool,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteExplanation {
    pub action: Action,
    pub selected_rule: Option<usize>,
    pub steps: Vec<ExplainStep>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticKind {
    Shadowed,
    Unreachable,
    Duplicate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDiagnostic {
    pub kind: DiagnosticKind,
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSummary {
    pub index: usize,
    pub line: usize,
    pub kind: String,
    /// Matcher value as written in the rule text; empty for MATCH.
    pub payload: String,
    pub action: Action,
    /// Connections routed by this rule since the rule set was loaded.
    pub hits: u64,
}

/// Compiled rule set. Exact and suffix rules are hash lookups; keyword and CIDR rules are scanned linearly.
#[derive(Default)]
pub struct Router {
    actions: Vec<Action>,
    #[allow(dead_code)]
    raw: Vec<CompiledRule>,
    rule_lines: Vec<usize>,
    payloads: Vec<Box<str>>,
    hits: Vec<AtomicUsize>,
    policy_hits: AtomicUsize,
    diagnostics: Vec<RuleDiagnostic>,
    exact: HashMap<Box<str>, usize>,
    suffix: HashMap<Box<str>, usize>,
    keywords: Vec<(Box<str>, usize)>,
    cidrs: Vec<(Cidr, usize)>,
    source_cidrs: Vec<(Cidr, usize)>,
    destination_ports: Vec<(PortRange, usize)>,
    source_ports: Vec<(PortRange, usize)>,
    networks: HashMap<Box<str>, Vec<usize>>,
    devices: HashMap<Box<str>, Vec<usize>>,
    geoip: HashMap<Box<str>, Vec<usize>>,
    geosite: HashMap<Box<str>, Vec<usize>>,
    geosite_domains: HashMap<Box<str>, GeoSiteDomains>,
    asns: HashMap<u32, Vec<usize>>,
    rule_sets: HashMap<Box<str>, Vec<usize>>,
    fallback: Option<usize>,
    device_policies: HashMap<Box<str>, Action>,
}

#[derive(Clone, Debug, Default)]
struct GeoSiteDomains {
    exact: std::collections::HashSet<Box<str>>,
    suffix: std::collections::HashSet<Box<str>>,
    keywords: Vec<Box<str>>,
}

impl GeoSiteDomains {
    fn new(rules: &[sources::SourceRule]) -> Self {
        let mut domains = Self::default();
        for rule in rules {
            use sources::SourceRule;
            match rule {
                SourceRule::Domain(value) => {
                    domains.exact.insert(value.clone());
                }
                SourceRule::DomainSuffix(value) => {
                    domains.suffix.insert(value.clone());
                }
                SourceRule::DomainKeyword(value) => domains.keywords.push(value.clone()),
                SourceRule::Cidr(_) => {}
            }
        }
        domains
    }

    fn contains(&self, domain: &str) -> bool {
        let mut suffix = domain;
        loop {
            if self.suffix.contains(suffix) {
                return true;
            }
            let Some((_, rest)) = suffix.split_once('.') else {
                break;
            };
            suffix = rest;
        }
        self.exact.contains(domain) || self.keywords.iter().any(|key| domain.contains(&**key))
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
enum CompiledRule {
    Domain(Box<str>),
    DomainSuffix(Box<str>),
    DomainKeyword(Box<str>),
    IpCidr(Cidr),
    SourceIpCidr(Cidr),
    DestinationPort(PortRange),
    SourcePort(PortRange),
    Network(Box<str>),
    Device(Box<str>),
    GeoIp(Box<str>),
    GeoSite(Box<str>),
    Asn(u32),
    RuleSet(Box<str>),
    Match,
}

impl CompiledRule {
    fn name(&self) -> &'static str {
        match self {
            Self::Domain(_) => "DOMAIN",
            Self::DomainSuffix(_) => "DOMAIN-SUFFIX",
            Self::DomainKeyword(_) => "DOMAIN-KEYWORD",
            Self::IpCidr(_) => "IP-CIDR",
            Self::SourceIpCidr(_) => "SRC-IP-CIDR",
            Self::DestinationPort(_) => "DST-PORT",
            Self::SourcePort(_) => "SRC-PORT",
            Self::Network(_) => "NETWORK",
            Self::Device(_) => "DEVICE",
            Self::GeoIp(_) => "GEOIP",
            Self::GeoSite(_) => "GEOSITE",
            Self::Asn(_) => "ASN",
            Self::RuleSet(_) => "RULE-SET",
            Self::Match => "MATCH",
        }
    }

    fn shadows(&self, later: &CompiledRule) -> bool {
        match (self, later) {
            (Self::Domain(a), Self::Domain(b)) => a == b,
            (Self::DomainSuffix(a), Self::DomainSuffix(b)) => {
                a == b
                    || b.as_ref()
                        .strip_suffix(a.as_ref())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
            (Self::DomainSuffix(a), Self::Domain(b)) => {
                b == a
                    || b.as_ref()
                        .strip_suffix(a.as_ref())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
            (Self::DomainKeyword(a), Self::DomainKeyword(b)) => b.as_ref().contains(a.as_ref()),
            (Self::IpCidr(a), Self::IpCidr(b)) | (Self::SourceIpCidr(a), Self::SourceIpCidr(b)) => {
                a.overlaps(*b)
            }
            (Self::DestinationPort(a), Self::DestinationPort(b))
            | (Self::SourcePort(a), Self::SourcePort(b)) => a.start <= b.start && a.end >= b.end,
            (Self::Network(a), Self::Network(b))
            | (Self::Device(a), Self::Device(b))
            | (Self::GeoIp(a), Self::GeoIp(b))
            | (Self::GeoSite(a), Self::GeoSite(b))
            | (Self::RuleSet(a), Self::RuleSet(b)) => a == b,
            (Self::Asn(a), Self::Asn(b)) => a == b,
            (Self::Match, _) => true,
            _ => false,
        }
    }

    fn same_matcher(&self, other: &CompiledRule) -> bool {
        match (self, other) {
            (Self::Domain(a), Self::Domain(b))
            | (Self::DomainSuffix(a), Self::DomainSuffix(b))
            | (Self::DomainKeyword(a), Self::DomainKeyword(b))
            | (Self::Network(a), Self::Network(b))
            | (Self::Device(a), Self::Device(b))
            | (Self::GeoIp(a), Self::GeoIp(b))
            | (Self::GeoSite(a), Self::GeoSite(b))
            | (Self::RuleSet(a), Self::RuleSet(b)) => a == b,
            (Self::IpCidr(a), Self::IpCidr(b)) | (Self::SourceIpCidr(a), Self::SourceIpCidr(b)) => {
                a == b
            }
            (Self::DestinationPort(a), Self::DestinationPort(b))
            | (Self::SourcePort(a), Self::SourcePort(b)) => a == b,
            (Self::Asn(a), Self::Asn(b)) => a == b,
            (Self::Match, Self::Match) => true,
            _ => false,
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
impl CompiledRule {
    fn matches(&self, context: &RouteContext<'_>) -> bool {
        match self {
            Self::Domain(value) => normalized_domain(context.domain).as_deref() == Some(&**value),
            Self::DomainSuffix(value) => normalized_domain(context.domain).is_some_and(|domain| {
                domain == **value
                    || domain
                        .strip_suffix(&**value)
                        .is_some_and(|rest| rest.ends_with('.'))
            }),
            Self::DomainKeyword(value) => {
                normalized_domain(context.domain).is_some_and(|domain| domain.contains(&**value))
            }
            Self::IpCidr(cidr) => context.destination_ip.is_some_and(|ip| cidr.contains(ip)),
            Self::SourceIpCidr(cidr) => context.source_ip.is_some_and(|ip| cidr.contains(ip)),
            Self::DestinationPort(range) => range.contains(context.destination_port),
            Self::SourcePort(range) => range.contains(context.source_port),
            Self::Network(value) => context
                .network
                .is_some_and(|network| network.eq_ignore_ascii_case(value)),
            Self::Device(value) => context
                .device
                .is_some_and(|device| device.eq_ignore_ascii_case(value)),
            Self::GeoIp(value) => context
                .geoip
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case(value)),
            Self::GeoSite(value) => context
                .geosite
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case(value)),
            Self::Asn(value) => context.asn.contains(value),
            Self::RuleSet(value) => context
                .rule_sets
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case(value)),
            Self::Match => true,
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn normalized_domain(domain: Option<&str>) -> Option<String> {
    domain.map(|domain| domain.trim_end_matches('.').to_ascii_lowercase())
}

impl Router {
    pub fn parse(text: &str) -> Result<Router, ParseError> {
        Self::parse_with_sources(text, &Sources::default())
    }

    pub fn set_device_policies(
        &mut self,
        policies: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), String> {
        for (device, action) in policies {
            let action = Action::parse(&action);
            if self
                .device_policies
                .insert(device.to_ascii_lowercase().into(), action)
                .is_some()
            {
                return Err(format!("device-policy {device:?} defined twice"));
            }
        }
        Ok(())
    }

    pub fn parse_with_sources(text: &str, sources: &Sources) -> Result<Router, ParseError> {
        let mut r = Router::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let err = |msg: &str| ParseError {
                line: i + 1,
                msg: msg.to_string(),
            };
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            let kind = parts[0].to_ascii_uppercase();
            let idx = r.actions.len();
            let (value, action) = match (kind.as_str(), parts.len()) {
                ("MATCH", 2) => ("", parts[1]),
                ("MATCH", _) => return Err(err("MATCH takes one argument: the action")),
                (_, 3) => (parts[1], parts[2]),
                _ => return Err(err("expected TYPE,VALUE,ACTION")),
            };
            if action.is_empty() || (kind != "MATCH" && value.is_empty()) {
                return Err(err("empty value or action"));
            }
            let lower = value.trim_matches('.').to_ascii_lowercase();
            let compiled = match kind.as_str() {
                "DOMAIN" => {
                    r.exact.entry(lower.into()).or_insert(idx);
                    CompiledRule::Domain(value.trim_matches('.').to_ascii_lowercase().into())
                }
                "DOMAIN-SUFFIX" => {
                    r.suffix.entry(lower.clone().into()).or_insert(idx);
                    CompiledRule::DomainSuffix(lower.into())
                }
                "DOMAIN-KEYWORD" => {
                    r.keywords.push((lower.clone().into(), idx));
                    CompiledRule::DomainKeyword(lower.into())
                }
                "IP-CIDR" | "IP-CIDR6" => {
                    let cidr = Cidr::parse(value).ok_or_else(|| err("bad CIDR"))?;
                    r.cidrs.push((cidr, idx));
                    CompiledRule::IpCidr(cidr)
                }
                "SRC-IP-CIDR" | "SRC-IP-CIDR6" => {
                    let cidr = Cidr::parse(value).ok_or_else(|| err("bad source CIDR"))?;
                    r.source_cidrs.push((cidr, idx));
                    CompiledRule::SourceIpCidr(cidr)
                }
                "DST-PORT" | "PORT" => {
                    let range =
                        PortRange::parse(value).ok_or_else(|| err("bad destination port"))?;
                    r.destination_ports.push((range, idx));
                    CompiledRule::DestinationPort(range)
                }
                "SRC-PORT" => {
                    let range = PortRange::parse(value).ok_or_else(|| err("bad source port"))?;
                    r.source_ports.push((range, idx));
                    CompiledRule::SourcePort(range)
                }
                "NETWORK" => {
                    Self::insert_index(&mut r.networks, &lower, idx);
                    CompiledRule::Network(lower.into())
                }
                "DEVICE" => {
                    Self::insert_index(&mut r.devices, &lower, idx);
                    CompiledRule::Device(lower.into())
                }
                "GEOIP" => {
                    Self::insert_index(&mut r.geoip, &lower, idx);
                    for value in sources.geoip.get(&lower).into_iter().flatten() {
                        let cidr = Cidr::parse(value)
                            .ok_or_else(|| err(&format!("bad CIDR in GEOIP {value:?}")))?;
                        r.cidrs.push((cidr, idx));
                    }
                    CompiledRule::GeoIp(lower.into())
                }
                "GEOSITE" => {
                    Self::insert_index(&mut r.geosite, &lower, idx);
                    let rules = sources.geosite.get(&lower).map_or(&[][..], Vec::as_slice);
                    r.geosite_domains
                        .entry(lower.as_str().into())
                        .or_insert_with(|| GeoSiteDomains::new(rules));
                    Self::expand_source_rules(&mut r, rules.iter(), idx, &err)?;
                    CompiledRule::GeoSite(lower.into())
                }
                "ASN" => {
                    let upper = value.to_ascii_uppercase();
                    let asn = upper
                        .strip_prefix("AS")
                        .unwrap_or(value)
                        .parse()
                        .map_err(|_| err("bad ASN"))?;
                    r.asns.entry(asn).or_default().push(idx);
                    for value in sources.geoip.get(&format!("as{asn}")).into_iter().flatten() {
                        let cidr = Cidr::parse(value)
                            .ok_or_else(|| err(&format!("bad CIDR in ASN {value:?}")))?;
                        r.cidrs.push((cidr, idx));
                    }
                    CompiledRule::Asn(asn)
                }
                "RULE-SET" => {
                    Self::insert_index(&mut r.rule_sets, &lower, idx);
                    Self::expand_source_rules(
                        &mut r,
                        sources.rule_sets.get(&lower).into_iter().flatten(),
                        idx,
                        &err,
                    )?;
                    CompiledRule::RuleSet(lower.into())
                }
                "MATCH" => {
                    r.fallback.get_or_insert(idx);
                    CompiledRule::Match
                }
                _ => return Err(err("unknown rule type")),
            };
            r.raw.push(compiled);
            r.rule_lines.push(i + 1);
            r.payloads.push(value.into());
            r.hits.push(AtomicUsize::new(0));
            r.actions.push(Action::parse(action));
        }
        r.analyze_conflicts();
        Ok(r)
    }

    fn expand_source_rules<'a>(
        router: &mut Router,
        rules: impl Iterator<Item = &'a sources::SourceRule>,
        index: usize,
        err: &impl Fn(&str) -> ParseError,
    ) -> Result<(), ParseError> {
        for rule in rules {
            match rule {
                sources::SourceRule::Domain(value) => {
                    router.exact.entry(value.clone()).or_insert(index);
                }
                sources::SourceRule::DomainSuffix(value) => {
                    router.suffix.entry(value.clone()).or_insert(index);
                }
                sources::SourceRule::DomainKeyword(value) => {
                    router.keywords.push((value.clone(), index));
                }
                sources::SourceRule::Cidr(value) => {
                    let cidr = Cidr::parse(value)
                        .ok_or_else(|| err(&format!("bad provider CIDR {value:?}")))?;
                    router.cidrs.push((cidr, index));
                }
            }
        }
        Ok(())
    }

    /// Router that sends everything to one action.
    pub fn all(a: Action) -> Router {
        Router {
            actions: vec![a],
            raw: vec![CompiledRule::Match],
            rule_lines: vec![1],
            payloads: vec!["".into()],
            hits: vec![AtomicUsize::new(0)],
            fallback: Some(0),
            ..Default::default()
        }
    }

    /// Names of all outbounds the rules refer to (excluding DIRECT and REJECT).
    pub fn outbound_names(&self) -> impl Iterator<Item = &str> {
        self.actions
            .iter()
            .chain(self.device_policies.values())
            .filter_map(|a| match a {
                Action::Outbound(n) => Some(n.as_str()),
                _ => None,
            })
    }

    pub fn len(&self) -> usize {
        self.actions.len()
    }

    pub fn diagnostics(&self) -> &[RuleDiagnostic] {
        &self.diagnostics
    }

    pub fn summaries(&self) -> Vec<RuleSummary> {
        (0..self.raw.len())
            .filter_map(|index| self.summary(index))
            .collect()
    }

    pub fn summary(&self, index: usize) -> Option<RuleSummary> {
        let kind = self.raw.get(index)?.name().to_string();
        Some(RuleSummary {
            index,
            line: self.rule_lines[index],
            kind,
            payload: self
                .payloads
                .get(index)
                .map_or_else(String::new, |p| p.to_string()),
            action: self.actions[index].clone(),
            hits: self
                .hits
                .get(index)
                .map_or(0, |h| h.load(Ordering::Relaxed) as u64),
        })
    }

    /// Connections routed by a device policy or temporary override instead of a rule.
    pub fn policy_hits(&self) -> u64 {
        self.policy_hits.load(Ordering::Relaxed) as u64
    }

    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    fn pick(&self, best: Option<usize>) -> Action {
        best.or(self.fallback)
            .map_or(Action::Direct, |i| self.actions[i].clone())
    }

    pub fn route_domain(&self, name: &str) -> Action {
        self.domain_rule(name)
            .unwrap_or_else(|| self.default_action())
            .clone()
    }

    pub fn domain_rule(&self, name: &str) -> Option<&Action> {
        self.domain_match(name).map(|i| &self.actions[i])
    }

    pub fn default_action(&self) -> &Action {
        self.fallback.map_or(&Action::Direct, |i| &self.actions[i])
    }

    fn domain_match(&self, name: &str) -> Option<usize> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut best: Option<usize> = None;
        let mut take = |i: usize| best = Some(best.map_or(i, |b| b.min(i)));
        if let Some(&i) = self.exact.get(name.as_str()) {
            take(i);
        }
        let mut rest = name.as_str();
        loop {
            if let Some(&i) = self.suffix.get(rest) {
                take(i);
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => break,
            }
        }
        for (k, i) in &self.keywords {
            if name.contains(&**k) {
                take(*i);
            }
        }
        best
    }

    /// Domains named by compiled DOMAIN / DOMAIN-SUFFIX rules (including GeoSite and rule providers) that are
    /// `site` or below it. Used by discovery; keyword and CIDR rules carry no concrete host name.
    pub fn domains_under(&self, site: &str, limit: usize) -> Vec<String> {
        let site = site.trim_matches('.').to_ascii_lowercase();
        let below = format!(".{site}");
        let mut found: Vec<String> = self
            .exact
            .keys()
            .chain(self.suffix.keys())
            .filter(|name| name.as_ref() == site || name.ends_with(&below))
            .map(|name| name.to_string())
            .collect();
        found.sort();
        found.dedup();
        found.truncate(limit);
        found
    }

    /// Category membership before rule precedence, including category rules shadowed by earlier rules.
    pub fn geosite_contains(&self, category: &str, domain: &str) -> bool {
        self.geosite_domains
            .get(category)
            .is_some_and(|domains| domains.contains(domain))
    }

    pub fn route_ip(&self, ip: IpAddr) -> Action {
        self.pick(self.ip_match(ip))
    }

    /// Routes a new connection and counts the hit for the rule (or policy) that decided it.
    pub fn route(&self, context: &RouteContext<'_>) -> Action {
        let (action, rule) = self.classify(context);
        match rule {
            Some(index) => {
                if let Some(hits) = self.hits.get(index) {
                    hits.fetch_add(1, Ordering::Relaxed);
                }
            }
            None if self.device_policy(context).is_some() => {
                self.policy_hits.fetch_add(1, Ordering::Relaxed);
            }
            None => {}
        }
        action
    }

    /// Like [`Router::route`] but without counting, and also returns the deciding rule index.
    /// `None` means a device policy or temporary override decided, or no rule matched.
    pub fn classify(&self, context: &RouteContext<'_>) -> (Action, Option<usize>) {
        if let Some(action) = self.device_policy(context) {
            return (action, None);
        }
        let best = self.compiled_match(context).or(self.fallback);
        (self.pick(best), best)
    }

    fn device_policy(&self, context: &RouteContext<'_>) -> Option<Action> {
        context.device.and_then(|device| {
            temporary::lookup(device).or_else(|| {
                self.device_policies
                    .get(&*device.to_ascii_lowercase())
                    .cloned()
            })
        })
    }

    pub fn route_explain(&self, context: &RouteContext<'_>) -> RouteExplanation {
        if let Some(action) = context.device.and_then(|device| {
            temporary::lookup(device).or_else(|| {
                self.device_policies
                    .get(&*device.to_ascii_lowercase())
                    .cloned()
            })
        }) {
            return RouteExplanation {
                action,
                selected_rule: None,
                steps: vec![ExplainStep {
                    rule_index: 0,
                    line: 0,
                    kind: "DEVICE-POLICY".into(),
                    matched: true,
                    selected: true,
                }],
            };
        }
        let selected_rule = self
            .raw
            .iter()
            .position(|rule| rule.matches(context))
            .or(self.fallback);
        let selected = selected_rule;
        let mut steps = Vec::with_capacity(selected.map_or(self.raw.len(), |index| index + 1));
        for (index, rule) in self.raw.iter().enumerate() {
            let matched = rule.matches(context);
            steps.push(ExplainStep {
                rule_index: index,
                line: self.rule_lines[index],
                kind: rule.name().to_string(),
                matched,
                selected: Some(index) == selected,
            });
            if matched {
                break;
            }
        }
        RouteExplanation {
            action: selected_rule
                .map_or_else(|| Action::Direct, |index| self.actions[index].clone()),
            selected_rule,
            steps,
        }
    }

    fn analyze_conflicts(&mut self) {
        let mut after_match = false;
        for index in 0..self.raw.len() {
            let line = self.rule_lines[index];
            if after_match {
                self.diagnostics.push(RuleDiagnostic {
                    kind: DiagnosticKind::Unreachable,
                    line,
                    message: format!("line {line} is unreachable after MATCH"),
                });
                continue;
            }
            if matches!(self.raw[index], CompiledRule::Match) {
                after_match = true;
            }
            for previous in 0..index {
                let duplicate = self.raw[previous].same_matcher(&self.raw[index]);
                if duplicate
                    || (self.actions[index] != self.actions[previous]
                        && self.raw[previous].shadows(&self.raw[index]))
                {
                    self.diagnostics.push(RuleDiagnostic {
                        kind: if duplicate {
                            DiagnosticKind::Duplicate
                        } else {
                            DiagnosticKind::Shadowed
                        },
                        line,
                        message: format!(
                            "line {line} {} is shadowed by line {}",
                            self.raw[index].name(),
                            self.rule_lines[previous]
                        ),
                    });
                    break;
                }
            }
        }
    }

    fn compiled_match(&self, context: &RouteContext<'_>) -> Option<usize> {
        let mut best = context.domain.and_then(|domain| self.domain_match(domain));
        Self::take_best(
            &mut best,
            context.destination_ip.and_then(|ip| self.ip_match(ip)),
        );
        Self::take_best(
            &mut best,
            context.source_ip.and_then(|ip| {
                self.source_cidrs
                    .iter()
                    .filter(|(cidr, _)| cidr.contains(ip))
                    .map(|(_, index)| *index)
                    .min()
            }),
        );
        Self::take_best(
            &mut best,
            self.destination_ports
                .iter()
                .filter(|(range, _)| range.contains(context.destination_port))
                .map(|(_, index)| *index)
                .min(),
        );
        Self::take_best(
            &mut best,
            self.source_ports
                .iter()
                .filter(|(range, _)| range.contains(context.source_port))
                .map(|(_, index)| *index)
                .min(),
        );
        if let Some(value) = context.network {
            Self::take_best(&mut best, Self::indexed_min(&self.networks, value));
        }
        if let Some(value) = context.device {
            Self::take_best(&mut best, Self::indexed_min(&self.devices, value));
        }
        for tag in context.geoip {
            Self::take_best(&mut best, Self::indexed_min(&self.geoip, tag));
        }
        for tag in context.geosite {
            Self::take_best(&mut best, Self::indexed_min(&self.geosite, tag));
        }
        for asn in context.asn {
            Self::take_best(
                &mut best,
                self.asns
                    .get(asn)
                    .and_then(|values| values.iter().min().copied()),
            );
        }
        for set in context.rule_sets {
            Self::take_best(&mut best, Self::indexed_min(&self.rule_sets, set));
        }
        best
    }

    fn ip_match(&self, ip: IpAddr) -> Option<usize> {
        self.cidrs
            .iter()
            .filter(|(c, _)| c.contains(ip))
            .map(|(_, i)| *i)
            .min()
    }

    fn insert_index(index: &mut HashMap<Box<str>, Vec<usize>>, value: &str, rule: usize) {
        index.entry(value.into()).or_default().push(rule);
    }

    fn indexed_min(index: &HashMap<Box<str>, Vec<usize>>, value: &str) -> Option<usize> {
        index
            .get(value.to_ascii_lowercase().as_str())
            .and_then(|values| values.iter().min().copied())
    }

    fn take_best(best: &mut Option<usize>, candidate: Option<usize>) {
        if let Some(candidate) = candidate {
            *best = Some(best.map_or(candidate, |best| best.min(candidate)));
        }
    }

    pub fn has_domain_rules(&self) -> bool {
        !(self.exact.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_empty()
            && self.geosite.is_empty())
    }

    /// Matches the intercepted IP and the domain found in the application data.
    pub fn route_ip_with_domain(&self, ip: IpAddr, domain: &str) -> Action {
        self.route(&RouteContext {
            domain: Some(domain),
            destination_ip: Some(ip),
            ..RouteContext::default()
        })
    }
}

/// Swappable router: connections take a snapshot when they start, so a reload never affects running ones.
#[derive(Clone)]
pub struct Live(Arc<RwLock<LiveState>>);

struct LiveState {
    current: Arc<Router>,
    history: std::collections::VecDeque<Arc<Router>>,
    capacity: usize,
    devices: HashMap<IpAddr, String>,
}

impl Live {
    pub fn new(r: Router) -> Live {
        Live::with_history(r, 8)
    }

    pub fn with_history(r: Router, capacity: usize) -> Live {
        Live(Arc::new(RwLock::new(LiveState {
            current: Arc::new(r),
            history: std::collections::VecDeque::new(),
            capacity,
            devices: HashMap::new(),
        })))
    }

    pub fn get(&self) -> Arc<Router> {
        self.0.read().unwrap().current.clone()
    }

    pub fn set(&self, r: Router) {
        let mut state = self.0.write().unwrap();
        if state.capacity != 0 {
            let previous = state.current.clone();
            state.history.push_back(previous);
            while state.history.len() > state.capacity {
                state.history.pop_front();
            }
        }
        state.current = Arc::new(r);
    }

    pub fn rollback(&self) -> Option<Arc<Router>> {
        let mut state = self.0.write().unwrap();
        let previous = state.history.pop_back()?;
        state.current = previous.clone();
        Some(previous)
    }

    pub fn rollback_count(&self) -> usize {
        self.0.read().unwrap().history.len()
    }

    pub fn update_devices(&self, devices: HashMap<IpAddr, String>) {
        let mut table = self.0.write().unwrap();
        table.devices = devices
            .into_iter()
            .map(|(ip, mac)| (ip.to_canonical(), mac.to_ascii_lowercase()))
            .collect();
    }

    pub fn device(&self, ip: IpAddr) -> String {
        self.0
            .read()
            .unwrap()
            .devices
            .get(&ip.to_canonical())
            .cloned()
            .unwrap_or_else(|| ip.to_canonical().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_counts_hits_per_rule_while_classify_does_not() {
        let mut router = Router::parse(
            "DOMAIN-SUFFIX,video.test,proxy\nIP-CIDR,10.0.0.0/8,DIRECT\nMATCH,DIRECT",
        )
        .unwrap();
        router
            .set_device_policies([("tv".to_owned(), "REJECT".to_owned())])
            .unwrap();
        let video = RouteContext {
            domain: Some("cdn.video.test"),
            ..RouteContext::default()
        };
        let other = RouteContext {
            domain: Some("other.test"),
            ..RouteContext::default()
        };
        let tv = RouteContext {
            device: Some("tv"),
            ..RouteContext::default()
        };
        router.route(&video);
        router.route(&video);
        router.route(&other);
        router.route(&tv);
        assert_eq!(
            router.classify(&video),
            (Action::Outbound("proxy".into()), Some(0))
        );
        assert_eq!(router.classify(&tv), (Action::Reject, None));
        let summaries = router.summaries();
        assert_eq!(
            summaries.iter().map(|rule| rule.hits).collect::<Vec<_>>(),
            [2, 0, 1]
        );
        assert_eq!(summaries[0].payload, "video.test");
        assert_eq!(summaries[2].payload, "");
        assert_eq!(router.policy_hits(), 1);
    }

    #[test]
    fn explain_returns_matching_rule_chain_and_selected_action() {
        let router = Router::parse(
            "DOMAIN,one.test,REJECT\n\
             IP-CIDR,203.0.113.0/24,proxy\n\
             DST-PORT,443,DIRECT\n\
             MATCH,DIRECT",
        )
        .unwrap();
        let explanation = router.route_explain(&RouteContext {
            destination_ip: Some("203.0.113.8".parse().unwrap()),
            destination_port: Some(443),
            ..RouteContext::default()
        });
        assert_eq!(explanation.selected_rule, Some(1));
        assert_eq!(explanation.action, Action::Outbound("proxy".into()));
        assert_eq!(explanation.steps.len(), 2);
        assert!(!explanation.steps[0].matched);
        assert!(explanation.steps[1].matched);
        assert!(explanation.steps[1].selected);
    }

    #[test]
    fn reports_shadowed_duplicate_and_unreachable_rules() {
        let router = Router::parse(
            "DOMAIN-SUFFIX,example.com,proxy\n\
             DOMAIN,api.example.com,REJECT\n\
             IP-CIDR,10.0.0.0/8,DIRECT\n\
             IP-CIDR,10.1.0.0/16,REJECT\n\
             MATCH,DIRECT\n\
             DST-PORT,443,proxy",
        )
        .unwrap();
        let kinds: Vec<_> = router.diagnostics().iter().map(|item| item.kind).collect();
        assert!(kinds.contains(&DiagnosticKind::Shadowed));
        assert!(kinds.contains(&DiagnosticKind::Unreachable));
        let duplicate = Router::parse("DST-PORT,443,proxy\nDST-PORT,443,REJECT").unwrap();
        assert_eq!(duplicate.diagnostics()[0].kind, DiagnosticKind::Duplicate);
    }

    #[test]
    fn imported_categories_expand_into_used_rule_indexes() {
        let mut sources = Sources::default();
        sources.geoip.insert(
            "ru".into(),
            vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        );
        sources.geosite.insert(
            "ads".into(),
            vec![
                sources::SourceRule::DomainSuffix("ads.example".into()),
                sources::SourceRule::DomainKeyword("tracker".into()),
            ],
        );
        sources.geosite.insert(
            "video".into(),
            vec![sources::SourceRule::DomainSuffix("ads.example".into())],
        );
        sources.rule_sets.insert(
            "corp".into(),
            vec![
                sources::SourceRule::Domain("mail.corp".into()),
                sources::SourceRule::Cidr("10.20.0.0/16".into()),
            ],
        );
        let router = Router::parse_with_sources(
            "GEOIP,ru,proxy\nGEOSITE,ads,REJECT\nGEOSITE,video,DIRECT\nRULE-SET,corp,DIRECT\nMATCH,DIRECT",
            &sources,
        )
        .unwrap();
        assert_eq!(
            router.route_ip("203.0.113.7".parse().unwrap()),
            Action::Outbound("proxy".into())
        );
        assert_eq!(router.route_domain("video.ads.example"), Action::Reject);
        assert_eq!(router.route_domain("my-tracker.test"), Action::Reject);
        assert!(router.geosite_contains("ads", "video.ads.example"));
        assert!(router.geosite_contains("video", "video.ads.example"));
        assert!(router.geosite_contains("ads", "my-tracker.test"));
        assert!(!router.geosite_contains("video", "my-tracker.test"));
        assert!(!router.geosite_contains("ads", "fakeads.example"));
        assert_eq!(router.route_domain("mail.corp"), Action::Direct);
        assert_eq!(
            router.route_ip("10.20.3.4".parse().unwrap()),
            Action::Direct
        );
    }

    #[test]
    fn compiled_indexes_equal_naive_first_match_for_all_rule_types() {
        let router = Router::parse(
            "DOMAIN,exact.test,proxy\n\
             DOMAIN-SUFFIX,blocked.test,REJECT\n\
             DOMAIN-KEYWORD,video,DIRECT\n\
             IP-CIDR,203.0.113.0/24,proxy\n\
             SRC-IP-CIDR,10.0.0.0/8,DIRECT\n\
             DST-PORT,443,proxy\n\
             SRC-PORT,50000-50010,REJECT\n\
             NETWORK,udp,REJECT\n\
             DEVICE,phone,DIRECT\n\
             GEOIP,US,proxy\n\
             GEOSITE,ads,REJECT\n\
             ASN,13335,DIRECT\n\
             RULE-SET,corp,proxy\n\
             MATCH,DIRECT",
        )
        .unwrap();
        let domains = [
            None,
            Some("exact.test"),
            Some("x.blocked.test"),
            Some("video.test"),
        ];
        let destination_ips = [
            None,
            Some("203.0.113.4".parse().unwrap()),
            Some("198.51.100.4".parse().unwrap()),
        ];
        let geo = vec!["US".to_string()];
        let site = vec!["ads".to_string()];
        let sets = vec!["corp".to_string()];
        let asns = vec![13335];
        for (domain, destination_ip, port, network, device) in
            domains.into_iter().flat_map(|domain| {
                destination_ips.into_iter().flat_map(move |ip| {
                    [80, 443].into_iter().flat_map(move |port| {
                        ["tcp", "udp"].into_iter().flat_map(move |network| {
                            ["phone", "laptop"]
                                .into_iter()
                                .map(move |device| (domain, ip, port, network, device))
                        })
                    })
                })
            })
        {
            let context = RouteContext {
                domain,
                destination_ip,
                source_ip: Some("10.1.2.3".parse().unwrap()),
                destination_port: Some(port),
                source_port: Some(50005),
                network: Some(network),
                device: Some(device),
                geoip: &geo,
                geosite: &site,
                asn: &asns,
                rule_sets: &sets,
            };
            let naive = router
                .raw
                .iter()
                .position(|rule| rule.matches(&context))
                .map_or(Action::Direct, |index| router.actions[index].clone());
            assert_eq!(router.route(&context), naive, "{context:?}");
        }
    }

    #[test]
    fn supports_extended_matchers_and_rejects_invalid_values() {
        let router = Router::parse(
            "SRC-PORT,1000-2000,DIRECT\n\
             DST-PORT,53,proxy\n\
             NETWORK,udp,REJECT\n\
             DEVICE,phone,DIRECT\n\
             GEOIP,US,proxy\n\
             GEOSITE,ads,REJECT\n\
             ASN,AS13335,DIRECT\n\
             RULE-SET,corporate,proxy\n\
             MATCH,DIRECT",
        )
        .unwrap();
        assert_eq!(
            router.route(&RouteContext {
                destination_port: Some(53),
                ..RouteContext::default()
            }),
            Action::Outbound("proxy".into())
        );
        for invalid in [
            "DST-PORT,70000,DIRECT",
            "SRC-PORT,20-10,DIRECT",
            "ASN,nope,DIRECT",
            "AND,DOMAIN,x,DIRECT",
        ] {
            assert!(Router::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn sniffed_domain_and_intercepted_ip_follow_rule_order() {
        let ip = "192.0.2.1".parse().unwrap();
        let domain_first =
            Router::parse("DOMAIN,blocked.test,REJECT\nIP-CIDR,192.0.2.1/32,DIRECT\nMATCH,REJECT")
                .unwrap();
        assert_eq!(
            domain_first.route_ip_with_domain(ip, "blocked.test"),
            Action::Reject
        );
        assert_eq!(
            domain_first.route_ip_with_domain(ip, "unrelated.test"),
            Action::Direct
        );
        let ip_first =
            Router::parse("IP-CIDR,192.0.2.1/32,DIRECT\nDOMAIN,blocked.test,REJECT\nMATCH,REJECT")
                .unwrap();
        assert_eq!(
            ip_first.route_ip_with_domain(ip, "blocked.test"),
            Action::Direct
        );
        assert!(ip_first.has_domain_rules());
        assert!(!Router::all(Action::Direct).has_domain_rules());
    }

    const RULES: &str = "
        # comment
        DOMAIN-SUFFIX,ads.example.com,REJECT
        DOMAIN,www.example.com,proxy
        DOMAIN-SUFFIX,example.com,DIRECT   # trailing
        DOMAIN-KEYWORD,tracker,REJECT
        IP-CIDR,10.0.0.0/8,DIRECT
        IP-CIDR,0.0.0.0/0,proxy
        IP-CIDR6,fd00::/8,DIRECT
        MATCH,proxy
    ";

    fn p(n: &str) -> Action {
        Action::Outbound(n.into())
    }

    #[test]
    fn first_match_wins_across_rule_kinds() {
        let r = Router::parse(RULES).unwrap();
        assert_eq!(r.route_domain("x.ads.example.com"), Action::Reject);
        assert_eq!(r.route_domain("www.example.com"), p("proxy"));
        assert_eq!(r.route_domain("WWW.Example.COM."), p("proxy"));
        assert_eq!(r.route_domain("api.example.com"), Action::Direct);
        assert_eq!(r.route_domain("badexample.com"), p("proxy"));
        assert_eq!(r.route_domain("my-tracker.net"), Action::Reject);
        assert_eq!(r.route_domain("other.org"), p("proxy"));
    }

    #[test]
    fn cidr_matching_respects_order_and_family() {
        let r = Router::parse(RULES).unwrap();
        assert_eq!(r.route_ip("10.1.2.3".parse().unwrap()), Action::Direct);
        assert_eq!(r.route_ip("8.8.8.8".parse().unwrap()), p("proxy"));
        assert_eq!(r.route_ip("fd12::1".parse().unwrap()), Action::Direct);
        assert_eq!(r.route_ip("2001:db8::1".parse().unwrap()), p("proxy"));
    }

    #[test]
    fn no_match_and_no_fallback_is_direct() {
        let r = Router::parse("DOMAIN,a.b,REJECT").unwrap();
        assert_eq!(r.route_domain("c.d"), Action::Direct);
    }

    #[test]
    fn reports_line_numbers() {
        for (text, line) in [
            ("MATCH,DIRECT\nFOO,x,DIRECT", 2),
            ("IP-CIDR,1.2.3.4/33,DIRECT", 1),
            ("DOMAIN,a", 1),
            ("MATCH", 1),
        ] {
            assert_eq!(Router::parse(text).err().unwrap().line, line, "{text}");
        }
    }

    #[test]
    fn live_swap_keeps_old_snapshots() {
        let live = Live::new(Router::all(Action::Reject));
        let old = live.get();
        live.set(Router::all(Action::Direct));
        assert_eq!(old.route_domain("a.b"), Action::Reject);
        assert_eq!(live.get().route_domain("a.b"), Action::Direct);
    }

    #[test]
    fn rollback_restores_bounded_router_versions() {
        let live = Live::with_history(Router::all(Action::Direct), 2);
        live.set(Router::all(Action::Reject));
        live.set(Router::all(Action::Outbound("one".into())));
        live.set(Router::all(Action::Outbound("two".into())));
        assert_eq!(live.rollback_count(), 2);
        assert_eq!(
            live.rollback().unwrap().route_domain("x"),
            Action::Outbound("one".into())
        );
        assert_eq!(live.rollback().unwrap().route_domain("x"), Action::Reject);
        assert!(live.rollback().is_none());
    }

    #[test]
    fn domains_under_lists_exact_and_suffix_rules_of_a_site() {
        let router = Router::parse(
            "DOMAIN,api.video.io,p\nDOMAIN-SUFFIX,cdn.video.io,p\nDOMAIN-SUFFIX,evilvideo.io,p\nDOMAIN-KEYWORD,video,p",
        )
        .unwrap();
        assert_eq!(
            router.domains_under("video.io", 10),
            ["api.video.io", "cdn.video.io"]
        );
        assert_eq!(router.domains_under("video.io", 1).len(), 1);
    }

    #[test]
    fn temporary_override_beats_device_policy_and_expires() {
        let router = Router::parse("MATCH,DIRECT").unwrap();
        let context = RouteContext {
            device: Some("tmp:dev:01"),
            ..RouteContext::default()
        };
        assert_eq!(router.route(&context), Action::Direct);
        temporary::set(
            "TMP:dev:01",
            Action::Outbound("p".into()),
            std::time::Duration::from_secs(60),
        );
        assert_eq!(router.route(&context), Action::Outbound("p".into()));
        temporary::clear("tmp:dev:01");
        assert_eq!(router.route(&context), Action::Direct);
        temporary::set("tmp:dev:01", Action::Reject, std::time::Duration::ZERO);
        assert_eq!(
            router.route(&context),
            Action::Direct,
            "expired entry is ignored"
        );
    }

    #[test]
    fn device_override_precedes_rules_and_device_rule_uses_identity() {
        let mut router = Router::parse("DEVICE,aa:bb:cc:dd:ee:ff,REJECT\nMATCH,DIRECT").unwrap();
        assert_eq!(
            router.route(&RouteContext {
                device: Some("AA:BB:CC:DD:EE:FF"),
                ..RouteContext::default()
            }),
            Action::Reject
        );
        router
            .set_device_policies([("aa:bb:cc:dd:ee:ff".into(), "proxy".into())])
            .unwrap();
        assert_eq!(
            router.route(&RouteContext {
                device: Some("AA:BB:CC:DD:EE:FF"),
                ..RouteContext::default()
            }),
            Action::Outbound("proxy".into())
        );
    }

    #[test]
    fn live_device_lookup_falls_back_to_ip() {
        let live = Live::new(Router::all(Action::Direct));
        live.update_devices(HashMap::from([(
            "192.0.2.4".parse().unwrap(),
            "AA:BB:CC:DD:EE:FF".into(),
        )]));
        assert_eq!(
            live.device("192.0.2.4".parse().unwrap()),
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(live.device("192.0.2.5".parse().unwrap()), "192.0.2.5");
    }
}
