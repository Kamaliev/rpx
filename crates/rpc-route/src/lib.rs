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
use std::sync::{Arc, OnceLock, RwLock};
mod conditions;
mod context;
use conditions::{Condition, Operator, RuleSpec};
pub use conditions::{ConditionStatus, ExplainCondition};
mod sources;
pub use sources::{RuleReferences, Sources};
mod egress;
mod index;
#[cfg(test)]
mod policy_tests;
pub mod telemetry;
pub use egress::{EgressRule, MatchExpression, PolicyRule};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Direct,
    Reject,
    Drop,
    Outbound(Arc<str>),
    Strict(String),
}

impl Action {
    fn parse(s: &str) -> Action {
        match s.trim().to_ascii_uppercase().as_str() {
            "DIRECT" => Action::Direct,
            "REJECT" => Action::Reject,
            "DROP" => Action::Drop,
            _ => Action::Outbound(s.trim().into()),
        }
    }

    /// A top-level MATCH rule or v2 default must make a terminal local decision.
    /// Outbound and strict actions remain available on nonterminal rules and device policies.
    pub fn validate_terminal(&self) -> Result<(), String> {
        if matches!(self, Self::Direct | Self::Reject) {
            Ok(())
        } else {
            Err("terminal action must be DIRECT or REJECT".into())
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

    fn covers(self, other: Cidr) -> bool {
        self.v6 == other.v6
            && other.mask & self.mask == self.mask
            && other.addr & self.mask == self.addr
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
    pub process_name: Option<&'a str>,
    pub geoip: &'a [String],
    pub geosite: &'a [String],
    pub asn: &'a [u32],
    pub rule_sets: &'a [String],
    pub device_groups: &'a [String],
    pub interface: Option<&'a str>,
    pub service: Option<&'a str>,
    pub utc_minute: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainStep {
    pub rule_index: usize,
    pub line: usize,
    pub kind: String,
    pub matched: bool,
    pub selected: bool,
    pub payload: String,
    pub status: ConditionStatus,
    pub conditions: Vec<ExplainCondition>,
    pub bypassed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteExplanation {
    pub action: Action,
    pub selected_rule: Option<usize>,
    pub source: DecisionSource,
    pub steps: Vec<ExplainStep>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionSource {
    Rule,
    Default,
    DevicePolicy,
    TemporaryOverride,
    GraphInherited,
    Strict,
}

impl DecisionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Default => "default",
            Self::DevicePolicy => "device_policy",
            Self::TemporaryOverride => "temporary_override",
            Self::GraphInherited => "graph_inherited",
            Self::Strict => "strict",
        }
    }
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

type GroupBypass = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// Compiled rule set. Exact and suffix rules are hash lookups; keyword and CIDR rules are scanned linearly.
#[derive(Default)]
pub struct Router {
    compile_time: std::time::Duration,
    admission: Arc<RwLock<bool>>,
    mandatory: Vec<egress::MandatoryRule>,
    context_groups: HashMap<String, Vec<String>>,
    context_interface: Option<Box<str>>,
    context_services: Vec<(String, CompiledRule)>,
    needs_time: bool,
    policy_metadata: Vec<(Box<str>, i32)>,
    implicit_default: Option<Action>,
    destination_prefixes: index::PrefixIndex,
    source_prefixes: index::PrefixIndex,
    destination_port_index: Option<index::PortIndex>,
    source_port_index: Option<index::PortIndex>,
    keyword_index: Option<aho_corasick::AhoCorasick>,
    logical_exact: HashMap<Box<str>, Vec<usize>>,
    logical_suffix: HashMap<Box<str>, Vec<usize>>,
    actions: Vec<Action>,
    raw: Vec<CompiledRule>,
    logical: Vec<usize>,
    geoip_matchers: HashMap<Box<str>, SourceMatcher>,
    geosite_matchers: HashMap<Box<str>, SourceMatcher>,
    asn_matchers: HashMap<u32, SourceMatcher>,
    provider_matchers: HashMap<Box<str>, SourceMatcher>,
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
    asns: HashMap<u32, Vec<usize>>,
    rule_sets: HashMap<Box<str>, Vec<usize>>,
    fallback: Option<usize>,
    device_policies: HashMap<Box<str>, Action>,
    group_bypass: Arc<OnceLock<GroupBypass>>,
    inherited: HashMap<Box<str>, Action>,
}

impl Clone for Router {
    fn clone(&self) -> Self {
        Self {
            compile_time: self.compile_time,
            admission: self.admission.clone(),
            mandatory: self.mandatory.clone(),
            context_groups: self.context_groups.clone(),
            context_interface: self.context_interface.clone(),
            context_services: self.context_services.clone(),
            needs_time: self.needs_time,
            policy_metadata: self.policy_metadata.clone(),
            implicit_default: self.implicit_default.clone(),
            destination_prefixes: self.destination_prefixes.clone(),
            source_prefixes: self.source_prefixes.clone(),
            destination_port_index: self.destination_port_index.clone(),
            source_port_index: self.source_port_index.clone(),
            keyword_index: self.keyword_index.clone(),
            logical_exact: self.logical_exact.clone(),
            logical_suffix: self.logical_suffix.clone(),
            actions: self.actions.clone(),
            raw: self.raw.clone(),
            logical: self.logical.clone(),
            geoip_matchers: self.geoip_matchers.clone(),
            geosite_matchers: self.geosite_matchers.clone(),
            asn_matchers: self.asn_matchers.clone(),
            provider_matchers: self.provider_matchers.clone(),
            rule_lines: self.rule_lines.clone(),
            payloads: self.payloads.clone(),
            hits: self
                .hits
                .iter()
                .map(|hits| AtomicUsize::new(hits.load(Ordering::Relaxed)))
                .collect(),
            policy_hits: AtomicUsize::new(self.policy_hits.load(Ordering::Relaxed)),
            diagnostics: self.diagnostics.clone(),
            exact: self.exact.clone(),
            suffix: self.suffix.clone(),
            keywords: self.keywords.clone(),
            cidrs: self.cidrs.clone(),
            source_cidrs: self.source_cidrs.clone(),
            destination_ports: self.destination_ports.clone(),
            source_ports: self.source_ports.clone(),
            networks: self.networks.clone(),
            devices: self.devices.clone(),
            geoip: self.geoip.clone(),
            geosite: self.geosite.clone(),
            asns: self.asns.clone(),
            rule_sets: self.rule_sets.clone(),
            fallback: self.fallback,
            device_policies: self.device_policies.clone(),
            group_bypass: self.group_bypass.clone(),
            inherited: self.inherited.clone(),
        }
    }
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
                SourceRule::Cidr(_) | SourceRule::Complex(_) => {}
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
struct SourceMatcher {
    domains: GeoSiteDomains,
    cidrs: Vec<Cidr>,
    prefixes: index::PrefixIndex,
    has_domains: bool,
    entries: Vec<Condition>,
}

impl SourceMatcher {
    fn new(rules: &[sources::SourceRule]) -> Result<Self, String> {
        let domains = GeoSiteDomains::new(rules);
        let mut cidrs = Vec::new();
        let mut has_domains = false;
        let mut entries = Vec::new();
        for rule in rules {
            match rule {
                sources::SourceRule::Cidr(value) => cidrs.push(
                    Cidr::parse(value).ok_or_else(|| format!("bad provider CIDR {value:?}"))?,
                ),
                sources::SourceRule::Complex(condition) => entries.push(condition.clone()),
                _ => has_domains = true,
            }
        }
        Ok(Self {
            domains,
            prefixes: index::PrefixIndex::from_cidrs(&cidrs),
            cidrs,
            has_domains,
            entries,
        })
    }

    fn from_cidrs(values: &[String]) -> Result<Self, String> {
        let cidrs: Vec<Cidr> = values
            .iter()
            .map(|value| Cidr::parse(value).ok_or_else(|| format!("bad source CIDR {value:?}")))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            domains: GeoSiteDomains::default(),
            prefixes: index::PrefixIndex::from_cidrs(&cidrs),
            cidrs,
            has_domains: false,
            entries: Vec::new(),
        })
    }

    fn evaluate_entries(
        &self,
        router: &Router,
        ctx: &RouteContext<'_>,
        mut trace: Option<&mut Vec<ExplainCondition>>,
    ) -> ConditionStatus {
        use ConditionStatus::*;
        let mut result = self.evaluate(router, ctx);
        for entry in &self.entries {
            if result == Matched {
                if let Some(trace) = trace.as_deref_mut() {
                    trace.push(entry.skipped());
                    continue;
                }
                break;
            }
            let mut children = Vec::new();
            let status = entry
                .rule
                .evaluate(router, ctx, trace.is_some().then_some(&mut children));
            if let Some(trace) = trace.as_deref_mut() {
                trace.push(ExplainCondition {
                    kind: entry.rule.name(),
                    payload: entry.payload.to_string(),
                    status,
                    children,
                });
            }
            if status != Missed {
                result = status;
            }
        }
        result
    }

    fn evaluate(&self, _router: &Router, context: &RouteContext<'_>) -> ConditionStatus {
        use ConditionStatus::*;
        if (self.has_domains
            && normalized_domain(context.domain).is_some_and(|d| self.domains.contains(&d)))
            || context.destination_ip.is_some_and(|ip| {
                if self.cidrs.len() >= 64 {
                    self.prefixes.lookup(ip).is_some()
                } else {
                    self.cidrs.iter().any(|c| c.contains(ip))
                }
            })
        {
            Matched
        } else if (self.has_domains && context.domain.is_none())
            || (!self.cidrs.is_empty() && context.destination_ip.is_none())
        {
            MissingData
        } else {
            Missed
        }
    }
}

#[derive(Clone, Debug)]
enum CompiledRule {
    Domain(Box<str>),
    DomainSuffix(Box<str>),
    DomainKeyword(Box<str>),
    DomainRegex(regex::Regex),
    DeviceGroup(Box<str>),
    Interface(Box<str>),
    Service(Box<str>),
    TimeRange(u16, u16),
    IpCidr(Cidr),
    SourceIpCidr(Cidr),
    DestinationPort(Vec<PortRange>),
    SourcePort(Vec<PortRange>),
    ProcessNameRegex(regex::Regex),
    Network(Box<str>),
    Device(Box<str>),
    GeoIp(Box<str>),
    GeoSite(Box<str>),
    Asn(u32),
    RuleSet(Box<str>),
    Logic(Operator, Vec<Condition>),
    Match,
}

impl CompiledRule {
    fn name(&self) -> &'static str {
        match self {
            Self::Domain(_) => "DOMAIN",
            Self::DomainSuffix(_) => "DOMAIN-SUFFIX",
            Self::DomainKeyword(_) => "DOMAIN-KEYWORD",
            Self::DomainRegex(_) => "DOMAIN-REGEX",
            Self::DeviceGroup(_) => "DEVICE-GROUP",
            Self::Interface(_) => "INTERFACE",
            Self::Service(_) => "SERVICE",
            Self::TimeRange(..) => "TIME-RANGE",
            Self::IpCidr(_) => "IP-CIDR",
            Self::SourceIpCidr(_) => "SRC-IP-CIDR",
            Self::DestinationPort(_) => "DST-PORT",
            Self::SourcePort(_) => "SRC-PORT",
            Self::ProcessNameRegex(_) => "PROCESS-NAME-REGEX",
            Self::Network(_) => "NETWORK",
            Self::Device(_) => "DEVICE",
            Self::GeoIp(_) => "GEOIP",
            Self::GeoSite(_) => "GEOSITE",
            Self::Asn(_) => "ASN",
            Self::RuleSet(_) => "RULE-SET",
            Self::Match => "MATCH",
            Self::Logic(op, _) => op.name(),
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
                a.covers(*b)
            }
            (Self::DestinationPort(a), Self::DestinationPort(b))
            | (Self::SourcePort(a), Self::SourcePort(b)) => b.iter().all(|wanted| {
                a.iter()
                    .any(|range| range.start <= wanted.start && range.end >= wanted.end)
            }),
            (Self::Network(a), Self::Network(b))
            | (Self::Device(a), Self::Device(b))
            | (Self::DeviceGroup(a), Self::DeviceGroup(b))
            | (Self::Interface(a), Self::Interface(b))
            | (Self::Service(a), Self::Service(b))
            | (Self::GeoIp(a), Self::GeoIp(b))
            | (Self::GeoSite(a), Self::GeoSite(b))
            | (Self::RuleSet(a), Self::RuleSet(b)) => a == b,
            (Self::DomainRegex(a), Self::DomainRegex(b)) => a.as_str() == b.as_str(),
            (Self::TimeRange(a, b), Self::TimeRange(c, d)) => a == c && b == d,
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
            (Self::DeviceGroup(a), Self::DeviceGroup(b))
            | (Self::Interface(a), Self::Interface(b))
            | (Self::Service(a), Self::Service(b)) => a == b,
            (Self::DomainRegex(a), Self::DomainRegex(b)) => a.as_str() == b.as_str(),
            (Self::TimeRange(a, b), Self::TimeRange(c, d)) => a == c && b == d,
            (Self::IpCidr(a), Self::IpCidr(b)) | (Self::SourceIpCidr(a), Self::SourceIpCidr(b)) => {
                a == b
            }
            (Self::DestinationPort(a), Self::DestinationPort(b))
            | (Self::SourcePort(a), Self::SourcePort(b)) => a == b,
            (Self::ProcessNameRegex(a), Self::ProcessNameRegex(b)) => a.as_str() == b.as_str(),
            (Self::Asn(a), Self::Asn(b)) => a == b,
            (Self::Match, Self::Match) => true,
            (Self::Logic(a, left), Self::Logic(b, right)) => {
                a == b
                    && left.len() == right.len()
                    && left
                        .iter()
                        .zip(right)
                        .all(|(a, b)| a.rule.same_matcher(&b.rule))
            }
            _ => false,
        }
    }
}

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
            Self::DomainRegex(pattern) => {
                normalized_domain(context.domain).is_some_and(|domain| pattern.is_match(&domain))
            }
            Self::DeviceGroup(value) => context
                .device_groups
                .iter()
                .any(|group| group.eq_ignore_ascii_case(value)),
            Self::Interface(value) => context
                .interface
                .is_some_and(|interface| interface.eq_ignore_ascii_case(value)),
            Self::Service(value) => context
                .service
                .is_some_and(|service| service.eq_ignore_ascii_case(value)),
            Self::TimeRange(start, end) => context.utc_minute.is_some_and(|minute| {
                minute < 1440
                    && if start <= end {
                        *start <= minute && minute <= *end
                    } else {
                        minute >= *start || minute <= *end
                    }
            }),
            Self::IpCidr(cidr) => context.destination_ip.is_some_and(|ip| cidr.contains(ip)),
            Self::SourceIpCidr(cidr) => context.source_ip.is_some_and(|ip| cidr.contains(ip)),
            Self::DestinationPort(ranges) => ranges
                .iter()
                .any(|range| range.contains(context.destination_port)),
            Self::SourcePort(ranges) => ranges
                .iter()
                .any(|range| range.contains(context.source_port)),
            Self::ProcessNameRegex(pattern) => context
                .process_name
                .is_some_and(|name| pattern.is_match(name)),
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
            Self::Logic(..) => false,
        }
    }
}

fn normalized_domain(domain: Option<&str>) -> Option<std::borrow::Cow<'_, str>> {
    domain.map(|domain| normalized_identifier(domain.trim_end_matches('.')))
}

fn normalized_identifier(value: &str) -> std::borrow::Cow<'_, str> {
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(value.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(value)
    }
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
        Self::compile(RuleSpec::parse(text)?, sources)
    }

    pub fn parse_with_loader(
        text: &str,
        load: impl FnOnce(&RuleReferences) -> Result<Sources, String>,
    ) -> Result<Router, String> {
        let specs = RuleSpec::parse(text).map_err(|error| error.to_string())?;
        let mut refs = RuleReferences::default();
        for spec in &specs {
            spec.condition
                .references(&mut refs, &format!("rules line {}", spec.line));
        }
        let sources = load(&refs)?;
        Self::compile(specs, &sources).map_err(|error| error.to_string())
    }

    fn compile(specs: Vec<RuleSpec<'_>>, sources: &Sources) -> Result<Self, ParseError> {
        let started = std::time::Instant::now();
        let mut router = Self::default();
        let mut action_cache = HashMap::<&str, Action>::new();
        for spec in specs {
            let err = |msg: &str| ParseError {
                line: spec.line,
                msg: msg.into(),
            };
            let rule = spec.condition.compile().map_err(|msg| err(&msg))?;
            router
                .prepare_source_matchers(&rule, sources)
                .map_err(|msg| err(&msg))?;
            let action = action_cache
                .entry(spec.action)
                .or_insert_with(|| Action::parse(spec.action))
                .clone();
            if matches!(&rule, CompiledRule::Match) {
                action.validate_terminal().map_err(|msg| err(&msg))?;
            }
            let idx = router.actions.len();
            match &rule {
                CompiledRule::Domain(key) => {
                    router.exact.entry(key.clone()).or_insert(idx);
                }
                CompiledRule::DomainSuffix(key) => {
                    router.suffix.entry(key.clone()).or_insert(idx);
                }
                CompiledRule::DomainKeyword(key) => router.keywords.push((key.clone(), idx)),
                CompiledRule::IpCidr(cidr) => router.cidrs.push((*cidr, idx)),
                CompiledRule::SourceIpCidr(cidr) => router.source_cidrs.push((*cidr, idx)),
                CompiledRule::DestinationPort(ranges) => router
                    .destination_ports
                    .extend(ranges.iter().map(|range| (*range, idx))),
                CompiledRule::SourcePort(ranges) => router
                    .source_ports
                    .extend(ranges.iter().map(|range| (*range, idx))),
                CompiledRule::Network(key) => Self::insert_index(&mut router.networks, key, idx),
                CompiledRule::Device(key) => Self::insert_index(&mut router.devices, key, idx),
                CompiledRule::GeoIp(key) => {
                    Self::insert_index(&mut router.geoip, key, idx);
                    if let Some(matcher) = router.geoip_matchers.get(key) {
                        router
                            .cidrs
                            .extend(matcher.cidrs.iter().map(|cidr| (*cidr, idx)));
                    }
                }
                CompiledRule::Asn(asn) => {
                    router.asns.entry(*asn).or_default().push(idx);
                    if let Some(matcher) = router.asn_matchers.get(asn) {
                        router
                            .cidrs
                            .extend(matcher.cidrs.iter().map(|cidr| (*cidr, idx)));
                    }
                }
                CompiledRule::GeoSite(key) => {
                    Self::insert_index(&mut router.geosite, key, idx);
                    Self::expand_source_rules(
                        &mut router,
                        sources.geosite.get(key.as_ref()).into_iter().flatten(),
                        idx,
                        &err,
                    )?;
                }
                CompiledRule::RuleSet(key) => {
                    if router.provider_matchers.contains_key(key) {
                        router.logical.push(idx);
                    } else {
                        Self::insert_index(&mut router.rule_sets, key, idx);
                    }
                }
                CompiledRule::Match => {
                    router.fallback.get_or_insert(idx);
                }
                CompiledRule::Logic(..)
                | CompiledRule::ProcessNameRegex(_)
                | CompiledRule::DomainRegex(_)
                | CompiledRule::DeviceGroup(_)
                | CompiledRule::Interface(_)
                | CompiledRule::Service(_)
                | CompiledRule::TimeRange(..) => {
                    if let Some((suffix, domain)) = rule.domain_anchor() {
                        let index = if suffix {
                            &mut router.logical_suffix
                        } else {
                            &mut router.logical_exact
                        };
                        index.entry(domain.into()).or_default().push(idx);
                    } else {
                        router.logical.push(idx);
                    }
                }
            }
            router.raw.push(rule);
            router.rule_lines.push(spec.line);
            router.payloads.push(spec.condition.display_payload());
            router.hits.push(AtomicUsize::new(0));
            router.actions.push(action);
        }
        router.destination_prefixes = index::PrefixIndex::from_entries(&router.cidrs);
        router.source_prefixes = index::PrefixIndex::from_entries(&router.source_cidrs);
        if router.destination_ports.len() >= 64 {
            router.destination_port_index =
                Some(index::PortIndex::from_entries(&router.destination_ports));
        }
        if router.source_ports.len() >= 64 {
            router.source_port_index = Some(index::PortIndex::from_entries(&router.source_ports));
        }
        if router.keywords.len() >= 32 {
            router.keyword_index = Some(
                aho_corasick::AhoCorasickBuilder::new()
                    .kind(Some(aho_corasick::AhoCorasickKind::ContiguousNFA))
                    .build(router.keywords.iter().map(|(keyword, _)| keyword.as_ref()))
                    .map_err(|error| ParseError {
                        line: 0,
                        msg: error.to_string(),
                    })?,
            );
        }
        router.needs_time = router.raw.iter().any(CompiledRule::uses_time);
        router.indexed_diagnostics();
        router.compile_time = started.elapsed();
        Ok(router)
    }

    fn prepare_source_matchers(
        &mut self,
        rule: &CompiledRule,
        sources: &Sources,
    ) -> Result<(), String> {
        match rule {
            CompiledRule::Logic(op, children) => {
                for (i, child) in children.iter().enumerate() {
                    self.prepare_source_matchers(&child.rule, sources)
                        .map_err(|error| format!("{} condition {}: {error}", op.name(), i + 1))?;
                }
            }
            CompiledRule::GeoIp(key) if !self.geoip_matchers.contains_key(key) => {
                if let Some(values) = sources.geoip.get(key.as_ref()) {
                    self.geoip_matchers
                        .insert(key.clone(), SourceMatcher::from_cidrs(values)?);
                }
            }
            CompiledRule::Asn(asn) if !self.asn_matchers.contains_key(asn) => {
                if let Some(values) = sources.geoip.get(&format!("as{asn}")) {
                    self.asn_matchers
                        .insert(*asn, SourceMatcher::from_cidrs(values)?);
                }
            }
            CompiledRule::RuleSet(key) if !self.provider_matchers.contains_key(key) => {
                if let Some(rules) = sources.rule_sets.get(key.as_ref()) {
                    self.provider_matchers
                        .insert(key.clone(), SourceMatcher::new(rules)?);
                    for entry in rules {
                        if let sources::SourceRule::Complex(condition) = entry {
                            self.prepare_source_matchers(&condition.rule, sources)?;
                        }
                    }
                }
            }
            CompiledRule::GeoSite(key) if !self.geosite_matchers.contains_key(key) => {
                if let Some(rules) = sources.geosite.get(key.as_ref()) {
                    self.geosite_matchers
                        .insert(key.clone(), SourceMatcher::new(rules)?);
                }
            }
            _ => {}
        }
        Ok(())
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
                sources::SourceRule::Complex(_) => {}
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
            .chain(self.implicit_default.iter())
            .filter_map(|a| match a {
                Action::Outbound(n) => Some(n.as_ref()),
                _ => None,
            })
    }

    pub fn len(&self) -> usize {
        self.actions.len()
    }

    pub fn compile_time(&self) -> std::time::Duration {
        self.compile_time
    }

    pub fn mandatory_len(&self) -> usize {
        self.mandatory.len()
    }

    pub fn policy_metadata(&self, index: usize) -> Option<(&str, i32)> {
        self.policy_metadata
            .get(index)
            .map(|(id, priority)| (id.as_ref(), *priority))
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

    pub fn route_domain(&self, name: &str) -> Action {
        self.classify(&RouteContext {
            domain: Some(name),
            ..RouteContext::default()
        })
        .0
    }

    pub fn domain_rule(&self, name: &str) -> Option<&Action> {
        let indexed = self.domain_match(name);
        let context = RouteContext {
            domain: Some(name),
            ..RouteContext::default()
        };
        let logical = self.logical.iter().copied().find(|&index| {
            self.uses_domain_rule(index)
                && self.raw[index].evaluate(self, &context, None) == ConditionStatus::Matched
        });
        indexed
            .into_iter()
            .chain(logical)
            .chain(self.anchored_domain_match(&context))
            .filter(|&i| self.fallback.is_none_or(|fallback| i < fallback))
            .min()
            .map(|i| &self.actions[i])
    }

    /// Replaces the precompiled graph-derived policy table. Explicit rules remain authoritative.
    pub fn with_inherited_policies(
        mut self,
        policies: impl IntoIterator<Item = (String, Action)>,
    ) -> Self {
        self.inherited = policies
            .into_iter()
            .map(|(domain, action)| {
                (
                    domain
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                        .into_boxed_str(),
                    action,
                )
            })
            .collect();
        self
    }

    pub fn default_action(&self) -> &Action {
        self.raw
            .iter()
            .zip(&self.actions)
            .find_map(|(rule, action)| {
                (matches!(rule, CompiledRule::Match) && !self.bypasses_rule(action))
                    .then_some(action)
            })
            .unwrap_or(self.implicit_default.as_ref().unwrap_or(&Action::Direct))
    }

    fn domain_match(&self, name: &str) -> Option<usize> {
        let name = normalized_domain(Some(name)).unwrap();
        let mut best: Option<usize> = None;
        let mut take = |i: usize| best = Some(best.map_or(i, |b| b.min(i)));
        if let Some(&i) = self.exact.get(name.as_ref()) {
            take(i);
        }
        let mut rest = name.as_ref();
        loop {
            if let Some(&i) = self.suffix.get(rest) {
                take(i);
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => break,
            }
        }
        if let Some(index) = &self.keyword_index {
            for matched in index.find_overlapping_iter(name.as_bytes()) {
                take(self.keywords[matched.pattern().as_usize()].1);
            }
        } else {
            for (k, i) in &self.keywords {
                if name.contains(&**k) {
                    take(*i);
                }
            }
        }
        best
    }

    /// Domains named by compiled DOMAIN / DOMAIN-SUFFIX rules (including GeoSite and rule providers) that are
    /// `site` or below it. Used by discovery; keyword and CIDR rules carry no concrete host name.
    pub fn domains_under(&self, site: &str, limit: usize) -> Vec<String> {
        let site = site.trim_matches('.').to_ascii_lowercase();
        let below = format!(".{site}");
        let mut found: Vec<String> =
            self.exact
                .keys()
                .chain(self.suffix.keys())
                .chain(self.provider_matchers.values().flat_map(|matcher| {
                    matcher.domains.exact.iter().chain(&matcher.domains.suffix)
                }))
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
        self.geosite_matchers
            .get(category)
            .is_some_and(|matcher| matcher.domains.contains(domain))
    }

    pub fn route_ip(&self, ip: IpAddr) -> Action {
        self.classify(&RouteContext {
            destination_ip: Some(ip),
            ..RouteContext::default()
        })
        .0
    }

    /// Routes a new connection and counts the hit for the rule (or policy) that decided it.
    pub fn route(&self, context: &RouteContext<'_>) -> Action {
        let started = telemetry::begin();
        let (action, rule, source) = self.classify_with_source(context);
        telemetry::finish(
            started,
            source == DecisionSource::Strict && matches!(action, Action::Reject | Action::Drop),
        );
        if let Some(index) = rule {
            self.hits[index].fetch_add(1, Ordering::Relaxed);
        } else if matches!(
            source,
            DecisionSource::DevicePolicy
                | DecisionSource::TemporaryOverride
                | DecisionSource::GraphInherited
        ) {
            self.policy_hits.fetch_add(1, Ordering::Relaxed);
        }
        action
    }

    /// Like [`Router::route`] without counting. Returns the deciding rule index, when applicable.
    pub fn classify(&self, context: &RouteContext<'_>) -> (Action, Option<usize>) {
        let (action, rule, _) = self.classify_with_source(context);
        (action, rule)
    }

    pub fn set_group_bypass(&self, bypass: impl Fn(&str) -> bool + Send + Sync + 'static) {
        let _ = self.group_bypass.set(Box::new(bypass));
    }

    fn bypasses_rule(&self, action: &Action) -> bool {
        matches!(action, Action::Outbound(name) if name.eq_ignore_ascii_case("PASS")
            || self.group_bypass.get().is_some_and(|bypass| bypass(name)))
    }

    pub fn classify_with_source(
        &self,
        context: &RouteContext<'_>,
    ) -> (Action, Option<usize>, DecisionSource) {
        self.with_context(context, |context| self.classify_prepared(context))
    }

    fn classify_prepared(
        &self,
        context: &RouteContext<'_>,
    ) -> (Action, Option<usize>, DecisionSource) {
        if let Some(decision) = self.mandatory_decision(context) {
            return (decision.action, None, DecisionSource::Strict);
        }
        if let Some((action, source)) = self.device_policy(context)
            && !self.bypasses_rule(&action)
        {
            return (action, None, source);
        }

        let first = self.compiled_match(context);
        let fallback = self.fallback.unwrap_or(self.raw.len());
        if let Some(index) = first {
            if self.fallback != Some(index) && !self.bypasses_rule(&self.actions[index]) {
                return (
                    self.actions[index].clone(),
                    Some(index),
                    DecisionSource::Rule,
                );
            }

            let end = if self.fallback == Some(index) {
                index
            } else {
                fallback
            };
            if let Some(next) = ((index + 1)..end).find(|&next| {
                self.raw[next].evaluate(self, context, None) == ConditionStatus::Matched
                    && !self.bypasses_rule(&self.actions[next])
            }) {
                return (self.actions[next].clone(), Some(next), DecisionSource::Rule);
            }
        }

        if let Some(action) = self.inherited_policy(context)
            && !self.bypasses_rule(&action)
        {
            return (action, None, DecisionSource::GraphInherited);
        }

        if let Some(index) = self.fallback {
            if !self.bypasses_rule(&self.actions[index]) {
                return (
                    self.actions[index].clone(),
                    Some(index),
                    DecisionSource::Rule,
                );
            }
            if let Some(next) = ((index + 1)..self.raw.len()).find(|&next| {
                self.raw[next].evaluate(self, context, None) == ConditionStatus::Matched
                    && !self.bypasses_rule(&self.actions[next])
            }) {
                return (self.actions[next].clone(), Some(next), DecisionSource::Rule);
            }
        }

        (
            self.implicit_default.clone().unwrap_or(Action::Direct),
            None,
            DecisionSource::Default,
        )
    }

    fn device_policy(&self, context: &RouteContext<'_>) -> Option<(Action, DecisionSource)> {
        let device = context.device?;
        if let Some(action) = temporary::lookup(device) {
            return Some((action, DecisionSource::TemporaryOverride));
        }
        self.device_policies
            .get(&*device.to_ascii_lowercase())
            .cloned()
            .map(|action| (action, DecisionSource::DevicePolicy))
    }

    fn inherited_policy(&self, context: &RouteContext<'_>) -> Option<Action> {
        context.domain.and_then(|domain| {
            self.inherited
                .get(domain.trim_end_matches('.').to_ascii_lowercase().as_str())
                .cloned()
        })
    }

    fn inherited_explanation(
        &self,
        action: Action,
        context: &RouteContext<'_>,
    ) -> RouteExplanation {
        RouteExplanation {
            action,
            selected_rule: None,
            source: DecisionSource::GraphInherited,
            steps: vec![ExplainStep {
                rule_index: 0,
                line: 0,
                kind: "GRAPH-INHERITED".into(),
                payload: context.domain.unwrap_or_default().into(),
                matched: true,
                selected: true,
                status: ConditionStatus::Matched,
                conditions: Vec::new(),
                bypassed: false,
            }],
        }
    }

    pub fn route_explain(&self, context: &RouteContext<'_>) -> RouteExplanation {
        self.with_context(context, |context| self.explain_prepared(context))
    }

    fn explain_prepared(&self, context: &RouteContext<'_>) -> RouteExplanation {
        if let Some(decision) = self.mandatory_decision(context) {
            return RouteExplanation {
                action: decision.action,
                selected_rule: None,
                source: DecisionSource::Strict,
                steps: vec![ExplainStep {
                    rule_index: 0,
                    line: 0,
                    kind: "STRICT".into(),
                    payload: decision.id.into(),
                    matched: decision.status == ConditionStatus::Matched,
                    selected: true,
                    status: decision.status,
                    conditions: vec![ExplainCondition {
                        kind: "EGRESS-CONSTRAINT",
                        payload: decision.reason.into(),
                        status: decision.status,
                        children: Vec::new(),
                    }],
                    bypassed: false,
                }],
            };
        }
        if let Some((action, source)) = self.device_policy(context)
            && !self.bypasses_rule(&action)
        {
            return RouteExplanation {
                action,
                selected_rule: None,
                source,
                steps: vec![ExplainStep {
                    rule_index: 0,
                    line: 0,
                    kind: "DEVICE-POLICY".into(),
                    payload: context.device.unwrap_or_default().into(),
                    matched: true,
                    selected: true,
                    status: ConditionStatus::Matched,
                    conditions: Vec::new(),
                    bypassed: false,
                }],
            };
        }
        let inherited = self
            .inherited_policy(context)
            .filter(|action| !self.bypasses_rule(action));
        let mut steps = Vec::new();
        for (index, rule) in self.raw.iter().enumerate() {
            if self.fallback == Some(index)
                && let Some(action) = inherited.clone()
            {
                return self.inherited_explanation(action, context);
            }
            let mut conditions = Vec::new();
            let status = rule.evaluate(self, context, Some(&mut conditions));
            let matched = status == ConditionStatus::Matched;
            let bypassed = matched && self.bypasses_rule(&self.actions[index]);
            let selected = matched && !bypassed;
            steps.push(ExplainStep {
                rule_index: index,
                line: self.rule_lines[index],
                kind: rule.name().into(),
                payload: self.payloads[index].to_string(),
                matched,
                selected,
                status,
                conditions,
                bypassed,
            });
            if selected {
                return RouteExplanation {
                    action: self.actions[index].clone(),
                    selected_rule: Some(index),
                    source: DecisionSource::Rule,
                    steps,
                };
            }
        }
        if let Some(action) = inherited {
            return self.inherited_explanation(action, context);
        }
        RouteExplanation {
            action: self.implicit_default.clone().unwrap_or(Action::Direct),
            selected_rule: None,
            source: DecisionSource::Default,
            steps,
        }
    }

    /// Whether a DNS decision used an explicit rule that can inspect the domain.
    pub fn uses_domain_rule(&self, index: usize) -> bool {
        self.raw
            .get(index)
            .is_some_and(|rule| rule.uses_domain(self))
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
                if self.source_cidrs.len() >= 64 {
                    return self.source_prefixes.lookup(ip);
                }
                self.source_cidrs
                    .iter()
                    .filter(|(cidr, _)| cidr.contains(ip))
                    .map(|(_, index)| *index)
                    .min()
            }),
        );
        Self::take_best(
            &mut best,
            self.destination_port_index.as_ref().map_or_else(
                || {
                    self.destination_ports
                        .iter()
                        .filter(|(range, _)| range.contains(context.destination_port))
                        .map(|(_, index)| *index)
                        .min()
                },
                |index| index.lookup(context.destination_port),
            ),
        );
        Self::take_best(
            &mut best,
            self.source_port_index.as_ref().map_or_else(
                || {
                    self.source_ports
                        .iter()
                        .filter(|(range, _)| range.contains(context.source_port))
                        .map(|(_, index)| *index)
                        .min()
                },
                |index| index.lookup(context.source_port),
            ),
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
        Self::take_best(&mut best, self.anchored_domain_match(context));
        let limit = best
            .into_iter()
            .chain(self.fallback)
            .min()
            .unwrap_or(self.raw.len());
        for &idx in &self.logical {
            if idx >= limit {
                break;
            }
            if self.raw[idx].evaluate(self, context, None) == ConditionStatus::Matched {
                return Some(idx);
            }
        }
        best.into_iter().chain(self.fallback).min()
    }

    fn ip_match(&self, ip: IpAddr) -> Option<usize> {
        if self.cidrs.len() >= 64 {
            return self.destination_prefixes.lookup(ip);
        }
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
            .get(normalized_identifier(value).as_ref())
            .and_then(|values| values.iter().min().copied())
    }

    fn take_best(best: &mut Option<usize>, candidate: Option<usize>) {
        if let Some(candidate) = candidate {
            *best = Some(best.map_or(candidate, |best| best.min(candidate)));
        }
    }

    pub fn has_domain_rules(&self) -> bool {
        self.logical
            .iter()
            .any(|&index| self.uses_domain_rule(index))
            || !(self.exact.is_empty()
                && self.suffix.is_empty()
                && self.logical_exact.is_empty()
                && self.logical_suffix.is_empty()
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
    revoker: Option<Arc<dyn Fn() + Send + Sync>>,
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
            revoker: None,
        })))
    }

    pub fn get(&self) -> Arc<Router> {
        self.0.read().unwrap().current.clone()
    }

    pub fn set(&self, mut r: Router) {
        let mut state = self.0.write().unwrap();
        let strict_update = r.has_egress_rules() || state.current.has_egress_rules();
        let previous = state.current.clone();
        let mut admission = strict_update.then(|| previous.admission.write().unwrap());
        if let Some(admission) = admission.as_mut() {
            **admission = true;
        }
        r.admission = Arc::default();
        if state.capacity != 0 {
            let previous = state.current.clone();
            state.history.push_back(previous);
            while state.history.len() > state.capacity {
                state.history.pop_front();
            }
        }
        state.current = Arc::new(r);
        if strict_update && let Some(revoke) = &state.revoker {
            revoke();
        }
    }

    pub fn set_flow_revoker(&self, revoke: impl Fn() + Send + Sync + 'static) {
        self.0.write().unwrap().revoker = Some(Arc::new(revoke));
    }

    /// Publishes a new graph policy snapshot without adding a user-visible rule-history entry.
    pub fn set_inherited_policies(&self, policies: impl IntoIterator<Item = (String, Action)>) {
        let mut state = self.0.write().unwrap();
        state.current = Arc::new(
            state
                .current
                .as_ref()
                .clone()
                .with_inherited_policies(policies),
        );
    }

    pub fn validate_outbounds(&self, contains: impl Fn(&str) -> bool) -> Result<(), String> {
        let state = self.0.read().unwrap();
        for router in std::iter::once(&state.current).chain(&state.history) {
            if let Some(name) = router.outbound_names().find(|name| !contains(name)) {
                return Err(format!("rules use undefined outbound {name:?}"));
            }
        }
        Ok(())
    }

    pub fn rollback(&self) -> Option<Arc<Router>> {
        let mut state = self.0.write().unwrap();
        let previous = state.history.pop_back()?;
        let strict_update = previous.has_egress_rules() || state.current.has_egress_rules();
        let current = state.current.clone();
        let mut admission = strict_update.then(|| current.admission.write().unwrap());
        if let Some(admission) = admission.as_mut() {
            **admission = true;
        }
        let mut restored = previous.as_ref().clone();
        restored.admission = Arc::default();
        state.current = Arc::new(restored);
        if strict_update && let Some(revoke) = &state.revoker {
            revoke();
        }
        Some(state.current.clone())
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
    fn nested_conditions_share_provider_matches_and_first_match_with_the_trace() {
        let router = Router::parse_with_loader(
            "AND,((RULE-SET,media),(NOT,((OR,((NETWORK,udp),(SRC-PORT,53)))))),proxy
MATCH,DIRECT
DOMAIN,edge.test,REJECT",
            |refs| {
                assert!(refs.rule_sets.contains("media"));
                let mut sources = Sources::default();
                sources.rule_sets.insert(
                    "media".into(),
                    vec![sources::SourceRule::DomainSuffix("edge.test".into())],
                );
                Ok(sources)
            },
        )
        .unwrap();
        let context = RouteContext {
            domain: Some("CDN.Edge.Test."),
            network: Some("tcp"),
            source_port: Some(50_000),
            ..RouteContext::default()
        };
        let report = router.route_explain(&context);
        assert_eq!(
            router.classify(&context),
            (report.action.clone(), report.selected_rule)
        );
        assert_eq!(report.action, Action::Outbound("proxy".into()));
        assert_eq!(
            report.steps[0].conditions[1].children[0].status,
            ConditionStatus::Missed
        );
        assert_eq!(router.summaries()[0].hits, 0);
        let udp = RouteContext {
            network: Some("udp"),
            ..context.clone()
        };
        let report = router.route_explain(&udp);
        assert_eq!(report.action, Action::Direct);
        let or = &report.steps[0].conditions[1].children[0];
        assert_eq!(or.children[1].status, ConditionStatus::Skipped);
        let missing = RouteContext {
            source_port: None,
            ..context
        };
        let report = router.route_explain(&missing);
        assert_eq!(report.steps[0].status, ConditionStatus::MissingData);
        assert_eq!(router.classify(&missing), (Action::Direct, Some(1)));
        assert_eq!(
            router.classify(&RouteContext {
                domain: Some("edge.test"),
                ..RouteContext::default()
            }),
            (Action::Direct, Some(1))
        );
    }

    #[test]
    fn logical_syntax_reports_the_offending_condition() {
        let Err(error) = Router::parse(
            "# comment
AND,((DOMAIN,a.test),(NOT,((SRC-PORT,bad)))),REJECT",
        ) else {
            panic!("invalid port was accepted")
        };
        assert_eq!(error.line, 2);
        assert!(error.msg.contains("AND condition 2: NOT condition 1"));
        for text in [
            "NOT,((NETWORK,tcp),(NETWORK,udp)),REJECT",
            "OR,((NETWORK,tcp)),REJECT",
            "AND,((NETWORK,tcp),(MATCH,REJECT)),REJECT",
            "AND,((NETWORK,tcp),(DOMAIN,example.test),REJECT",
        ] {
            assert!(Router::parse(text).is_err(), "{text}");
        }
    }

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
    fn inherited_policy_is_applied_after_explicit_rules_and_before_match() {
        let router = Router::parse("DOMAIN,explicit.test,REJECT\nMATCH,DIRECT")
            .unwrap()
            .with_inherited_policies([
                ("child.test".to_owned(), Action::Outbound("proxy".into())),
                ("explicit.test".to_owned(), Action::Direct),
            ]);
        let child = RouteContext {
            domain: Some("CHILD.TEST."),
            ..RouteContext::default()
        };
        assert_eq!(router.route(&child), Action::Outbound("proxy".into()));
        let explanation = router.route_explain(&child);
        assert_eq!(explanation.action, Action::Outbound("proxy".into()));
        assert_eq!(explanation.steps[0].kind, "GRAPH-INHERITED");
        assert_eq!(
            router.route(&RouteContext {
                domain: Some("explicit.test"),
                ..RouteContext::default()
            }),
            Action::Reject
        );
        assert_eq!(
            router.route(&RouteContext {
                domain: Some("unknown.test"),
                ..RouteContext::default()
            }),
            Action::Direct
        );
    }

    #[test]
    fn inherited_policy_preserves_group_bypass_when_published() {
        let router = Router::parse("DOMAIN,child.test,proxy").unwrap();
        router.set_group_bypass(|name| name == "proxy");
        let router = router
            .with_inherited_policies([("child.test".to_owned(), Action::Outbound("proxy".into()))]);

        assert_eq!(router.route_domain("child.test"), Action::Direct);
        assert_eq!(
            router
                .route_explain(&RouteContext {
                    domain: Some("child.test"),
                    ..RouteContext::default()
                })
                .source,
            DecisionSource::Default
        );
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
                process_name: None,
                geoip: &geo,
                geosite: &site,
                asn: &asns,
                rule_sets: &sets,
                ..RouteContext::default()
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
        MATCH,REJECT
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
        assert_eq!(r.route_domain("badexample.com"), Action::Reject);
        assert_eq!(r.route_domain("my-tracker.net"), Action::Reject);
        assert_eq!(r.route_domain("other.org"), Action::Reject);
    }

    #[test]
    fn cidr_matching_respects_order_and_family() {
        let r = Router::parse(RULES).unwrap();
        assert_eq!(r.route_ip("10.1.2.3".parse().unwrap()), Action::Direct);
        assert_eq!(r.route_ip("8.8.8.8".parse().unwrap()), p("proxy"));
        assert_eq!(r.route_ip("fd12::1".parse().unwrap()), Action::Direct);
        assert_eq!(r.route_ip("2001:db8::1".parse().unwrap()), Action::Reject);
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
