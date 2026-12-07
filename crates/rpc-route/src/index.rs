use super::{Cidr, CompiledRule, DiagnosticKind, Router, RuleDiagnostic};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

#[derive(Clone, Debug, Default)]
pub(super) struct PortIndex {
    segments: Vec<(u16, Option<usize>)>,
}

impl PortIndex {
    pub fn from_entries(entries: &[(super::PortRange, usize)]) -> Self {
        let mut events = Vec::with_capacity(entries.len() * 2);
        for &(range, index) in entries {
            events.push((u32::from(range.start), true, index));
            events.push((u32::from(range.end) + 1, false, index));
        }
        events.sort_unstable();
        let mut active = std::collections::BTreeMap::<usize, usize>::new();
        let mut segments = Vec::new();
        let mut position = 0;
        while position < events.len() {
            let port = events[position].0;
            while position < events.len() && events[position].0 == port {
                let (_, added, index) = events[position];
                if added {
                    *active.entry(index).or_default() += 1;
                } else if let Some(count) = active.get_mut(&index) {
                    *count -= 1;
                    if *count == 0 {
                        active.remove(&index);
                    }
                }
                position += 1;
            }
            if let Ok(port) = u16::try_from(port) {
                let first = active.first_key_value().map(|(&index, _)| index);
                if segments
                    .last()
                    .is_none_or(|&(_, previous)| previous != first)
                {
                    segments.push((port, first));
                }
            }
        }
        Self { segments }
    }

    pub fn lookup(&self, port: Option<u16>) -> Option<usize> {
        let port = port?;
        let position = self.segments.partition_point(|&(start, _)| start <= port);
        position
            .checked_sub(1)
            .and_then(|position| self.segments[position].1)
    }
}

impl CompiledRule {
    pub(super) fn uses_time(&self) -> bool {
        matches!(self, Self::TimeRange(..))
            || matches!(self, Self::Logic(_, children) if children.iter().any(|child| child.rule.uses_time()))
    }

    pub(super) fn domain_anchor(&self) -> Option<(bool, &str)> {
        match self {
            Self::Domain(value) => Some((false, value)),
            Self::DomainSuffix(value) => Some((true, value)),
            Self::Logic(super::Operator::And, children) => {
                children.iter().find_map(|child| child.rule.domain_anchor())
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct PrefixIndex {
    entries: HashMap<(bool, u128, u128), usize>,
    masks: Vec<(bool, u128)>,
}

impl PrefixIndex {
    pub fn from_cidrs(cidrs: &[Cidr]) -> Self {
        let mut result = Self::default();
        if cidrs.len() >= 64 {
            for &cidr in cidrs {
                result.insert(cidr, 0);
            }
        }
        result
    }

    pub fn from_entries(entries: &[(Cidr, usize)]) -> Self {
        let mut result = Self::default();
        for &(cidr, index) in entries {
            result.insert(cidr, index);
        }
        result
    }

    fn insert(&mut self, cidr: Cidr, index: usize) {
        if !self.masks.contains(&(cidr.v6, cidr.mask)) {
            self.masks.push((cidr.v6, cidr.mask));
        }
        self.entries
            .entry((cidr.v6, cidr.mask, cidr.addr))
            .or_insert(index);
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<usize> {
        let (v6, value) = match ip {
            IpAddr::V4(ip) => (false, u32::from(ip) as u128),
            IpAddr::V6(ip) => (true, u128::from(ip)),
        };
        self.masks
            .iter()
            .filter(|(family, _)| *family == v6)
            .filter_map(|&(_, mask)| self.entries.get(&(v6, mask, value & mask)).copied())
            .min()
    }

    fn covering(&self, cidr: Cidr) -> Option<usize> {
        self.masks
            .iter()
            .filter(|&&(family, mask)| family == cidr.v6 && mask & cidr.mask == mask)
            .filter_map(|&(_, mask)| {
                self.entries
                    .get(&(cidr.v6, mask, cidr.addr & mask))
                    .copied()
            })
            .min()
    }
}

fn fingerprint(rule: &CompiledRule, hash: &mut impl Hasher) {
    std::mem::discriminant(rule).hash(hash);
    match rule {
        CompiledRule::Domain(value)
        | CompiledRule::DomainSuffix(value)
        | CompiledRule::DomainKeyword(value)
        | CompiledRule::Network(value)
        | CompiledRule::Device(value)
        | CompiledRule::GeoIp(value)
        | CompiledRule::GeoSite(value)
        | CompiledRule::RuleSet(value)
        | CompiledRule::Interface(value)
        | CompiledRule::Service(value)
        | CompiledRule::DeviceGroup(value) => value.hash(hash),
        CompiledRule::DomainRegex(value) | CompiledRule::ProcessNameRegex(value) => {
            value.as_str().hash(hash)
        }
        CompiledRule::IpCidr(value) | CompiledRule::SourceIpCidr(value) => {
            (value.addr, value.mask, value.v6).hash(hash)
        }
        CompiledRule::DestinationPort(values) | CompiledRule::SourcePort(values) => {
            for value in values {
                (value.start, value.end).hash(hash);
            }
        }
        CompiledRule::Asn(value) => value.hash(hash),
        CompiledRule::TimeRange(start, end) => (start, end).hash(hash),
        CompiledRule::Logic(operator, children) => {
            std::mem::discriminant(operator).hash(hash);
            for child in children {
                fingerprint(&child.rule, hash);
            }
        }
        CompiledRule::Match => {}
    }
}

impl Router {
    pub(super) fn anchored_domain_match(&self, context: &super::RouteContext<'_>) -> Option<usize> {
        let domain = super::normalized_domain(context.domain)?;
        let mut best = None;
        let mut candidates = |indexes: Option<&Vec<usize>>| {
            for &index in indexes.into_iter().flatten() {
                if best.is_none_or(|best| index < best)
                    && self.raw[index].evaluate(self, context, None)
                        == super::ConditionStatus::Matched
                {
                    Self::take_best(&mut best, Some(index));
                }
            }
        };
        candidates(self.logical_exact.get(domain.as_ref()));
        let mut suffix = domain.as_ref();
        loop {
            candidates(self.logical_suffix.get(suffix));
            let Some((_, rest)) = suffix.split_once('.') else {
                break;
            };
            suffix = rest;
        }
        best
    }

    pub(super) fn indexed_diagnostics(&mut self) {
        let mut signatures: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut suffixes: HashMap<&str, usize> = HashMap::new();
        let mut destination = PrefixIndex::default();
        let mut source = PrefixIndex::default();
        let mut after_match = false;
        // Complex overlap detection is deliberately bounded. Only provable conflicts are reported.
        let mut overlaps: Vec<usize> = Vec::new();
        for (index, rule) in self.raw.iter().enumerate() {
            let line = self.rule_lines[index];
            if after_match {
                self.diagnostics.push(RuleDiagnostic {
                    kind: DiagnosticKind::Unreachable,
                    line,
                    message: format!("line {line} is unreachable after MATCH"),
                });
                continue;
            }
            if self.bypasses_rule(&self.actions[index]) {
                continue;
            }
            if matches!(rule, CompiledRule::Match) {
                after_match = true;
            }
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            fingerprint(rule, &mut hasher);
            let hash = hasher.finish();
            let duplicate = signatures.get(&hash).and_then(|previous| {
                previous
                    .iter()
                    .copied()
                    .find(|&previous| self.raw[previous].same_matcher(rule))
            });
            let covering = match rule {
                CompiledRule::Domain(value) | CompiledRule::DomainSuffix(value) => {
                    let mut suffix = value.as_ref();
                    let mut first = None;
                    loop {
                        if let Some(&previous) = suffixes.get(suffix) {
                            first =
                                Some(first.map_or(previous, |first: usize| first.min(previous)));
                        }
                        let Some((_, rest)) = suffix.split_once('.') else {
                            break;
                        };
                        suffix = rest;
                    }
                    first
                }
                CompiledRule::IpCidr(cidr) => destination.covering(*cidr),
                CompiledRule::SourceIpCidr(cidr) => source.covering(*cidr),
                _ => overlaps.iter().copied().find(|&previous| {
                    self.actions[previous] != self.actions[index]
                        && self.raw[previous].shadows(rule)
                }),
            };
            if let Some(previous) = duplicate
                .or(covering.filter(|&previous| self.actions[previous] != self.actions[index]))
            {
                self.diagnostics.push(RuleDiagnostic {
                    kind: if duplicate.is_some() {
                        DiagnosticKind::Duplicate
                    } else {
                        DiagnosticKind::Shadowed
                    },
                    line,
                    message: format!(
                        "line {line} {} is shadowed by line {}",
                        rule.name(),
                        self.rule_lines[previous]
                    ),
                });
            }
            if duplicate.is_none() {
                signatures.entry(hash).or_default().push(index);
            }
            match rule {
                CompiledRule::DomainSuffix(value) => {
                    suffixes.entry(value).or_insert(index);
                }
                CompiledRule::IpCidr(cidr) => destination.insert(*cidr, index),
                CompiledRule::SourceIpCidr(cidr) => source.insert(*cidr, index),
                _ if overlaps.len() < 64 => overlaps.push(index),
                _ => {}
            }
        }
    }
}
