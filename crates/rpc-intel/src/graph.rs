//! Bounded domain dependency graph and conservative inherited-policy compiler.
//!
//! The graph is control-plane state. Consumers compile it into a domain-to-policy table; packet
//! processing never traverses graph edges.

use rpc_route::{Action, Router};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;

pub type DomainId = u32;
pub type EdgeId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeType {
    DnsSequence,
    Cname,
    Temporal,
    Traffic,
    Manual,
}

impl EdgeType {
    fn allows_inheritance(self) -> bool {
        matches!(self, Self::Temporal | Self::Traffic | Self::Manual)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceSource {
    Dns,
    Connection,
    Sni,
    HttpHost,
    FakeIp,
    Discovery,
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeStatus {
    Observed,
    Candidate,
    Suggested,
    Trusted,
    Confirmed,
    Rejected,
    Expired,
    Conflict,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GraphMode {
    #[default]
    Off,
    Observe,
    Suggest,
    Auto,
}

impl GraphMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Suggest => "suggest",
            Self::Auto => "auto",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    pub id: EdgeId,
    pub parent: DomainId,
    pub child: DomainId,
    pub confidence: f32,
    pub edge_types: BTreeSet<EdgeType>,
    pub evidence_sources: BTreeSet<EvidenceSource>,
    pub observations: u64,
    pub positive_observations: u64,
    pub negative_observations: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub last_updated: u64,
    pub status: EdgeStatus,
    pub manually_confirmed: bool,
    pub manually_rejected: bool,
    pub pinned: bool,
    pub learning_locked: bool,
    pinned_confidence: Option<f32>,
}

impl Edge {
    pub fn parent_domain<'a>(&self, graph: &'a DomainDependencyGraph) -> &'a str {
        graph.domain(self.parent).expect("edge parent is interned")
    }

    pub fn child_domain<'a>(&self, graph: &'a DomainDependencyGraph) -> &'a str {
        graph.domain(self.child).expect("edge child is interned")
    }

    fn supports_inheritance(&self) -> bool {
        self.edge_types.iter().any(|kind| kind.allows_inheritance())
    }

    fn path_confidence(&self) -> f32 {
        if self.manually_confirmed {
            1.0
        } else {
            self.confidence
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GraphConfig {
    pub max_nodes: usize,
    pub max_edges: usize,
    pub max_parents: usize,
    pub max_children: usize,
    pub min_observations: u64,
    pub min_independent_sources: usize,
    pub candidate_threshold: f32,
    pub suggested_threshold: f32,
    pub trusted_threshold: f32,
    pub demotion_hysteresis: f32,
}

impl Default for GraphConfig {
    fn default() -> Self {
        Self {
            max_nodes: 10_000,
            max_edges: 50_000,
            max_parents: 32,
            max_children: 64,
            min_observations: 5,
            min_independent_sources: 2,
            candidate_threshold: 0.50,
            suggested_threshold: 0.75,
            trusted_threshold: 0.90,
            demotion_hysteresis: 0.05,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileLimits {
    pub max_depth: usize,
    pub max_visited_nodes: usize,
    pub max_inherited_domains: usize,
    pub min_edge_confidence: u16,
    pub min_path_confidence: u16,
}

impl Default for CompileLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_visited_nodes: 10_000,
            max_inherited_domains: 10_000,
            min_edge_confidence: 900,
            min_path_confidence: 900,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraphError {
    InvalidDomain,
    TooManyNodes,
    TooManyEdges,
    TooManyParents,
    TooManyChildren,
    InvalidConfidence,
    InvalidSnapshot,
    EdgeNotFound,
}

impl std::fmt::Display for GraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidDomain => "invalid domain name",
            Self::TooManyNodes => "domain graph node limit reached",
            Self::TooManyEdges => "domain graph edge limit reached",
            Self::TooManyParents => "domain graph parent limit reached",
            Self::TooManyChildren => "domain graph child limit reached",
            Self::InvalidConfidence => "confidence must be between 0 and 1",
            Self::InvalidSnapshot => "invalid domain graph snapshot",
            Self::EdgeNotFound => "dependency edge not found",
        })
    }
}

impl std::error::Error for GraphError {}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GraphStats {
    pub nodes: usize,
    pub edges: usize,
    pub trusted_edges: usize,
    pub confirmed_edges: usize,
    pub rejected_edges: usize,
    pub activity_observations: u64,
}

#[derive(Clone)]
pub struct DomainDependencyGraph {
    config: GraphConfig,
    domains: Vec<Arc<str>>,
    domain_ids: HashMap<Arc<str>, DomainId>,
    outgoing: Vec<Vec<EdgeId>>,
    incoming: Vec<Vec<EdgeId>>,
    edges: HashMap<EdgeId, Edge>,
    edge_ids: HashMap<(DomainId, DomainId), EdgeId>,
    activity: Vec<u64>,
    next_edge_id: EdgeId,
    total_activity: u64,
}

impl Default for DomainDependencyGraph {
    fn default() -> Self {
        Self::new(GraphConfig::default())
    }
}

impl DomainDependencyGraph {
    pub fn new(config: GraphConfig) -> Self {
        Self {
            config,
            domains: Vec::new(),
            domain_ids: HashMap::new(),
            outgoing: Vec::new(),
            incoming: Vec::new(),
            edges: HashMap::new(),
            edge_ids: HashMap::new(),
            activity: Vec::new(),
            next_edge_id: 0,
            total_activity: 0,
        }
    }

    pub fn normalize_domain(input: &str) -> Option<String> {
        if input.is_empty()
            || input.len() > 1024
            || input.trim() != input
            || input.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return None;
        }
        let trimmed = input.strip_suffix('.').unwrap_or(input);
        let ascii = idna::domain_to_ascii(trimmed).ok()?.to_ascii_lowercase();
        if ascii.is_empty() || ascii.len() > 253 {
            return None;
        }
        let labels: Vec<_> = ascii.split('.').collect();
        if labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }) {
            return None;
        }
        Some(ascii)
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn domain(&self, id: DomainId) -> Option<&str> {
        self.domains.get(id as usize).map(|name| name.as_ref())
    }

    pub fn domain_id(&self, domain: &str) -> Option<DomainId> {
        let normalized = Self::normalize_domain(domain)?;
        self.domain_ids.get(normalized.as_str()).copied()
    }

    pub fn domains(&self) -> impl Iterator<Item = (DomainId, &str)> {
        self.domains
            .iter()
            .enumerate()
            .map(|(id, name)| (id as DomainId, name.as_ref()))
    }

    pub fn edge(&self, id: EdgeId) -> Option<&Edge> {
        self.edges.get(&id)
    }

    pub fn edge_between(&self, parent: &str, child: &str) -> Option<&Edge> {
        let parent = self.domain_id(parent)?;
        let child = self.domain_id(child)?;
        self.edge_ids
            .get(&(parent, child))
            .and_then(|id| self.edges.get(id))
    }

    pub fn edges(&self) -> impl Iterator<Item = &Edge> {
        self.edges.values()
    }

    pub fn parents(&self, domain: &str) -> Vec<&Edge> {
        self.domain_id(domain)
            .into_iter()
            .flat_map(|id| self.incoming[id as usize].iter())
            .filter_map(|edge_id| self.edges.get(edge_id))
            .collect()
    }

    pub fn children(&self, domain: &str) -> Vec<&Edge> {
        self.domain_id(domain)
            .into_iter()
            .flat_map(|id| self.outgoing[id as usize].iter())
            .filter_map(|edge_id| self.edges.get(edge_id))
            .collect()
    }

    pub fn record_activity(&mut self, domain: &str) -> Result<DomainId, GraphError> {
        let id = self.intern(domain)?;
        self.activity[id as usize] = self.activity[id as usize].saturating_add(1);
        self.total_activity = self.total_activity.saturating_add(1);
        Ok(id)
    }

    pub fn observe(
        &mut self,
        parent: &str,
        child: &str,
        edge_type: EdgeType,
        source: EvidenceSource,
        positive: bool,
        now: u64,
    ) -> Result<EdgeId, GraphError> {
        let parent_name = Self::normalize_domain(parent).ok_or(GraphError::InvalidDomain)?;
        let child_name = Self::normalize_domain(child).ok_or(GraphError::InvalidDomain)?;
        if parent_name == child_name {
            return Err(GraphError::InvalidDomain);
        }
        let parent_known = self.domain_ids.get(parent_name.as_str()).copied();
        let child_known = self.domain_ids.get(child_name.as_str()).copied();
        let new_nodes = parent_known.is_none() as usize + child_known.is_none() as usize;
        if self.domains.len().saturating_add(new_nodes) > self.config.max_nodes
            || self.domains.len().saturating_add(new_nodes) >= DomainId::MAX as usize
        {
            return Err(GraphError::TooManyNodes);
        }
        let existing_id = parent_known
            .zip(child_known)
            .and_then(|(parent, child)| self.edge_ids.get(&(parent, child)).copied());
        if existing_id.is_none() {
            if self.edges.len() >= self.config.max_edges {
                return Err(GraphError::TooManyEdges);
            }
            if parent_known
                .is_some_and(|id| self.outgoing[id as usize].len() >= self.config.max_children)
            {
                return Err(GraphError::TooManyChildren);
            }
            if child_known
                .is_some_and(|id| self.incoming[id as usize].len() >= self.config.max_parents)
            {
                return Err(GraphError::TooManyParents);
            }
        }
        let parent = self.intern(&parent_name)?;
        let child = self.intern(&child_name)?;
        let key = (parent, child);
        let id = if let Some(id) = existing_id {
            id
        } else {
            let id = self
                .next_edge_id
                .checked_add(1)
                .ok_or(GraphError::TooManyEdges)?;
            self.next_edge_id = id;
            self.edges.insert(
                id,
                Edge {
                    id,
                    parent,
                    child,
                    confidence: 0.0,
                    edge_types: BTreeSet::new(),
                    evidence_sources: BTreeSet::new(),
                    observations: 0,
                    positive_observations: 0,
                    negative_observations: 0,
                    first_seen: now,
                    last_seen: now,
                    last_updated: now,
                    status: EdgeStatus::Observed,
                    manually_confirmed: false,
                    manually_rejected: false,
                    pinned: false,
                    learning_locked: false,
                    pinned_confidence: None,
                },
            );
            self.edge_ids.insert(key, id);
            self.outgoing[parent as usize].push(id);
            self.incoming[child as usize].push(id);
            id
        };
        {
            let edge = self.edges.get_mut(&id).expect("edge index is consistent");
            if edge.learning_locked {
                return Ok(id);
            }
            edge.observations = edge.observations.saturating_add(1);
            if positive {
                edge.positive_observations = edge.positive_observations.saturating_add(1);
            } else {
                edge.negative_observations = edge.negative_observations.saturating_add(1);
            }
            edge.edge_types.insert(edge_type);
            edge.evidence_sources.insert(source);
            edge.last_seen = edge.last_seen.max(now);
            edge.last_updated = now;
        }
        let edge = self.edges.get(&id).expect("edge index is consistent");
        let confidence = edge
            .pinned_confidence
            .unwrap_or_else(|| self.edge_confidence(parent, child, edge));
        self.edges.get_mut(&id).unwrap().confidence = confidence;
        self.refresh_status(id);
        Ok(id)
    }

    pub fn confirm(&mut self, id: EdgeId) -> Result<(), GraphError> {
        let edge = self.edges.get_mut(&id).ok_or(GraphError::EdgeNotFound)?;
        edge.manually_confirmed = true;
        edge.manually_rejected = false;
        edge.learning_locked = true;
        edge.status = EdgeStatus::Confirmed;
        Ok(())
    }

    pub fn reject(&mut self, id: EdgeId) -> Result<(), GraphError> {
        let edge = self.edges.get_mut(&id).ok_or(GraphError::EdgeNotFound)?;
        edge.manually_confirmed = false;
        edge.manually_rejected = true;
        edge.learning_locked = true;
        edge.status = EdgeStatus::Rejected;
        Ok(())
    }

    pub fn pin(&mut self, id: EdgeId, confidence: f32) -> Result<(), GraphError> {
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(GraphError::InvalidConfidence);
        }
        let edge = self.edges.get_mut(&id).ok_or(GraphError::EdgeNotFound)?;
        edge.pinned = true;
        edge.learning_locked = true;
        edge.pinned_confidence = Some(confidence);
        edge.confidence = confidence;
        Ok(())
    }

    pub fn remove_edge(&mut self, id: EdgeId) -> Result<Edge, GraphError> {
        let edge = self.edges.remove(&id).ok_or(GraphError::EdgeNotFound)?;
        self.edge_ids.remove(&(edge.parent, edge.child));
        self.outgoing[edge.parent as usize].retain(|edge_id| *edge_id != id);
        self.incoming[edge.child as usize].retain(|edge_id| *edge_id != id);
        Ok(edge)
    }

    pub fn stats(&self) -> GraphStats {
        GraphStats {
            nodes: self.domains.len(),
            edges: self.edges.len(),
            trusted_edges: self
                .edges
                .values()
                .filter(|edge| edge.status == EdgeStatus::Trusted)
                .count(),
            confirmed_edges: self
                .edges
                .values()
                .filter(|edge| edge.status == EdgeStatus::Confirmed)
                .count(),
            rejected_edges: self
                .edges
                .values()
                .filter(|edge| edge.status == EdgeStatus::Rejected)
                .count(),
            activity_observations: self.total_activity,
        }
    }

    pub fn export(&self) -> String {
        let mut output = String::from("RPX-DDG\t1\n");
        for (id, domain) in self.domains() {
            let _ = writeln!(output, "N\t{id}\t{domain}\t{}", self.activity[id as usize]);
        }
        let mut edges: Vec<_> = self.edges.values().collect();
        edges.sort_by_key(|edge| edge.id);
        for edge in edges {
            let types = edge
                .edge_types
                .iter()
                .map(|kind| match kind {
                    EdgeType::DnsSequence => "dns-sequence",
                    EdgeType::Cname => "cname",
                    EdgeType::Temporal => "temporal",
                    EdgeType::Traffic => "traffic",
                    EdgeType::Manual => "manual",
                })
                .collect::<Vec<_>>()
                .join(",");
            let sources = edge
                .evidence_sources
                .iter()
                .map(|source| match source {
                    EvidenceSource::Dns => "dns",
                    EvidenceSource::Connection => "connection",
                    EvidenceSource::Sni => "sni",
                    EvidenceSource::HttpHost => "http-host",
                    EvidenceSource::FakeIp => "fake-ip",
                    EvidenceSource::Discovery => "discovery",
                    EvidenceSource::Manual => "manual",
                })
                .collect::<Vec<_>>()
                .join(",");
            let status = match edge.status {
                EdgeStatus::Observed => "observed",
                EdgeStatus::Candidate => "candidate",
                EdgeStatus::Suggested => "suggested",
                EdgeStatus::Trusted => "trusted",
                EdgeStatus::Confirmed => "confirmed",
                EdgeStatus::Rejected => "rejected",
                EdgeStatus::Expired => "expired",
                EdgeStatus::Conflict => "conflict",
            };
            let pinned_confidence = edge
                .pinned_confidence
                .map_or_else(|| "-".to_owned(), |value| format!("{value:.6}"));
            let _ = writeln!(
                output,
                "E\t{}\t{}\t{}\t{:.6}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                edge.id,
                edge.parent_domain(self),
                edge.child_domain(self),
                edge.confidence,
                edge.observations,
                edge.positive_observations,
                edge.negative_observations,
                edge.first_seen,
                edge.last_seen,
                edge.last_updated,
                status,
                u8::from(edge.manually_confirmed),
                u8::from(edge.manually_rejected),
                u8::from(edge.pinned),
                u8::from(edge.learning_locked),
                pinned_confidence,
                types,
                sources
            );
        }
        output
    }

    pub fn from_export(text: &str, config: GraphConfig) -> Result<Self, GraphError> {
        let mut lines = text.lines();
        if lines.next() != Some("RPX-DDG\t1") {
            return Err(GraphError::InvalidSnapshot);
        }
        let mut graph = Self::new(config);
        let mut reading_edges = false;
        for line in lines {
            let fields: Vec<_> = line.split('\t').collect();
            match fields.as_slice() {
                ["N", id, domain, activity] if !reading_edges => {
                    let id = id
                        .parse::<usize>()
                        .map_err(|_| GraphError::InvalidSnapshot)?;
                    let normalized =
                        Self::normalize_domain(domain).ok_or(GraphError::InvalidSnapshot)?;
                    if normalized != *domain || id != graph.domains.len() {
                        return Err(GraphError::InvalidSnapshot);
                    }
                    let activity = activity
                        .parse::<u64>()
                        .map_err(|_| GraphError::InvalidSnapshot)?;
                    let interned = graph.intern(domain)?;
                    graph.activity[interned as usize] = activity;
                    graph.total_activity = graph.total_activity.saturating_add(activity);
                }
                [
                    "E",
                    id,
                    parent,
                    child,
                    confidence,
                    observations,
                    positive,
                    negative,
                    first_seen,
                    last_seen,
                    last_updated,
                    status,
                    confirmed,
                    rejected,
                    pinned,
                    locked,
                    pinned_confidence,
                    types,
                    sources,
                ] => {
                    reading_edges = true;
                    let id = id
                        .parse::<EdgeId>()
                        .map_err(|_| GraphError::InvalidSnapshot)?;
                    let Some(parent) = graph.domain_id(parent) else {
                        return Err(GraphError::InvalidSnapshot);
                    };
                    let Some(child) = graph.domain_id(child) else {
                        return Err(GraphError::InvalidSnapshot);
                    };
                    let confidence = parse_confidence(confidence)?;
                    let observations = parse_num::<u64>(observations)?;
                    let positive_observations = parse_num::<u64>(positive)?;
                    let negative_observations = parse_num::<u64>(negative)?;
                    let first_seen = parse_num::<u64>(first_seen)?;
                    let last_seen = parse_num::<u64>(last_seen)?;
                    let last_updated = parse_num::<u64>(last_updated)?;
                    let status = match *status {
                        "observed" => EdgeStatus::Observed,
                        "candidate" => EdgeStatus::Candidate,
                        "suggested" => EdgeStatus::Suggested,
                        "trusted" => EdgeStatus::Trusted,
                        "confirmed" => EdgeStatus::Confirmed,
                        "rejected" => EdgeStatus::Rejected,
                        "expired" => EdgeStatus::Expired,
                        "conflict" => EdgeStatus::Conflict,
                        _ => return Err(GraphError::InvalidSnapshot),
                    };
                    let manually_confirmed = parse_bool(confirmed)?;
                    let manually_rejected = parse_bool(rejected)?;
                    let pinned = parse_bool(pinned)?;
                    let learning_locked = parse_bool(locked)?;
                    let pinned_confidence = if *pinned_confidence == "-" {
                        None
                    } else {
                        Some(parse_confidence(pinned_confidence)?)
                    };
                    let edge_types = parse_set(types, parse_edge_type)?;
                    let evidence_sources = parse_set(sources, parse_evidence_source)?;
                    if parent == child
                        || id == 0
                        || id == EdgeId::MAX
                        || graph.edges.contains_key(&id)
                        || graph.edge_ids.contains_key(&(parent, child))
                        || observations
                            != positive_observations.saturating_add(negative_observations)
                        || first_seen > last_seen
                        || edge_types.is_empty()
                        || evidence_sources.is_empty()
                        || manually_confirmed && manually_rejected
                        || pinned != pinned_confidence.is_some()
                        || manually_confirmed && status != EdgeStatus::Confirmed
                        || manually_rejected && status != EdgeStatus::Rejected
                    {
                        return Err(GraphError::InvalidSnapshot);
                    }
                    if graph.edges.len() >= graph.config.max_edges {
                        return Err(GraphError::TooManyEdges);
                    }
                    if graph.outgoing[parent as usize].len() >= graph.config.max_children {
                        return Err(GraphError::TooManyChildren);
                    }
                    if graph.incoming[child as usize].len() >= graph.config.max_parents {
                        return Err(GraphError::TooManyParents);
                    }
                    graph.edge_ids.insert((parent, child), id);
                    graph.outgoing[parent as usize].push(id);
                    graph.incoming[child as usize].push(id);
                    graph.edges.insert(
                        id,
                        Edge {
                            id,
                            parent,
                            child,
                            confidence,
                            edge_types,
                            evidence_sources,
                            observations,
                            positive_observations,
                            negative_observations,
                            first_seen,
                            last_seen,
                            last_updated,
                            status,
                            manually_confirmed,
                            manually_rejected,
                            pinned,
                            learning_locked,
                            pinned_confidence,
                        },
                    );
                    graph.next_edge_id = graph.next_edge_id.max(id);
                }
                _ => return Err(GraphError::InvalidSnapshot),
            }
        }
        Ok(graph)
    }

    /// Compiles accepted, bounded graph paths to an immutable-style lookup table.
    /// Domains with explicit rules or conflicting parent actions are deliberately omitted.
    pub fn compile_policies(&self, router: &Router, limits: CompileLimits) -> CompiledPolicies {
        let mut candidates: HashMap<DomainId, Vec<InheritedPolicy>> = HashMap::new();
        let mut visited_nodes = 0usize;
        let mut limited = false;

        for (root_id, root_name) in self.domains() {
            let Some(action) = router.domain_rule(root_name).cloned() else {
                continue;
            };
            let mut best = HashMap::<DomainId, f32>::new();
            let mut queue = VecDeque::from([(root_id, 0usize, 1.0f32, vec![root_id])]);
            best.insert(root_id, 1.0);
            while let Some((parent, depth, path_confidence, path)) = queue.pop_front() {
                if depth >= limits.max_depth {
                    continue;
                }
                for edge_id in &self.outgoing[parent as usize] {
                    let Some(edge) = self.edges.get(edge_id) else {
                        continue;
                    };
                    if !edge.supports_inheritance()
                        || edge.manually_rejected
                        || !(edge.manually_confirmed
                            || (edge.status == EdgeStatus::Trusted
                                && edge.observations >= self.config.min_observations
                                && edge.evidence_sources.len()
                                    >= self.config.min_independent_sources))
                    {
                        continue;
                    }
                    let edge_confidence = edge.path_confidence();
                    if edge_confidence * 1000.0 < f32::from(limits.min_edge_confidence) {
                        continue;
                    }
                    let next_confidence = path_confidence * edge_confidence;
                    if next_confidence * 1000.0 < f32::from(limits.min_path_confidence) {
                        continue;
                    }
                    if path.contains(&edge.child) {
                        continue;
                    }
                    if best
                        .get(&edge.child)
                        .is_some_and(|known| *known >= next_confidence)
                    {
                        continue;
                    }
                    if visited_nodes >= limits.max_visited_nodes {
                        limited = true;
                        break;
                    }
                    visited_nodes += 1;
                    best.insert(edge.child, next_confidence);
                    let mut next_path = path.clone();
                    next_path.push(edge.child);
                    let has_explicit_rule = self
                        .domain(edge.child)
                        .is_some_and(|name| router.domain_rule(name).is_some());
                    if edge.child != root_id && !has_explicit_rule {
                        candidates
                            .entry(edge.child)
                            .or_default()
                            .push(InheritedPolicy {
                                action: action.clone(),
                                root_domain: root_name.to_owned(),
                                confidence: next_confidence,
                                depth: depth + 1,
                                path: next_path
                                    .iter()
                                    .filter_map(|id| self.domain(*id).map(str::to_owned))
                                    .collect(),
                            });
                    }
                    if has_explicit_rule {
                        continue;
                    }
                    queue.push_back((edge.child, depth + 1, next_confidence, next_path));
                }
                if limited {
                    break;
                }
            }
            if limited {
                break;
            }
        }

        let mut policies = HashMap::new();
        let mut conflicts = Vec::new();
        let mut domains: Vec<_> = candidates.into_iter().collect();
        domains.sort_by_key(|(id, _)| *id);
        for (id, mut options) in domains {
            options.sort_by(|a, b| {
                b.confidence
                    .total_cmp(&a.confidence)
                    .then_with(|| a.depth.cmp(&b.depth))
                    .then_with(|| a.root_domain.cmp(&b.root_domain))
            });
            let action = &options[0].action;
            if options.iter().any(|option| &option.action != action) {
                if let Some(domain) = self.domain(id) {
                    conflicts.push(domain.to_owned());
                }
                continue;
            }
            if policies.len() >= limits.max_inherited_domains {
                limited = true;
                break;
            }
            if let Some(domain) = self.domain(id) {
                policies.insert(domain.to_owned(), options.remove(0));
            }
        }
        conflicts.sort();
        CompiledPolicies {
            policies,
            conflicts,
            visited_nodes,
            limited,
        }
    }

    fn intern(&mut self, domain: &str) -> Result<DomainId, GraphError> {
        let normalized = Self::normalize_domain(domain).ok_or(GraphError::InvalidDomain)?;
        if let Some(id) = self.domain_ids.get(normalized.as_str()) {
            return Ok(*id);
        }
        if self.domains.len() >= self.config.max_nodes
            || self.domains.len() >= DomainId::MAX as usize
        {
            return Err(GraphError::TooManyNodes);
        }
        let id = self.domains.len() as DomainId;
        let name: Arc<str> = normalized.into();
        self.domains.push(name.clone());
        self.domain_ids.insert(name, id);
        self.outgoing.push(Vec::new());
        self.incoming.push(Vec::new());
        self.activity.push(0);
        Ok(id)
    }

    fn edge_confidence(&self, parent: DomainId, child: DomainId, edge: &Edge) -> f32 {
        let trials = edge.observations as f64;
        if trials == 0.0
            || self.total_activity < self.config.min_observations.saturating_mul(2)
            || self.activity[parent as usize] < self.config.min_observations
            || self.activity[child as usize] < self.config.min_observations
        {
            return 0.0;
        }
        let successes = edge.positive_observations as f64;
        let observed = successes / trials;
        let z = 1.96;
        let denominator = 1.0 + z * z / trials;
        let center = observed + z * z / (2.0 * trials);
        let margin =
            z * ((observed * (1.0 - observed) / trials) + z * z / (4.0 * trials * trials)).sqrt();
        let conditional_lower = ((center - margin) / denominator).max(0.0);
        let baseline = self.activity[child as usize] as f64 / self.total_activity as f64;
        if baseline >= 1.0 {
            return 0.0;
        }
        ((conditional_lower - baseline) / (1.0 - baseline)).clamp(0.0, 1.0) as f32
    }

    fn refresh_status(&mut self, id: EdgeId) {
        let min_observations = self.config.min_observations;
        let min_sources = self.config.min_independent_sources;
        let candidate_threshold = self.config.candidate_threshold;
        let suggested_threshold = self.config.suggested_threshold;
        let trusted_threshold = self.config.trusted_threshold;
        let hysteresis = self.config.demotion_hysteresis;
        let edge = self.edges.get_mut(&id).expect("edge index is consistent");
        if edge.manually_confirmed {
            edge.status = EdgeStatus::Confirmed;
            return;
        }
        if edge.manually_rejected {
            edge.status = EdgeStatus::Rejected;
            return;
        }
        let enough = edge.observations >= min_observations;
        let confidence = edge.confidence;
        edge.status = match edge.status {
            EdgeStatus::Trusted if enough && confidence >= trusted_threshold - hysteresis => {
                EdgeStatus::Trusted
            }
            EdgeStatus::Suggested if enough && confidence >= suggested_threshold - hysteresis => {
                EdgeStatus::Suggested
            }
            EdgeStatus::Candidate if enough && confidence >= candidate_threshold - hysteresis => {
                EdgeStatus::Candidate
            }
            _ if !enough => EdgeStatus::Observed,
            _ if confidence >= trusted_threshold && edge.evidence_sources.len() >= min_sources => {
                EdgeStatus::Trusted
            }
            _ if confidence >= suggested_threshold => EdgeStatus::Suggested,
            _ if confidence >= candidate_threshold => EdgeStatus::Candidate,
            _ => EdgeStatus::Observed,
        };
    }
}

fn parse_num<T: std::str::FromStr>(input: &str) -> Result<T, GraphError> {
    input.parse().map_err(|_| GraphError::InvalidSnapshot)
}

fn parse_confidence(input: &str) -> Result<f32, GraphError> {
    let value = parse_num::<f32>(input)?;
    if value.is_finite() && (0.0..=1.0).contains(&value) {
        Ok(value)
    } else {
        Err(GraphError::InvalidSnapshot)
    }
}

fn parse_bool(input: &str) -> Result<bool, GraphError> {
    match input {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(GraphError::InvalidSnapshot),
    }
}

fn parse_set<T: Ord + Clone>(
    input: &str,
    mut parse: impl FnMut(&str) -> Option<T>,
) -> Result<BTreeSet<T>, GraphError> {
    let values: Option<Vec<_>> = input.split(',').map(&mut parse).collect();
    let values = values.ok_or(GraphError::InvalidSnapshot)?;
    let result: BTreeSet<_> = values.iter().cloned().collect();
    if values.is_empty() || result.len() != values.len() {
        return Err(GraphError::InvalidSnapshot);
    }
    Ok(result)
}

fn parse_edge_type(input: &str) -> Option<EdgeType> {
    match input {
        "dns-sequence" => Some(EdgeType::DnsSequence),
        "cname" => Some(EdgeType::Cname),
        "temporal" => Some(EdgeType::Temporal),
        "traffic" => Some(EdgeType::Traffic),
        "manual" => Some(EdgeType::Manual),
        _ => None,
    }
}

fn parse_evidence_source(input: &str) -> Option<EvidenceSource> {
    match input {
        "dns" => Some(EvidenceSource::Dns),
        "connection" => Some(EvidenceSource::Connection),
        "sni" => Some(EvidenceSource::Sni),
        "http-host" => Some(EvidenceSource::HttpHost),
        "fake-ip" => Some(EvidenceSource::FakeIp),
        "discovery" => Some(EvidenceSource::Discovery),
        "manual" => Some(EvidenceSource::Manual),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct InheritedPolicy {
    pub action: Action,
    pub root_domain: String,
    pub confidence: f32,
    pub depth: usize,
    pub path: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CompiledPolicies {
    pub policies: HashMap<String, InheritedPolicy>,
    pub conflicts: Vec<String>,
    pub visited_nodes: usize,
    pub limited: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manually_confirmed(graph: &mut DomainDependencyGraph, parent: &str, child: &str) -> EdgeId {
        let id = graph
            .observe(
                parent,
                child,
                EdgeType::Manual,
                EvidenceSource::Manual,
                true,
                1,
            )
            .unwrap();
        graph.confirm(id).unwrap();
        id
    }

    #[test]
    fn normalizes_case_trailing_dot_and_idn() {
        assert_eq!(
            DomainDependencyGraph::normalize_domain("BÜCHER.Example.").as_deref(),
            Some("xn--bcher-kva.example")
        );
        assert_eq!(
            DomainDependencyGraph::normalize_domain("bad..example"),
            None
        );
    }

    #[test]
    fn graph_is_bounded_and_indexes_both_directions() {
        let mut graph = DomainDependencyGraph::new(GraphConfig {
            max_nodes: 3,
            max_edges: 1,
            ..GraphConfig::default()
        });
        let edge = graph
            .observe(
                "root.example",
                "child.example",
                EdgeType::Traffic,
                EvidenceSource::Connection,
                true,
                10,
            )
            .unwrap();
        assert_eq!(graph.parents("child.example")[0].id, edge);
        assert_eq!(graph.children("root.example")[0].id, edge);
        assert_eq!(
            graph.observe(
                "root.example",
                "other.example",
                EdgeType::Traffic,
                EvidenceSource::Connection,
                true,
                11,
            ),
            Err(GraphError::TooManyEdges)
        );
    }

    #[test]
    fn one_observation_is_not_trusted_and_negative_evidence_reduces_score() {
        let mut graph = DomainDependencyGraph::default();
        let id = graph
            .observe(
                "root.example",
                "child.example",
                EdgeType::Traffic,
                EvidenceSource::Connection,
                true,
                1,
            )
            .unwrap();
        assert_ne!(graph.edge(id).unwrap().status, EdgeStatus::Trusted);
        for i in 2..12 {
            graph.record_activity("root.example").unwrap();
            graph.record_activity("unrelated.example").unwrap();
            graph.record_activity("child.example").unwrap();
            graph
                .observe(
                    "root.example",
                    "child.example",
                    EdgeType::Traffic,
                    EvidenceSource::Connection,
                    i % 2 == 0,
                    i,
                )
                .unwrap();
        }
        assert!(graph.edge(id).unwrap().negative_observations > 0);
        assert!(graph.edge(id).unwrap().confidence < 0.5);
    }

    #[test]
    fn manual_decisions_override_learning_and_can_be_removed() {
        let mut graph = DomainDependencyGraph::default();
        let id = manually_confirmed(&mut graph, "a.example", "b.example");
        let confidence = graph.edge(id).unwrap().confidence;
        for i in 2..20 {
            graph
                .observe(
                    "a.example",
                    "b.example",
                    EdgeType::Traffic,
                    EvidenceSource::Connection,
                    false,
                    i,
                )
                .unwrap();
        }
        assert_eq!(graph.edge(id).unwrap().status, EdgeStatus::Confirmed);
        assert_eq!(graph.edge(id).unwrap().confidence, confidence);
        graph.remove_edge(id).unwrap();
        assert!(graph.edge_between("a.example", "b.example").is_none());
    }

    #[test]
    fn snapshot_roundtrip_preserves_manual_edge_and_rejects_corruption() {
        let mut graph = DomainDependencyGraph::default();
        graph.record_activity("a.example").unwrap();
        let id = manually_confirmed(&mut graph, "a.example", "b.example");
        graph.pin(id, 0.97).unwrap();
        let snapshot = graph.export();
        let restored =
            DomainDependencyGraph::from_export(&snapshot, GraphConfig::default()).unwrap();
        let edge = restored.edge(id).unwrap();
        assert_eq!(edge.status, EdgeStatus::Confirmed);
        assert_eq!(edge.confidence, 0.97);
        assert_eq!(restored.stats(), graph.stats());
        assert!(
            DomainDependencyGraph::from_export(
                &snapshot.replace("confirmed", "mangled"),
                GraphConfig::default()
            )
            .is_err()
        );
    }

    #[test]
    fn compiler_inherits_bounded_manual_paths_but_explicit_rules_win() {
        let mut graph = DomainDependencyGraph::default();
        manually_confirmed(&mut graph, "a.example", "b.example");
        manually_confirmed(&mut graph, "b.example", "c.example");
        manually_confirmed(&mut graph, "c.example", "d.example");
        let router =
            Router::parse("DOMAIN,a.example,proxy\nDOMAIN,c.example,DIRECT\nMATCH,DIRECT").unwrap();
        let compiled = graph.compile_policies(
            &router,
            CompileLimits {
                max_depth: 3,
                min_edge_confidence: 900,
                min_path_confidence: 900,
                ..CompileLimits::default()
            },
        );
        assert_eq!(
            compiled.policies["b.example"].action,
            Action::Outbound("proxy".into())
        );
        assert!(!compiled.policies.contains_key("c.example"));
        assert_eq!(compiled.policies["d.example"].action, Action::Direct);
        assert_eq!(
            compiled.policies["d.example"].path,
            ["c.example", "d.example"]
        );
    }

    #[test]
    fn shared_domain_with_conflicting_root_actions_is_not_inherited() {
        let mut graph = DomainDependencyGraph::default();
        manually_confirmed(&mut graph, "a.example", "shared.example");
        manually_confirmed(&mut graph, "b.example", "shared.example");
        let router =
            Router::parse("DOMAIN,a.example,proxy\nDOMAIN,b.example,DIRECT\nMATCH,DIRECT").unwrap();
        let compiled = graph.compile_policies(&router, CompileLimits::default());
        assert!(!compiled.policies.contains_key("shared.example"));
        assert_eq!(compiled.conflicts, ["shared.example"]);
    }

    #[test]
    fn cycles_and_non_transitive_dns_edges_do_not_spread_policy() {
        let mut graph = DomainDependencyGraph::default();
        manually_confirmed(&mut graph, "a.example", "b.example");
        manually_confirmed(&mut graph, "b.example", "a.example");
        graph
            .observe(
                "b.example",
                "c.example",
                EdgeType::Cname,
                EvidenceSource::Dns,
                true,
                1,
            )
            .and_then(|id| graph.confirm(id))
            .unwrap();
        let router = Router::parse("DOMAIN,a.example,proxy\nMATCH,DIRECT").unwrap();
        let compiled = graph.compile_policies(&router, CompileLimits::default());
        assert!(compiled.policies.contains_key("b.example"));
        assert!(!compiled.policies.contains_key("c.example"));
    }
}
