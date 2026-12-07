use super::*;

const MAX_DEPTH: usize = 16;
const MAX_CONDITIONS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Operator {
    And,
    Or,
    Not,
}

impl Operator {
    pub(super) fn parse(kind: &str) -> Option<Self> {
        match kind {
            "AND" => Some(Self::And),
            "OR" => Some(Self::Or),
            "NOT" => Some(Self::Not),
            _ => None,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::And => "AND",
            Self::Or => "OR",
            Self::Not => "NOT",
        }
    }
}

pub(super) struct RuleSpec<'a> {
    pub line: usize,
    pub condition: Predicate<'a>,
    pub action: &'a str,
}

pub(super) struct Predicate<'a> {
    pub(super) kind: String,
    pub(super) payload: &'a str,
    pub(super) no_resolve: bool,
    pub(super) children: Vec<Self>,
}

impl<'a> RuleSpec<'a> {
    pub(super) fn parse(text: &'a str) -> Result<Vec<Self>, ParseError> {
        text.lines()
            .enumerate()
            .filter_map(|(i, raw)| {
                let text = raw.split('#').next().unwrap_or("").trim();
                (!text.is_empty()).then(|| {
                    let line = i + 1;
                    let err = |msg: &str| ParseError {
                        line,
                        msg: msg.into(),
                    };
                    let (kind, rest) = text.split_once(',').ok_or_else(|| err("missing action"))?;
                    let kind = kind.trim().to_ascii_uppercase();
                    let fields = if Operator::parse(&kind).is_some() {
                        fields(rest).map_err(err)?
                    } else {
                        rest.split(',').map(str::trim).collect()
                    };
                    let (payload, action, flag) = match (kind.as_str(), fields.as_slice()) {
                        ("MATCH", [action]) => ("", *action, None),
                        ("MATCH", _) => return Err(err("MATCH takes one argument: the action")),
                        (_, [payload, action]) => (*payload, *action, None),
                        (_, [payload, action, flag]) => (*payload, *action, Some(*flag)),
                        _ => return Err(err("expected TYPE,VALUE,ACTION")),
                    };
                    if action.is_empty() || (kind != "MATCH" && payload.is_empty()) {
                        return Err(err("empty value or action"));
                    }
                    validate_flag(&kind, flag).map_err(err)?;
                    let mut left = MAX_CONDITIONS;
                    let condition = Predicate::parse(kind, payload, flag.is_some(), 0, &mut left)
                        .map_err(|msg| err(&msg))?;
                    Ok(Self {
                        line,
                        condition,
                        action,
                    })
                })
            })
            .collect()
    }
}

impl<'a> Predicate<'a> {
    fn parse(
        kind: String,
        payload: &'a str,
        no_resolve: bool,
        depth: usize,
        left: &mut usize,
    ) -> Result<Self, String> {
        if depth > MAX_DEPTH || *left == 0 {
            return Err(format!(
                "rule exceeds {MAX_DEPTH} levels or {MAX_CONDITIONS} conditions"
            ));
        }
        *left -= 1;
        let mut children = Vec::new();
        if let Some(op) = Operator::parse(&kind) {
            let terms = fields(unwrap_parens(payload)?).map_err(str::to_owned)?;
            if (op == Operator::Not && terms.len() != 1) || (op != Operator::Not && terms.len() < 2)
            {
                return Err(format!(
                    "{kind} expects {}",
                    if op == Operator::Not {
                        "one condition"
                    } else {
                        "at least two conditions"
                    }
                ));
            }
            for (i, term) in terms.iter().enumerate() {
                let child = Self::parse_clause(
                    unwrap_parens(term).map_err(str::to_owned)?,
                    depth + 1,
                    left,
                )
                .map_err(|error| format!("{kind} condition {}: {error}", i + 1))?;
                children.push(child);
            }
        }
        Ok(Self {
            kind,
            payload,
            no_resolve,
            children,
        })
    }

    pub(super) fn parse_clause(
        text: &'a str,
        depth: usize,
        left: &mut usize,
    ) -> Result<Self, String> {
        let (kind, rest) = text.split_once(',').ok_or("expected TYPE,VALUE")?;
        let kind = kind.trim().to_ascii_uppercase();
        if kind == "MATCH" {
            return Err("MATCH is only valid as a top-level rule".into());
        }
        let fields = if Operator::parse(&kind).is_some() {
            fields(rest)?
        } else if kind == "PROCESS-NAME-REGEX" {
            vec![rest.trim()]
        } else {
            rest.split(',').map(str::trim).collect()
        };
        let (payload, flag) = match fields.as_slice() {
            [payload] if !payload.is_empty() => (*payload, None),
            [payload, flag] if !payload.is_empty() => (*payload, Some(*flag)),
            _ => return Err("expected TYPE,VALUE in condition".into()),
        };
        validate_flag(&kind, flag)?;
        Self::parse(kind, payload, flag.is_some(), depth, left)
    }

    pub(super) fn provider_entry(text: &'a str) -> Result<Self, String> {
        let mut left = MAX_CONDITIONS;
        Self::parse_clause(text, 0, &mut left)
    }

    pub(super) fn display_payload(&self) -> Box<str> {
        if self.no_resolve {
            format!("{},no-resolve", self.payload).into_boxed_str()
        } else {
            self.payload.into()
        }
    }

    pub(super) fn references(&self, refs: &mut RuleReferences, location: &str) {
        refs.add(&self.kind, self.payload, location);
        for (i, child) in self.children.iter().enumerate() {
            child.references(
                refs,
                &format!("{location}: {} condition {}", self.kind, i + 1),
            );
        }
    }

    pub(super) fn compile(&self) -> Result<CompiledRule, String> {
        if let Some(op) = Operator::parse(&self.kind) {
            let children = self
                .children
                .iter()
                .enumerate()
                .map(|(i, child)| {
                    Ok(Condition {
                        payload: child.display_payload(),
                        rule: child.compile().map_err(|error| {
                            format!("{} condition {}: {error}", op.name(), i + 1)
                        })?,
                    })
                })
                .collect::<Result<_, String>>()?;
            return Ok(CompiledRule::Logic(op, children));
        }
        let value = self.payload;
        let lower = || {
            value
                .trim_matches('.')
                .to_ascii_lowercase()
                .into_boxed_str()
        };
        Ok(match self.kind.as_str() {
            "DOMAIN" => CompiledRule::Domain(lower()),
            "DOMAIN-SUFFIX" => CompiledRule::DomainSuffix(lower()),
            "DOMAIN-KEYWORD" => CompiledRule::DomainKeyword(lower()),
            "DOMAIN-REGEX" => CompiledRule::DomainRegex(
                regex::RegexBuilder::new(value)
                    .size_limit(256 * 1024)
                    .nest_limit(32)
                    .build()
                    .map_err(|_| "invalid or oversized domain regex")?,
            ),
            "DEVICE-GROUP" => CompiledRule::DeviceGroup(lower()),
            "INTERFACE" => CompiledRule::Interface(lower()),
            "SERVICE" => CompiledRule::Service(lower()),
            "TIME-RANGE" => {
                let parse = |value: &str| -> Option<u16> {
                    let (hour, minute) = value.split_once(':')?;
                    let hour = hour.parse::<u16>().ok()?;
                    let minute = minute.parse::<u16>().ok()?;
                    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
                };
                let (start, end) = value
                    .split_once('-')
                    .ok_or("time range must be HH:MM-HH:MM UTC")?;
                CompiledRule::TimeRange(
                    parse(start).ok_or("invalid start time")?,
                    parse(end).ok_or("invalid end time")?,
                )
            }
            "IP-CIDR" | "IP-CIDR6" => CompiledRule::IpCidr(Cidr::parse(value).ok_or("bad CIDR")?),
            "SRC-IP-CIDR" | "SRC-IP-CIDR6" => {
                CompiledRule::SourceIpCidr(Cidr::parse(value).ok_or("bad source CIDR")?)
            }
            "DST-PORT" | "PORT" => CompiledRule::DestinationPort(
                value
                    .split('/')
                    .map(|range| PortRange::parse(range).ok_or("bad destination port"))
                    .collect::<Result<_, _>>()?,
            ),
            "SRC-PORT" => CompiledRule::SourcePort(
                value
                    .split('/')
                    .map(|range| PortRange::parse(range).ok_or("bad source port"))
                    .collect::<Result<_, _>>()?,
            ),
            "PROCESS-NAME-REGEX" => CompiledRule::ProcessNameRegex(
                regex::RegexBuilder::new(value)
                    .size_limit(256 * 1024)
                    .build()
                    .map_err(|_| "invalid process name regex")?,
            ),
            "NETWORK" => CompiledRule::Network(lower()),
            "DEVICE" => CompiledRule::Device(lower()),
            "GEOIP" => CompiledRule::GeoIp(lower()),
            "GEOSITE" => CompiledRule::GeoSite(lower()),
            "ASN" | "IP-ASN" => {
                let upper = value.to_ascii_uppercase();
                let asn = upper
                    .strip_prefix("AS")
                    .unwrap_or(&upper)
                    .parse()
                    .map_err(|_| "bad ASN")?;
                CompiledRule::Asn(asn)
            }
            "RULE-SET" => CompiledRule::RuleSet(lower()),
            "MATCH" => CompiledRule::Match,
            _ => return Err(format!("unknown rule type {}", self.kind)),
        })
    }
}

fn validate_flag(kind: &str, flag: Option<&str>) -> Result<(), &'static str> {
    match flag {
        None => Ok(()),
        Some("no-resolve")
            if matches!(
                kind,
                "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "ASN" | "IP-ASN" | "RULE-SET"
            ) =>
        {
            Ok(())
        }
        _ => Err("unsupported rule parameter"),
    }
}

fn unwrap_parens(text: &str) -> Result<&str, &'static str> {
    text.strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'))
        .ok_or("expected parenthesized condition")
}

fn fields(text: &str) -> Result<Vec<&str>, &'static str> {
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or("unexpected closing parenthesis")?
            }
            b',' if depth == 0 => {
                fields.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err("missing closing parenthesis");
    }
    fields.push(text[start..].trim());
    Ok(fields)
}

#[derive(Clone, Debug)]
pub struct Condition {
    pub(super) payload: Box<str>,
    pub(super) rule: CompiledRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionStatus {
    Matched,
    Missed,
    MissingData,
    Skipped,
}

impl ConditionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Missed => "missed",
            Self::MissingData => "missing_data",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainCondition {
    pub kind: &'static str,
    pub payload: String,
    pub status: ConditionStatus,
    pub children: Vec<Self>,
}

impl Condition {
    pub(super) fn skipped(&self) -> ExplainCondition {
        let children = match &self.rule {
            CompiledRule::Logic(_, children) => children.iter().map(Self::skipped).collect(),
            _ => Vec::new(),
        };
        ExplainCondition {
            kind: self.rule.name(),
            payload: self.payload.to_string(),
            status: ConditionStatus::Skipped,
            children,
        }
    }
}

impl CompiledRule {
    pub(super) fn evaluate(
        &self,
        router: &Router,
        ctx: &RouteContext<'_>,
        trace: Option<&mut Vec<ExplainCondition>>,
    ) -> ConditionStatus {
        use ConditionStatus::*;
        if let Self::Logic(op, children) = self {
            let mut trace = trace;
            let mut result = match op {
                Operator::And | Operator::Not => Matched,
                Operator::Or => Missed,
            };
            let mut short_circuit = false;
            for child in children {
                if short_circuit {
                    if let Some(trace) = trace.as_deref_mut() {
                        trace.push(child.skipped());
                        continue;
                    }
                    break;
                }
                let mut descendants = Vec::new();
                let status =
                    child
                        .rule
                        .evaluate(router, ctx, trace.is_some().then_some(&mut descendants));
                if let Some(trace) = trace.as_deref_mut() {
                    trace.push(ExplainCondition {
                        kind: child.rule.name(),
                        payload: child.payload.to_string(),
                        status,
                        children: descendants,
                    });
                }
                match (op, status) {
                    (Operator::Not, Matched) | (Operator::And, Missed) => {
                        result = Missed;
                        short_circuit = true;
                    }
                    (Operator::Or, Matched) => {
                        result = Matched;
                        short_circuit = true;
                    }
                    (_, MissingData) => result = MissingData,
                    _ => {}
                }
            }
            return result;
        }

        if self.matches(ctx) {
            return Matched;
        }
        match self {
            Self::GeoIp(key) => router.geoip_matchers.get(key).map_or_else(
                || available(ctx.destination_ip.is_some() || !ctx.geoip.is_empty()),
                |matcher| matcher.evaluate(router, ctx),
            ),
            Self::Asn(asn) => router.asn_matchers.get(asn).map_or_else(
                || available(ctx.destination_ip.is_some() || !ctx.asn.is_empty()),
                |matcher| matcher.evaluate(router, ctx),
            ),
            Self::GeoSite(key) => router.geosite_matchers.get(key).map_or_else(
                || available(ctx.domain.is_some() || !ctx.geosite.is_empty()),
                |matcher| matcher.evaluate(router, ctx),
            ),
            Self::RuleSet(key) => router.provider_matchers.get(key).map_or_else(
                || {
                    available(
                        ctx.domain.is_some()
                            || ctx.destination_ip.is_some()
                            || !ctx.rule_sets.is_empty(),
                    )
                },
                |matcher| matcher.evaluate_entries(router, ctx, trace),
            ),
            Self::Domain(_)
            | Self::DomainSuffix(_)
            | Self::DomainKeyword(_)
            | Self::DomainRegex(_) => available(ctx.domain.is_some()),
            Self::IpCidr(_) => available(ctx.destination_ip.is_some()),
            Self::SourceIpCidr(_) => available(ctx.source_ip.is_some()),
            Self::DestinationPort(_) => available(ctx.destination_port.is_some()),
            Self::SourcePort(_) => available(ctx.source_port.is_some()),
            Self::Network(_) => available(ctx.network.is_some()),
            Self::Device(_) => available(ctx.device.is_some()),
            Self::DeviceGroup(_) => available(!ctx.device_groups.is_empty()),
            Self::Interface(_) => available(ctx.interface.is_some()),
            Self::Service(_) => available(ctx.service.is_some()),
            Self::TimeRange(..) => available(ctx.utc_minute.is_some()),
            Self::ProcessNameRegex(_) => available(ctx.process_name.is_some()),
            _ => Missed,
        }
    }

    pub(super) fn uses_domain(&self, router: &Router) -> bool {
        match self {
            Self::Domain(_)
            | Self::DomainSuffix(_)
            | Self::DomainKeyword(_)
            | Self::DomainRegex(_)
            | Self::GeoSite(_) => true,
            Self::RuleSet(key) => router.provider_matchers.get(key).is_some_and(|source| {
                source.has_domains
                    || source
                        .entries
                        .iter()
                        .any(|entry| entry.rule.uses_domain(router))
            }),
            Self::Logic(_, children) => children.iter().any(|child| child.rule.uses_domain(router)),
            _ => false,
        }
    }
}

fn available(available: bool) -> ConditionStatus {
    if available {
        ConditionStatus::Missed
    } else {
        ConditionStatus::MissingData
    }
}
