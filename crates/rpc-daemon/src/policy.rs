use rpc_net::egress::GuardSpec;
use rpc_route::{Action, EgressRule, MatchExpression, PolicyRule, Router, RuleReferences, Sources};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

pub struct Document {
    pub rules: Vec<PolicyRule>,
    pub default: Action,
    pub egress: Vec<EgressRule>,
    pub guards: Vec<GuardSpec>,
    pub probes: Vec<(String, std::net::SocketAddr, String)>,
    pub device_groups: Vec<(String, Vec<String>)>,
    pub services: Vec<(String, MatchExpression)>,
}

fn object<'a>(
    value: &'a Value,
    allowed: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, String> {
    let fields = value.as_object().ok_or("expected mapping")?;
    if let Some(key) = fields.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unknown policy field {key:?}"));
    }
    Ok(fields)
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .ok_or_else(|| format!("{key} must be a nonempty string of at most 4096 bytes"))
}

fn expression(
    value: &Value,
    depth: usize,
    remaining: &mut usize,
) -> Result<MatchExpression, String> {
    if depth > 16 || *remaining == 0 {
        return Err("match complexity limit exceeded".into());
    }
    *remaining -= 1;
    let fields = value
        .as_object()
        .filter(|fields| fields.len() == 1)
        .ok_or("match must contain exactly one predicate or logical operator")?;
    let (key, value) = fields.iter().next().unwrap();
    if key == "no_resolve" {
        let mut condition = expression(value, depth + 1, remaining)?;
        if ![
            "IP-CIDR",
            "IP-CIDR6",
            "SRC-IP-CIDR",
            "GEOIP",
            "ASN",
            "RULE-SET",
        ]
        .contains(&condition.kind.to_ascii_uppercase().as_str())
        {
            return Err("no_resolve requires an IP/source predicate".into());
        }
        condition.no_resolve = true;
        return Ok(condition);
    }
    let kind = match key.as_str() {
        "all" => "AND",
        "any" => "OR",
        "not" => "NOT",
        _ => "",
    };
    if !kind.is_empty() {
        let children = if kind == "NOT" {
            vec![expression(value, depth + 1, remaining)?]
        } else {
            let values = value
                .as_array()
                .filter(|values| !values.is_empty())
                .ok_or("all/any require a nonempty list")?;
            values
                .iter()
                .map(|value| expression(value, depth + 1, remaining))
                .collect::<Result<_, _>>()?
        };
        Ok(MatchExpression {
            kind: kind.into(),
            value: String::new(),
            children,
            no_resolve: false,
        })
    } else {
        let scalar = match value {
            Value::String(value) => value.clone(),
            Value::Number(value) => value.to_string(),
            _ => return Err(format!("predicate {key:?} requires a scalar")),
        };
        Ok(MatchExpression::leaf(key.replace('_', "-"), scalar))
    }
}

fn action(value: &Value) -> Result<Action, String> {
    object(value, &["type", "target"])?;
    Ok(match string(value, "type")?.to_ascii_lowercase().as_str() {
        "direct" => Action::Direct,
        "reject" => Action::Reject,
        "drop" => {
            return Err("DROP is unsupported in v2: transparent TCP cannot be silently dropped after userspace acceptance, and explicit proxies require a protocol response; use reject".into());
        }
        "node" => {
            let node = string(value, "target")?;
            rpc_net::node::NodeId::parse(node)?;
            Action::Outbound(format!("node:{node}").into())
        }
        "group" => Action::Outbound(string(value, "target")?.into()),
        "strict" => Action::Strict(string(value, "target")?.into()),
        _ => return Err("action type must be direct, reject, drop, node, group or strict".into()),
    })
}

impl Document {
    pub fn validate_outbounds(&self, outbounds: &rpc_net::serve::Outbounds) -> Result<(), String> {
        for rule in &self.rules {
            if let Action::Outbound(name) = &rule.action
                && !outbounds.contains(name)
            {
                return Err(format!(
                    "policy {:?} references missing outbound {name:?}",
                    rule.id
                ));
            }
        }
        for guard in &self.guards {
            if outbounds.node_ids.target(&guard.node).is_none() {
                return Err(format!(
                    "policy references undeclared node ID {:?}",
                    guard.node
                ));
            }
        }
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 16 * 1024 * 1024 {
            return Err("policy file exceeds 16 MiB".into());
        }
        let mut options = serde_saphyr::Options::default();
        options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
        let budget = options.budget.get_or_insert_with(Default::default);
        budget.max_depth = 48;
        budget.max_documents = 1;
        budget.max_nodes = 2_000_000;
        budget.max_events = 4_000_000;
        budget.max_aliases = 0;
        budget.max_total_scalar_bytes = 16 * 1024 * 1024;
        let value: Value = serde_saphyr::from_str_with_options(text, options)
            .map_err(|error| error.to_string())?;
        object(
            &value,
            &[
                "version",
                "default",
                "rules",
                "egress_policies",
                "device_groups",
                "services",
            ],
        )?;
        if value["version"].as_u64() != Some(2) {
            return Err("policy version must be 2".into());
        }
        let default = if value["default"].is_null() {
            Action::Direct
        } else {
            action(&value["default"])?
        };
        default.validate_terminal()?;
        let rules = value["rules"].as_array().ok_or("rules must be a list")?;
        if rules.len() > 100_000 {
            return Err("at most 100000 rules are supported".into());
        }
        let mut document = Self {
            rules: Vec::new(),
            default,
            egress: Vec::new(),
            guards: Vec::new(),
            probes: Vec::new(),
            device_groups: Vec::new(),
            services: Vec::new(),
        };
        if let Some(groups) = value.get("device_groups") {
            let groups = groups
                .as_object()
                .filter(|groups| groups.len() <= 256)
                .ok_or("device_groups must map at most 256 group names to device lists")?;
            for (name, devices) in groups {
                let devices = devices
                    .as_array()
                    .filter(|devices| devices.len() <= 4096)
                    .ok_or("device group requires a bounded device list")?
                    .iter()
                    .map(|device| {
                        device
                            .as_str()
                            .map(str::to_owned)
                            .ok_or("device group member must be a string")
                    })
                    .collect::<Result<_, _>>()?;
                document.device_groups.push((name.clone(), devices));
            }
        }
        if let Some(services) = value.get("services") {
            let services = services
                .as_array()
                .filter(|services| services.len() <= 256)
                .ok_or("services must contain at most 256 definitions")?;
            for service in services {
                object(service, &["name", "match"])?;
                document.services.push((
                    string(service, "name")?.into(),
                    expression(&service["match"], 0, &mut 256)?,
                ));
            }
        }
        let mut ids = std::collections::HashSet::new();
        for rule in rules {
            object(
                rule,
                &["id", "name", "enabled", "priority", "match", "action"],
            )?;
            let id = string(rule, "id")?;
            if !ids.insert(id) {
                return Err(format!("duplicate policy ID {id:?}"));
            }
            if rule.get("enabled").is_some_and(|value| !value.is_boolean()) {
                return Err("enabled must be boolean".into());
            }
            let priority = match rule.get("priority") {
                None => 0,
                Some(priority) => priority
                    .as_i64()
                    .and_then(|priority| i32::try_from(priority).ok())
                    .ok_or("priority must be a signed 32-bit integer")?,
            };
            let condition = expression(&rule["match"], 0, &mut 256)?;
            let action = action(&rule["action"])?;
            if condition.kind.eq_ignore_ascii_case("MATCH") {
                action
                    .validate_terminal()
                    .map_err(|error| format!("policy {id:?}: {error}"))?;
            }
            if rule["enabled"].as_bool() != Some(false) {
                document.rules.push(PolicyRule {
                    id: id.into(),
                    priority,
                    condition,
                    action,
                });
            }
        }
        if let Some(policies) = value.get("egress_policies") {
            let policies = policies
                .as_array()
                .filter(|policies| policies.len() <= 256)
                .ok_or("egress_policies must contain at most 256 entries")?;
            for policy in policies {
                object(
                    policy,
                    &[
                        "id",
                        "name",
                        "enabled",
                        "match",
                        "node",
                        "endpoint",
                        "expected_public_ips",
                        "verification_ttl_seconds",
                        "verification_url",
                        "ipv6",
                    ],
                )?;
                let id = string(policy, "id")?;
                if !ids.insert(id) {
                    return Err(format!("duplicate policy ID {id:?}"));
                }
                if policy
                    .get("enabled")
                    .is_some_and(|value| !value.is_boolean())
                {
                    return Err("enabled must be boolean".into());
                }
                if policy["enabled"].as_bool() == Some(false) {
                    continue;
                }
                let node = string(policy, "node")?;
                rpc_net::node::NodeId::parse(node)?;
                let endpoint = string(policy, "endpoint")?
                    .parse()
                    .map_err(|_| "endpoint must be numeric IP:PORT")?;
                let expected_ips = policy["expected_public_ips"]
                    .as_array()
                    .filter(|ips| !ips.is_empty() && ips.len() <= 16)
                    .ok_or("expected_public_ips must contain 1–16 addresses")?
                    .iter()
                    .map(|ip| {
                        ip.as_str()
                            .ok_or("public IP must be a string")?
                            .parse()
                            .map_err(|_| "invalid public IP")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let ttl = policy
                    .get("verification_ttl_seconds")
                    .map_or(Ok(120), |ttl| {
                        ttl.as_u64()
                            .filter(|ttl| (5..=86400).contains(ttl))
                            .ok_or("verification TTL must be 5–86400 seconds")
                    })?;
                if policy["ipv6"].as_str().unwrap_or("block") != "block" {
                    return Err("IPv6 currently requires explicit block mode".into());
                }
                if expected_ips
                    .iter()
                    .any(|ip: &std::net::IpAddr| !ip.is_ipv4())
                {
                    return Err(
                        "IPv6 egress verification is unavailable while ipv6 mode is block".into(),
                    );
                }
                let url = string(policy, "verification_url")?;
                let url = url.strip_prefix("http://").ok_or("verification_url currently requires http://NUMERIC_IP:PORT/PATH; response is observational, not an absolute egress guarantee")?;
                let (authority, path) = url
                    .split_once('/')
                    .ok_or("verification_url requires a path")?;
                let probe = authority
                    .parse()
                    .map_err(|_| "verification endpoint must be numeric IP:PORT")?;
                if path.len() > 1024
                    || path
                        .bytes()
                        .any(|byte| byte.is_ascii_control() || byte == b' ')
                {
                    return Err("invalid verification path".into());
                }
                let condition = expression(&policy["match"], 0, &mut 256)?;
                document.egress.push(EgressRule {
                    id: id.into(),
                    node: node.into(),
                    condition,
                    block_ipv6: true,
                });
                document
                    .probes
                    .push((node.into(), probe, format!("/{path}")));
                document.guards.push(GuardSpec {
                    node: node.into(),
                    endpoint,
                    expected_ips,
                    ttl: Duration::from_secs(ttl),
                    mark: 0x61000000 + document.guards.len() as u32,
                    block_ipv6: true,
                    verification_url: string(policy, "verification_url")?.into(),
                });
            }
        }
        rpc_net::egress::EgressGuards::compile(&document.guards)?;
        for rule in &document.rules {
            if let Action::Strict(node) = &rule.action {
                if !document.guards.iter().any(|guard| &guard.node == node) {
                    return Err(format!(
                        "strict action references unconfigured locked node {node:?}"
                    ));
                }
                document.egress.push(EgressRule {
                    id: format!("rule:{}", rule.id),
                    node: node.clone(),
                    condition: rule.condition.clone(),
                    block_ipv6: true,
                });
            }
        }
        Ok(document)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        Self::parse(&read_text(path)?)
    }

    pub fn references(&self) -> Result<RuleReferences, String> {
        let mut references = RuleReferences::default();
        for condition in self
            .rules
            .iter()
            .map(|rule| &rule.condition)
            .chain(self.egress.iter().map(|rule| &rule.condition))
            .chain(self.services.iter().map(|(_, condition)| condition))
        {
            references.extend(&condition.references()?);
        }
        Ok(references)
    }

    pub fn router(&self, sources: &Sources) -> Result<Router, String> {
        let mut router = Router::compile_policies(&self.rules, self.default.clone(), sources)?;
        router.set_egress_rules(&self.egress, sources)?;
        router.set_context_definitions(&self.device_groups, &self.services, sources)?;
        Ok(router)
    }
}

pub fn read_text(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(|error| error.to_string())?
        .take(16 * 1024 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    if text.len() > 16 * 1024 * 1024 {
        return Err("policy file exceeds 16 MiB".into());
    }
    Ok(text)
}

pub fn import_clash(text: &str) -> Result<String, String> {
    if text.len() > 16 * 1024 * 1024 {
        return Err("Clash import exceeds 16 MiB".into());
    }
    let rules_text =
        if text.trim_start().starts_with("rules:") || text.trim_start().starts_with('{') {
            let mut options = serde_saphyr::Options::default();
            options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
            let budget = options.budget.get_or_insert_with(Default::default);
            budget.max_aliases = 0;
            budget.max_depth = 24;
            budget.max_nodes = 300_000;
            let value: Value = serde_saphyr::from_str_with_options(text, options)
                .map_err(|error| error.to_string())?;
            object(&value, &["rules"])?;
            value["rules"]
                .as_array()
                .filter(|rules| rules.len() <= 100_000)
                .ok_or("Clash rules must be a list")?
                .iter()
                .map(|rule| rule.as_str().ok_or("Clash rules must be strings"))
                .collect::<Result<Vec<_>, _>>()?
                .join("\n")
        } else {
            text.to_owned()
        };
    fn condition(value: &MatchExpression) -> Value {
        let key = match value.kind.as_str() {
            "AND" => "all".into(),
            "OR" => "any".into(),
            "NOT" => "not".into(),
            _ => value.kind.to_ascii_lowercase().replace('-', "_"),
        };
        let payload = if value.kind == "NOT" {
            condition(&value.children[0])
        } else if !value.children.is_empty() {
            Value::Array(value.children.iter().map(condition).collect())
        } else {
            Value::String(value.value.clone())
        };
        let mut fields = serde_json::Map::new();
        fields.insert(key, payload);
        let result = Value::Object(fields);
        if value.no_resolve {
            serde_json::json!({"no_resolve": result})
        } else {
            result
        }
    }
    let rules = Router::import_clash_rules(&rules_text)?.into_iter().map(|rule| {
        let action = match rule.action {
            Action::Direct => serde_json::json!({"type": "direct"}),
            Action::Reject => serde_json::json!({"type": "reject"}),
            Action::Drop => serde_json::json!({"type": "drop"}),
            Action::Outbound(name) => serde_json::json!({"type": "group", "target": name.as_ref()}),
            Action::Strict(node) => serde_json::json!({"type": "strict", "target": node}),
        };
        serde_json::json!({"id": rule.id, "enabled": true, "priority": rule.priority, "match": condition(&rule.condition), "action": action})
    }).collect::<Vec<_>>();
    let result = serde_json::to_string_pretty(
        &serde_json::json!({"version": 2, "default": {"type": "direct"}, "rules": rules}),
    )
    .map_err(|error| error.to_string())?;
    Document::parse(&result)?;
    Ok(result)
}

pub fn persist(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nonce = rpc_platform::random_bytes::<8>().map_err(|error| error.to_string())?;
    let nonce = u64::from_ne_bytes(nonce);
    let temporary = parent.join(format!(".rpx-policies-{}-{nonce:016x}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map_err(|error| format!("persisting policy document: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn yaml_priorities_and_nested_predicates_reuse_compiled_router() {
        let document = Document::parse("version: 2\ndefault: {type: reject}\nrules:\n - id: low\n   priority: 1\n   match: {domain_suffix: example.test}\n   action: {type: direct}\n - id: high\n   priority: 9\n   match: {all: [{domain_suffix: example.test}, {not: {network: udp}}]}\n   action: {type: group, target: proxy}\n").unwrap();
        let router = document.router(&Sources::default()).unwrap();
        let matched = rpc_route::RouteContext {
            domain: Some("a.example.test"),
            network: Some("tcp"),
            ..Default::default()
        };
        assert_eq!(router.route(&matched), Action::Outbound("proxy".into()));
        let explanation = router.route_explain(&matched);
        assert_eq!(explanation.selected_rule, Some(0));
        assert_eq!(explanation.source, rpc_route::DecisionSource::Rule);
        assert_eq!(explanation.steps[0].line, 2);
        let unmatched = rpc_route::RouteContext::default();
        assert_eq!(router.route(&unmatched), Action::Reject);
        let explanation = router.route_explain(&unmatched);
        assert_eq!(explanation.action, Action::Reject);
        assert_eq!(explanation.selected_rule, None);
        assert_eq!(explanation.source, rpc_route::DecisionSource::Default);
        assert!(Document::parse("version: 2\nrules: []\nunknown: true").is_err());
        assert!(Document::parse("version: 2\nversion: 2\nrules: []").is_err());
    }

    #[test]
    fn equal_priority_overlaps_keep_declaration_order_and_rule_lines() {
        let document = Document::parse(
            "version: 2\ndefault: {type: reject}\nrules:\n - id: first\n   priority: 7\n   match: {domain_suffix: example.test}\n   action: {type: direct}\n - id: tie\n   priority: 7\n   match: {domain: api.example.test}\n   action: {type: reject}\n",
        )
        .unwrap();
        let router = document.router(&Sources::default()).unwrap();
        assert_eq!(router.policy_metadata(0), Some(("first", 7)));
        assert_eq!(router.policy_metadata(1), Some(("tie", 7)));
        let context = rpc_route::RouteContext {
            domain: Some("api.example.test"),
            ..Default::default()
        };
        assert_eq!(router.route(&context), Action::Direct);
        let explanation = router.route_explain(&context);
        assert_eq!(explanation.selected_rule, Some(0));
        assert_eq!(explanation.source, rpc_route::DecisionSource::Rule);
        assert_eq!(explanation.steps[0].line, 1);
        assert_eq!(
            router.route(&rpc_route::RouteContext::default()),
            Action::Reject
        );
    }

    #[test]
    fn v2_terminal_contract_rejects_invalid_defaults_and_match_actions() {
        for default in [
            "{type: drop}",
            "{type: node, target: dedicated}",
            "{type: group, target: proxy}",
            "{type: strict, target: dedicated}",
        ] {
            let text = format!("version: 2\ndefault: {default}\nrules: []\n");
            let error = Document::parse(&text).err().unwrap();
            assert!(
                error.contains("DROP is unsupported")
                    || error.contains("terminal action must be DIRECT or REJECT"),
                "{default}: {error}"
            );
        }

        for action in [
            "{type: node, target: dedicated}",
            "{type: group, target: proxy}",
            "{type: strict, target: dedicated}",
        ] {
            let text = format!(
                "version: 2\nrules:\n - id: terminal\n   match: {{match: ''}}\n   action: {action}\n"
            );
            let error = Document::parse(&text).err().unwrap();
            assert!(error.contains("policy \"terminal\""), "{error}");
            assert!(
                error.contains("terminal action must be DIRECT or REJECT"),
                "{error}"
            );
        }
        assert!(
            import_clash("MATCH,proxy")
                .unwrap_err()
                .contains("terminal action must be DIRECT or REJECT")
        );
        assert!(import_clash("MATCH,REJECT").is_ok());
    }

    #[test]
    fn drop_is_rejected_for_defaults_rules_and_clash_import() {
        let default = Document::parse("version: 2\ndefault: {type: drop}\nrules: []");
        assert!(default.err().unwrap().contains("DROP is unsupported"));
        let rule = Document::parse(
            "version: 2\nrules:\n - id: blackhole\n   match: {network: tcp}\n   action: {type: drop}\n",
        );
        assert!(rule.err().unwrap().contains("DROP is unsupported"));
        assert!(
            import_clash("MATCH,DROP")
                .unwrap_err()
                .contains("DROP is unsupported")
        );
        assert!(Document::parse("version: 2\ndefault: {type: reject}\nrules: []").is_ok());
    }
}
