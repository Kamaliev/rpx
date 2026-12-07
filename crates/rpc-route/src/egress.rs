use super::*;

#[derive(Clone, Debug)]
pub struct MatchExpression {
    pub kind: String,
    pub value: String,
    pub children: Vec<Self>,
    pub no_resolve: bool,
}

impl MatchExpression {
    pub fn leaf(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            value: value.into(),
            children: Vec::new(),
            no_resolve: false,
        }
    }

    fn predicate(
        &self,
        depth: usize,
        remaining: &mut usize,
    ) -> Result<conditions::Predicate<'_>, String> {
        if depth > 16 || *remaining == 0 {
            return Err("match exceeds 16 levels or 256 conditions".into());
        }
        *remaining -= 1;
        let kind = self.kind.to_ascii_uppercase();
        if let Some(operator) = Operator::parse(&kind) {
            if (operator == Operator::Not && self.children.len() != 1)
                || self.children.is_empty()
                || !self.value.is_empty()
            {
                return Err("invalid logical expression".into());
            }
        } else if !self.children.is_empty() || (kind != "MATCH" && self.value.is_empty()) {
            return Err("invalid leaf expression".into());
        }
        Ok(conditions::Predicate {
            kind,
            payload: &self.value,
            no_resolve: self.no_resolve,
            children: self
                .children
                .iter()
                .map(|child| child.predicate(depth + 1, remaining))
                .collect::<Result<_, _>>()?,
        })
    }

    pub fn references(&self) -> Result<RuleReferences, String> {
        let mut references = RuleReferences::default();
        self.predicate(0, &mut 256)?
            .references(&mut references, "policy match");
        Ok(references)
    }

    pub(super) fn compile(&self) -> Result<CompiledRule, String> {
        self.predicate(0, &mut 256)?.compile()
    }
}

#[derive(Clone, Debug)]
pub struct EgressRule {
    pub id: String,
    pub node: String,
    pub condition: MatchExpression,
    pub block_ipv6: bool,
}

#[derive(Clone, Debug)]
pub struct PolicyRule {
    pub id: String,
    pub priority: i32,
    pub condition: MatchExpression,
    pub action: Action,
}

impl Router {
    pub fn import_clash_rules(text: &str) -> Result<Vec<PolicyRule>, String> {
        fn owned(predicate: conditions::Predicate<'_>) -> MatchExpression {
            MatchExpression {
                kind: predicate.kind,
                value: if predicate.children.is_empty() {
                    predicate.payload.into()
                } else {
                    String::new()
                },
                children: predicate.children.into_iter().map(owned).collect(),
                no_resolve: predicate.no_resolve,
            }
        }
        let specs = RuleSpec::parse(text).map_err(|error| error.to_string())?;
        if specs.len() > 100_000 {
            return Err("at most 100000 imported rules are supported".into());
        }
        Ok(specs
            .into_iter()
            .map(|spec| PolicyRule {
                id: format!("clash-line-{}", spec.line),
                priority: 0,
                condition: owned(spec.condition),
                action: Action::parse(spec.action),
            })
            .collect())
    }

    pub fn compile_policies(
        rules: &[PolicyRule],
        default: Action,
        sources: &Sources,
    ) -> Result<Self, String> {
        if rules.len() > 100_000 {
            return Err("at most 100000 policies are supported".into());
        }
        default.validate_terminal()?;
        let mut order: Vec<_> = rules.iter().enumerate().collect();
        order.sort_by_key(|(index, rule)| (std::cmp::Reverse(rule.priority), *index));
        let mut ids = std::collections::HashSet::new();
        for (_, rule) in &order {
            if rule.id.is_empty() || !ids.insert(&rule.id) {
                return Err("policies require unique nonempty IDs".into());
            }
        }
        let predicates = order
            .iter()
            .map(|(_, rule)| rule.condition.predicate(0, &mut 256))
            .collect::<Result<Vec<_>, _>>()?;
        for (condition, (index, rule)) in predicates.iter().zip(order.iter().copied()) {
            if condition.kind == "MATCH" {
                rule.action
                    .validate_terminal()
                    .map_err(|msg| ParseError {
                        line: index + 1,
                        msg,
                    })
                    .map_err(|error| error.to_string())?;
            }
        }
        let actions: Vec<_> = order
            .iter()
            .map(|(_, rule)| match &rule.action {
                Action::Direct => "DIRECT".to_owned(),
                Action::Reject => "REJECT".to_owned(),
                Action::Drop => "DROP".to_owned(),
                Action::Outbound(name) => name.to_string(),
                Action::Strict(_) => "REJECT".to_owned(),
            })
            .collect();
        let specs = predicates
            .into_iter()
            .zip(&actions)
            .enumerate()
            .map(|(index, (condition, action))| RuleSpec {
                line: order[index].0 + 1,
                condition,
                action,
            })
            .collect();
        let mut router = Self::compile(specs, sources).map_err(|error| error.to_string())?;
        for (index, (_, rule)) in order.into_iter().enumerate() {
            if router.actions[index] != rule.action {
                router.actions[index] = rule.action.clone();
            }
            router
                .policy_metadata
                .push((rule.id.clone().into_boxed_str(), rule.priority));
        }
        router.implicit_default = Some(default);
        Ok(router)
    }
}

#[derive(Clone)]
pub(super) struct MandatoryRule {
    id: Box<str>,
    node: Box<str>,
    condition: CompiledRule,
    block_ipv6: bool,
}

pub(super) struct MandatoryDecision<'a> {
    pub action: Action,
    pub id: &'a str,
    pub status: ConditionStatus,
    pub reason: &'static str,
}

impl Router {
    pub fn set_egress_rules(
        &mut self,
        rules: &[EgressRule],
        sources: &Sources,
    ) -> Result<(), String> {
        if rules.len() > 256 {
            return Err("at most 256 mandatory egress policies are supported".into());
        }
        let mut ids = std::collections::HashSet::new();
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            if rule.id.is_empty() || !ids.insert(&rule.id) || rule.node.is_empty() {
                return Err("mandatory policy requires unique ID and node identity".into());
            }
            let condition = rule.condition.compile()?;
            self.prepare_source_matchers(&condition, sources)?;
            compiled.push(MandatoryRule {
                id: rule.id.clone().into_boxed_str(),
                node: rule.node.clone().into_boxed_str(),
                condition,
                block_ipv6: rule.block_ipv6,
            });
        }
        self.needs_time |= compiled.iter().any(|rule| rule.condition.uses_time());
        self.mandatory = compiled;
        Ok(())
    }

    pub fn has_egress_rules(&self) -> bool {
        !self.mandatory.is_empty()
    }

    pub(super) fn mandatory_decision(
        &self,
        context: &RouteContext<'_>,
    ) -> Option<MandatoryDecision<'_>> {
        let mut selected: Option<&MandatoryRule> = None;
        let mut canonical = context.clone();
        canonical.source_ip = context.source_ip.map(|ip| ip.to_canonical());
        canonical.destination_ip = context.destination_ip.map(|ip| ip.to_canonical());
        for rule in &self.mandatory {
            match rule.condition.evaluate(self, &canonical, None) {
                ConditionStatus::Missed | ConditionStatus::Skipped => continue,
                ConditionStatus::MissingData => {
                    return Some(MandatoryDecision {
                        action: Action::Reject,
                        id: &rule.id,
                        status: ConditionStatus::MissingData,
                        reason: "mandatory policy needs unavailable flow metadata",
                    });
                }
                ConditionStatus::Matched => {}
            }
            if rule.block_ipv6 && canonical.destination_ip.is_some_and(|ip| ip.is_ipv6()) {
                return Some(MandatoryDecision {
                    action: Action::Reject,
                    id: &rule.id,
                    status: ConditionStatus::Matched,
                    reason: "IPv6 is prohibited by the mandatory egress policy",
                });
            }
            if let Some(previous) = selected {
                if previous.node != rule.node {
                    return Some(MandatoryDecision {
                        action: Action::Reject,
                        id: &rule.id,
                        status: ConditionStatus::Matched,
                        reason: "matching mandatory policies require conflicting node identities",
                    });
                }
            } else {
                selected = Some(rule);
            }
        }
        selected.map(|rule| MandatoryDecision {
            action: Action::Strict(rule.node.to_string()),
            id: rule.id.as_ref(),
            status: ConditionStatus::Matched,
            reason: "exact pinned node required; alternate egress prohibited",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(node: &str) -> EgressRule {
        EgressRule {
            id: node.into(),
            node: node.into(),
            condition: MatchExpression::leaf("SRC-IP-CIDR", "192.0.2.2/32"),
            block_ipv6: true,
        }
    }

    #[test]
    fn mandatory_policies_precede_device_learning_and_manual_routes() {
        let mut router = Router::parse("MATCH,DIRECT").unwrap();
        router
            .set_device_policies([("strict-test-device".into(), "DIRECT".into())])
            .unwrap();
        router
            .set_egress_rules(&[rule("dedicated")], &Sources::default())
            .unwrap();
        temporary::set(
            "strict-test-device",
            Action::Direct,
            std::time::Duration::from_secs(10),
        );
        let context = RouteContext {
            source_ip: Some("192.0.2.2".parse().unwrap()),
            device: Some("strict-test-device"),
            ..Default::default()
        };
        assert_eq!(router.route(&context), Action::Strict("dedicated".into()));
        assert_eq!(
            router.route_explain(&context).source,
            DecisionSource::Strict
        );
        temporary::clear("strict-test-device");
        assert_eq!(
            router.route(&RouteContext {
                source_ip: Some("192.0.2.3".parse().unwrap()),
                ..context
            }),
            Action::Direct
        );
    }

    #[test]
    fn conflicts_missing_context_and_ipv6_fail_closed() {
        let mut router = Router::all(Action::Direct);
        router
            .set_egress_rules(&[rule("first"), rule("second")], &Sources::default())
            .unwrap();
        let context = RouteContext {
            source_ip: Some("192.0.2.2".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(router.route(&context), Action::Reject);
        assert_eq!(router.route(&RouteContext::default()), Action::Reject);
        router
            .set_egress_rules(&[rule("first")], &Sources::default())
            .unwrap();
        assert_eq!(
            router.route(&RouteContext {
                destination_ip: Some("2001:db8::1".parse().unwrap()),
                ..context
            }),
            Action::Reject
        );
    }
}
