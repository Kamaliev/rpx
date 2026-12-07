use super::*;

#[test]
fn generated_indexes_preserve_the_linear_first_match_oracle() {
    let mut rules = Vec::new();
    for index in 0..768 {
        let value = index % 128;
        let predicate = match index % 9 {
            0 => format!("DOMAIN,host{value}.example.test"),
            1 => format!("DOMAIN-SUFFIX,host{value}.example.test"),
            2 => format!("DOMAIN-KEYWORD,keyword{value}-"),
            3 => format!("IP-CIDR,10.0.{value}.0/24"),
            4 => format!("SRC-IP-CIDR,192.0.{value}.0/24"),
            5 => format!("IP-CIDR6,2001:db8:{value:x}::/48"),
            6 => format!("DST-PORT,{}-{}", value * 100, value * 100 + 150),
            7 => format!("SRC-PORT,{}-{}", value * 100, value * 100 + 150),
            _ => format!("AND,((DOMAIN-SUFFIX,host{value}.example.test),(NOT,((NETWORK,udp))))"),
        };
        rules.push(format!("{predicate},node-{index}"));
    }
    rules.push("MATCH,REJECT".into());
    let router = Router::parse(&rules.join("\n")).unwrap();
    let mut random = 0x1234_5678u64;
    for iteration in 0..10_000 {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        let value = (random % 160) as u16;
        let domain = match iteration % 3 {
            0 => format!("X.HOST{value}.EXAMPLE.TEST."),
            1 => format!("keyword{value}-example.test"),
            _ => format!("host{value}.example.test"),
        };
        let destination_ip = if random & 1 == 0 {
            format!("10.0.{value}.123").parse().unwrap()
        } else {
            format!("2001:db8:{value:x}::123").parse().unwrap()
        };
        let context = RouteContext {
            domain: (random & 2 == 0).then_some(domain.as_str()),
            destination_ip: (random & 4 == 0).then_some(destination_ip),
            source_ip: (random & 8 == 0).then(|| format!("192.0.{value}.10").parse().unwrap()),
            destination_port: (random & 16 == 0).then_some(value * 100 + 100),
            source_port: (random & 32 == 0).then_some(value * 100 + 50),
            network: (random & 64 == 0).then_some(if random & 128 == 0 { "tcp" } else { "udp" }),
            ..Default::default()
        };
        let expected = router
            .raw
            .iter()
            .position(|rule| rule.evaluate(&router, &context, None) == ConditionStatus::Matched);
        assert_eq!(
            router.classify(&context).1,
            expected,
            "iteration {iteration}: {context:?}"
        );
    }
}

#[test]
fn overlapping_port_intervals_match_reference_for_every_port() {
    let entries = [
        (PortRange { start: 0, end: 100 }, 5),
        (PortRange { start: 20, end: 80 }, 3),
        (
            PortRange {
                start: 50,
                end: 150,
            },
            3,
        ),
        (
            PortRange {
                start: 100,
                end: 65535,
            },
            9,
        ),
        (
            PortRange {
                start: 65535,
                end: 65535,
            },
            0,
        ),
    ];
    let index = index::PortIndex::from_entries(&entries);
    for port in 0..=u16::MAX {
        let expected = entries
            .iter()
            .filter(|(range, _)| range.contains(Some(port)))
            .map(|(_, index)| *index)
            .min();
        assert_eq!(index.lookup(Some(port)), expected, "port {port}");
    }
    assert_eq!(index.lookup(None), None);
}

#[test]
fn imported_clash_and_declarative_priorities_preserve_order_and_dns_anchors() {
    let text = "AND,((DOMAIN-SUFFIX,example.test),(NOT,((DOMAIN,ads.example.test)))),proxy\nDOMAIN-SUFFIX,example.test,REJECT\nIP-CIDR,10.0.0.0/8,DIRECT,no-resolve\nMATCH,REJECT";
    let legacy = Router::parse(text).unwrap();
    let policies = Router::import_clash_rules(text).unwrap();
    let imported =
        Router::compile_policies(&policies, Action::Direct, &Sources::default()).unwrap();
    for domain in ["www.example.test", "ads.example.test", "other.test"] {
        assert_eq!(legacy.route_domain(domain), imported.route_domain(domain));
        assert_eq!(legacy.domain_rule(domain), imported.domain_rule(domain));
    }
    assert_eq!(
        imported.domain_rule("www.example.test"),
        Some(&Action::Outbound("proxy".into()))
    );
    let rules = [
        PolicyRule {
            id: "low".into(),
            priority: 1,
            condition: MatchExpression::leaf("MATCH", ""),
            action: Action::Direct,
        },
        PolicyRule {
            id: "first".into(),
            priority: 10,
            condition: MatchExpression::leaf("MATCH", ""),
            action: Action::Reject,
        },
        PolicyRule {
            id: "tie".into(),
            priority: 10,
            condition: MatchExpression::leaf("MATCH", ""),
            action: Action::Direct,
        },
    ];
    let router = Router::compile_policies(&rules, Action::Direct, &Sources::default()).unwrap();
    assert_eq!(router.route(&RouteContext::default()), Action::Reject);
    assert_eq!(router.policy_metadata(0), Some(("first", 10)));
    assert_eq!(router.policy_metadata(1), Some(("tie", 10)));
    assert_eq!(router.policy_metadata(2), Some(("low", 1)));
}

#[test]
fn terminal_validation_covers_parsed_programmatic_and_default_actions() {
    for (text, line) in [
        ("MATCH,DROP", 1),
        ("MATCH,proxy", 1),
        ("MATCH,node:dedicated", 1),
        ("MATCH,strict", 1),
        ("DOMAIN,ok.test,DIRECT\nMATCH,REJECT\nMATCH,proxy", 3),
    ] {
        let error = Router::parse(text).err().unwrap();
        assert_eq!(error.line, line, "{text}");
        assert_eq!(error.msg, "terminal action must be DIRECT or REJECT");
    }

    for action in [
        Action::Drop,
        Action::Outbound("proxy".into()),
        Action::Outbound("node:dedicated".into()),
        Action::Strict("dedicated".into()),
    ] {
        let rules = [
            PolicyRule {
                id: "first".into(),
                priority: 0,
                condition: MatchExpression::leaf("DOMAIN", "ok.test"),
                action: Action::Direct,
            },
            PolicyRule {
                id: "terminal".into(),
                priority: 0,
                condition: MatchExpression::leaf("MATCH", ""),
                action,
            },
        ];
        let error = Router::compile_policies(&rules, Action::Direct, &Sources::default())
            .err()
            .unwrap();
        assert!(error.starts_with("rules line 2:"), "{error}");
        assert!(
            error.contains("terminal action must be DIRECT or REJECT"),
            "{error}"
        );
    }

    for default in [
        Action::Drop,
        Action::Outbound("proxy".into()),
        Action::Outbound("node:dedicated".into()),
        Action::Strict("dedicated".into()),
    ] {
        let error = Router::compile_policies(&[], default, &Sources::default())
            .err()
            .unwrap();
        assert_eq!(error, "terminal action must be DIRECT or REJECT");
    }

    for (text, expected) in [
        ("MATCH,DIRECT", Action::Direct),
        ("MATCH,REJECT", Action::Reject),
    ] {
        let router = Router::parse(text).unwrap();
        let context = RouteContext::default();
        assert_eq!(router.route(&context), expected);
        let explanation = router.route_explain(&context);
        assert_eq!(explanation.action, expected);
        assert_eq!(explanation.selected_rule, Some(0));
        assert_eq!(explanation.source, DecisionSource::Rule);
        assert_eq!(explanation.steps[0].line, 1);
        assert!(explanation.steps[0].selected);
    }
}

#[test]
fn overlapping_policies_are_stable_and_explain_original_rule_lines() {
    let rules = [
        PolicyRule {
            id: "low".into(),
            priority: 0,
            condition: MatchExpression::leaf("MATCH", ""),
            action: Action::Direct,
        },
        PolicyRule {
            id: "broad".into(),
            priority: 5,
            condition: MatchExpression::leaf("DOMAIN-SUFFIX", "example.test"),
            action: Action::Outbound("proxy".into()),
        },
        PolicyRule {
            id: "first".into(),
            priority: 10,
            condition: MatchExpression::leaf("DOMAIN", "api.example.test"),
            action: Action::Direct,
        },
        PolicyRule {
            id: "tie".into(),
            priority: 10,
            condition: MatchExpression::leaf("DOMAIN", "api.example.test"),
            action: Action::Reject,
        },
    ];
    let router = Router::compile_policies(&rules, Action::Reject, &Sources::default()).unwrap();
    for (index, expected) in [("first", 10), ("tie", 10), ("broad", 5), ("low", 0)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(router.policy_metadata(index), Some(expected));
    }

    let exact = RouteContext {
        domain: Some("api.example.test"),
        ..Default::default()
    };
    assert_eq!(router.route(&exact), Action::Direct);
    let explanation = router.route_explain(&exact);
    assert_eq!(explanation.action, Action::Direct);
    assert_eq!(explanation.selected_rule, Some(0));
    assert_eq!(explanation.source, DecisionSource::Rule);
    assert_eq!(explanation.steps[0].line, 3);

    let broad = RouteContext {
        domain: Some("www.example.test"),
        ..Default::default()
    };
    assert_eq!(router.route(&broad), Action::Outbound("proxy".into()));
    let explanation = router.route_explain(&broad);
    assert_eq!(explanation.selected_rule, Some(2));
    assert_eq!(explanation.source, DecisionSource::Rule);
    assert_eq!(explanation.steps[2].line, 2);

    let explanation = router.route_explain(&RouteContext::default());
    assert_eq!(explanation.action, Action::Direct);
    assert_eq!(explanation.selected_rule, Some(3));
    assert_eq!(explanation.source, DecisionSource::Rule);
    assert_eq!(explanation.steps[3].line, 1);
}

#[test]
fn nonterminal_outbound_strict_and_device_actions_remain_valid() {
    let rules = [
        PolicyRule {
            id: "outbound".into(),
            priority: 0,
            condition: MatchExpression::leaf("DOMAIN", "outbound.test"),
            action: Action::Outbound("proxy".into()),
        },
        PolicyRule {
            id: "strict".into(),
            priority: 0,
            condition: MatchExpression::leaf("DOMAIN", "strict.test"),
            action: Action::Strict("dedicated".into()),
        },
        PolicyRule {
            id: "terminal".into(),
            priority: 0,
            condition: MatchExpression::leaf("MATCH", ""),
            action: Action::Reject,
        },
    ];
    let router = Router::compile_policies(&rules, Action::Direct, &Sources::default()).unwrap();
    assert_eq!(
        router.route_domain("outbound.test"),
        Action::Outbound("proxy".into())
    );
    assert_eq!(
        router.route_domain("strict.test"),
        Action::Strict("dedicated".into())
    );
    assert_eq!(router.route_domain("other.test"), Action::Reject);

    let mut devices = Router::parse("MATCH,DIRECT").unwrap();
    devices
        .set_device_policies([("tv".into(), "node:dedicated".into())])
        .unwrap();
    assert_eq!(
        devices.route(&RouteContext {
            device: Some("tv"),
            ..Default::default()
        }),
        Action::Outbound("node:dedicated".into())
    );
}

#[test]
fn context_definitions_are_used_by_runtime_and_explanation() {
    let mut router = Router::parse(
        "AND,((DEVICE-GROUP,kids),(SERVICE,video),(TIME-RANGE,22:00-06:00)),REJECT\nMATCH,DIRECT",
    )
    .unwrap();
    router
        .set_context_definitions(
            &[("kids".into(), vec!["AA:BB:CC:DD:EE:FF".into()])],
            &[(
                "video".into(),
                MatchExpression::leaf("DOMAIN-SUFFIX", "video.test"),
            )],
            &Sources::default(),
        )
        .unwrap();
    let context = RouteContext {
        device: Some("aa:bb:cc:dd:ee:ff"),
        domain: Some("a.video.test"),
        utc_minute: Some(23 * 60),
        ..Default::default()
    };
    assert_eq!(router.route(&context), Action::Reject);
    assert_eq!(router.route_explain(&context).action, Action::Reject);
    assert_eq!(
        router.route(&RouteContext {
            utc_minute: Some(12 * 60),
            ..context
        }),
        Action::Direct
    );
    assert!(
        router
            .set_context_definitions(
                &[],
                &[("loop".into(), MatchExpression::leaf("SERVICE", "loop"))],
                &Sources::default()
            )
            .is_err()
    );
}

#[test]
fn strict_publication_retires_inflight_snapshots_and_revokes_registered_flows() {
    use std::sync::atomic::AtomicBool;
    let live = Live::new(Router::all(Action::Direct));
    let old = live.get();
    live.set_inherited_policies([("a.test".into(), Action::Direct)]);
    let inherited = live.get();
    let revoked = Arc::new(AtomicBool::new(false));
    let flag = revoked.clone();
    live.set_flow_revoker(move || {
        flag.store(true, Ordering::SeqCst);
    });
    let mut strict = Router::all(Action::Direct);
    strict
        .set_egress_rules(
            &[EgressRule {
                id: "lock".into(),
                node: "fixed".into(),
                condition: MatchExpression::leaf("MATCH", ""),
                block_ipv6: true,
            }],
            &Sources::default(),
        )
        .unwrap();
    let lease = old.admit().unwrap();
    let writer = live.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        tx.send(()).unwrap();
        writer.set(strict);
    });
    rx.recv().unwrap();
    assert!(!revoked.load(Ordering::SeqCst));
    drop(lease);
    thread.join().unwrap();
    assert!(revoked.load(Ordering::SeqCst));
    assert!(old.admit().is_none());
    assert!(inherited.admit().is_none());
    assert!(live.get().admit().is_some());
    assert!(live.rollback().unwrap().admit().is_some());
    assert!(
        old.admit().is_none(),
        "rollback must not reactivate retired in-flight admissions"
    );
}
