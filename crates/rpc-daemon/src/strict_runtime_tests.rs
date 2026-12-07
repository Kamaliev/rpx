use crate::{config::Config, policy::Document, strict_runtime};
use rpc_net::serve::{NamedOutbound, Outbounds, ProxyGroup, ProxyGroupKind};
use rpc_route::{Action, Live, Sources};
use std::collections::HashMap;
use std::net::{TcpListener, UdpSocket};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Boot certification is tested separately; this fixture exercises real runtime transports
/// and the kernel guard only inside a disposable network namespace.
#[test]
#[ignore = "scripts/test-strict-daemon-netns.sh supplies the isolated namespace and peers"]
fn namespace_daemon() {
    assert_eq!(std::env::var("RPX_DISPOSABLE_LINUX").as_deref(), Ok("1"));
    assert_ne!(
        std::fs::read_link("/proc/self/ns/net").unwrap(),
        std::fs::read_link("/proc/1/ns/net").unwrap()
    );
    let root = std::path::PathBuf::from(std::env::var("RPX_STRICT_FIXTURE").unwrap());
    let config = Config {
        policies: Some(root.join("policies.yaml")),
        strict_interface: Some("lan".into()),
        strict_dns_server: Some("198.51.100.2:53".into()),
        socks: Some("192.0.2.1:1081".into()),
        dns: Some("192.0.2.1:5353".into()),
        ..Default::default()
    };
    let document = Document::load(config.policies.as_ref().unwrap()).unwrap();
    struct DirectOverride;
    impl rpc_net::serve::AdaptiveHook for DirectOverride {
        fn override_for(&self, _: &str) -> Option<String> {
            Some("DIRECT".into())
        }
        fn direct_failed(&self, _: &str) {}
    }
    assert!(rpc_net::serve::set_adaptive_hook(DirectOverride));
    let guard = Arc::new(rpc_net::egress::EgressGuards::compile(&document.guards).unwrap());
    let mut outbounds = Outbounds {
        named: Arc::new(HashMap::from([(
            "edge".into(),
            NamedOutbound::Socks5(
                rpc_net::socks5_client::Socks5Client::parse_link("socks5://198.51.100.2:1080")
                    .unwrap(),
            ),
        )])),
        node_ids: Arc::new(
            rpc_net::node::NodeBindings::compile(&[("fixed".into(), "edge".into())]).unwrap(),
        ),
        groups: Arc::new(HashMap::from([(
            "fallback".into(),
            Arc::new(ProxyGroup::new(
                ProxyGroupKind::Fallback,
                vec!["edge".into(), "DIRECT".into()],
            )),
        )])),
        egress: guard.clone(),
        strict_dns_server: Some("198.51.100.2:53".parse().unwrap()),
        ..Default::default()
    };
    let updates = Arc::new(RwLock::new(outbounds.clone()));
    outbounds.live = Some(updates.clone());
    strict_runtime::plan(&config, &document)
        .unwrap()
        .install_controlled_linux()
        .unwrap();
    guard.firewall_state(true, true);
    let mut compiled = document.router(&Sources::default()).unwrap();
    compiled
        .set_device_policies([("192.0.2.2".into(), "DIRECT".into())])
        .unwrap();
    rpc_route::temporary::set("192.0.2.2", Action::Direct, Duration::from_secs(60));
    let router = Live::new(compiled);
    router.set_flow_revoker(|| {
        rpc_net::stats::close_all();
    });
    strict_runtime::start_monitor(config.clone(), outbounds.clone(), Some(document)).unwrap();
    let listener = TcpListener::bind("192.0.2.1:1081").unwrap();
    let (routes, proxies) = (router.clone(), outbounds.clone());
    std::thread::spawn(move || {
        rpc_net::serve::serve_socks5(listener, rpc_net::Mode::Copy, None, routes, proxies)
    });
    let dns_proxies = outbounds.clone();
    let dns = Arc::new(rpc_dns::DnsConfig {
        interface: Some("lan".into()),
        upstream: rpc_dns::Upstream::Plain("198.51.100.2:5354".parse().unwrap()),
        fake: Arc::new(Mutex::new(rpc_dns::FakeIp::default())),
        suffixes: rpc_dns::Suffixes::new(["*".into()]),
        router: router.clone(),
        ttl: 30,
        upstream_timeout: Duration::from_millis(300),
        proxy_mode: Default::default(),
        proxy_sets: None,
        strict_dns: Some(Arc::new(move |node, packet| {
            rpc_net::egress_probe::protected_dns(
                &dns_proxies,
                node,
                "198.51.100.2:53".parse().unwrap(),
                packet,
            )
        })),
    });
    rpc_dns::serve(
        UdpSocket::bind("192.0.2.1:5353").unwrap(),
        TcpListener::bind("192.0.2.1:5353").unwrap(),
        dns,
        2,
        0,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut removed = false;
    let mut reload = false;
    while Instant::now() < deadline {
        if root.join("remove-node").exists() && !removed {
            Arc::make_mut(&mut updates.write().unwrap().named).remove("edge");
            removed = true;
        }
        if root.join("reload").exists() && !reload {
            let next = Document::load(config.policies.as_ref().unwrap())
                .and_then(|document| document.router(&Sources::default()));
            std::fs::write(
                root.join("reload-result"),
                if let Ok(next) = next {
                    router.set(next);
                    "applied"
                } else {
                    "rejected"
                },
            )
            .unwrap();
            reload = true;
        }
        let snapshot = outbounds.snapshot();
        let status = snapshot.egress.status("fixed", &snapshot, Instant::now());
        std::fs::write(root.join("status"), status.as_str()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    }
}
