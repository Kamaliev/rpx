use rpc_net::serve::{InterceptOptions, NamedOutbound};
use rpc_net::{DEFAULT_BUFFER_POOL_BYTES, Mode, configure_copy_pool, copy_pool_stats, relay};
use rpc_platform::{TcpIntercept, intercept_listener_on};
use rpc_route::{Live, Router};
mod api;
mod config;
mod policy;
mod recovery;
mod releases;
mod strict_runtime;
#[cfg(all(test, target_os = "linux"))]
mod strict_runtime_tests;
mod subscription;
use config::{Config, check_outbounds};
use rpc_dns::{DnsConfig, FakeIp, SharedFakeIp, Suffixes};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use std::time::Instant;

mod ops;

fn usage() -> ! {
    eprintln!("usage: rpx relay <copy|splice> <listen_addr> <upstream_addr>");
    eprintln!(
        "       rpx serve [--config FILE] [--mode copy|splice] [--socks ADDR] [--tproxy ADDR] [--rules FILE]"
    );
    eprintln!("                  [--http ADDR] [--proxy-auth-file FILE]");
    eprintln!("                  [--routing-mark MARK]");
    eprintln!("                  [--buffer-pool-bytes N] (SIGUSR1 logs relay pool metrics)");
    eprintln!("                  [--max-connections N]");
    eprintln!("                  [--tproxy-udp ADDR --max-udp-sessions N --udp-idle-seconds N]");
    eprintln!(
        "                  [--interception auto|redirect] [--sniff-timeout-ms 0..300] [--interception-state FILE]"
    );
    eprintln!(
        "                  [--dns ADDR --dns-interface LAN_IF --dns-upstream ADDR|URL --dns-proxy-mode fakeip|realip --fake SUFFIX,SUFFIX|*]"
    );
    eprintln!("                  [--proxy-group NAME select|url-test|fallback member1,member2]");
    eprintln!(
        "                  [--proxy-health-url URL --proxy-health-interval SECONDS --proxy-health-timeout SECONDS]"
    );
    eprintln!("                  [--device-policy MAC|IP ACTION]");
    eprintln!("                  [--policy-snapshot FILE --policy-recovery-state FILE]");
    eprintln!(
        "                  [--admin-listen ADDR --admin-token-file FILE --admin-host HOST --admin-origin URL]"
    );
    eprintln!(
        "                  [--geoip-file FILE --geosite-file FILE --rule-provider NAME BEHAVIOR FORMAT FILE]"
    );
    eprintln!("                  [--fake-ip-snapshot FILE --fake-ip-snapshot-interval SECONDS]");
    eprintln!(
        "                  [--dns-bootstrap IP:PORT] [--dns-upstream-via NAME] [--dns-ca-file PEM]"
    );
    eprintln!(
        "                  [--domain-graph-mode off|observe|suggest|auto --domain-graph-file FILE]"
    );
    eprintln!("       rpx check <config> [--policy-snapshot FILE --policy-recovery-state FILE]");
    eprintln!("                         (SIGHUP to a running rpx reloads the rules)");
    eprintln!("       rpx import-rules FILE  (convert Clash rules to a v2 JSON document)");
    eprintln!("       rpx strict-plan CONFIG (print the kernel guard; does not install it)");
    eprintln!("       rpx rollback PID [N]   (SIGUSR2 rolls back one router version; default N=1)");
    eprintln!("       rpx backup OUT [--password-file FILE] [--secret PATH]... PATH...");
    eprintln!("       rpx restore BACKUP DIR [--password-file FILE]");
    eprintln!("       rpx update TARGET NEW_BINARY SIGNATURE_FILE PUBKEY_HEX HEALTH_CMD");
    eprintln!("       rpx upgrade     (install the latest signed Entware package)");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") if args.len() == 2 => println!("rpx {}", releases::VERSION),
        Some("upgrade") if args.len() == 2 => releases::upgrade().unwrap_or_else(|e| die(e)),
        #[cfg(target_os = "linux")]
        Some("entware-try-lock") if args.len() == 2 => {
            match rpc_platform::try_lock_inherited_fd(9) {
                Ok(true) => {}
                Ok(false) => std::process::exit(75),
                Err(error) => die(error),
            }
        }
        Some("relay") if args.len() == 5 => {
            let mode = parse_mode(&args[2]);
            run_relay(mode, &args[3], args[4].clone());
        }
        Some("serve") => serve(&args[2..]),
        Some("check") => check(&args[2..]),
        Some("import-rules") if args.len() == 3 => {
            use std::io::Read;
            let mut text = String::new();
            std::fs::File::open(&args[2])
                .and_then(|file| file.take(16 * 1024 * 1024 + 1).read_to_string(&mut text))
                .unwrap_or_else(|error| die(error));
            println!(
                "{}",
                policy::import_clash(&text).unwrap_or_else(|error| die(error))
            );
        }
        Some("strict-plan") if args.len() == 3 => {
            let config = Config::load(Path::new(&args[2])).unwrap_or_else(|error| die(error));
            let document = policy::Document::load(
                config
                    .policies
                    .as_ref()
                    .unwrap_or_else(|| die("policies is required")),
            )
            .unwrap_or_else(|error| die(error));
            let plan = strict_runtime::plan(&config, &document)
                .and_then(|plan| plan.compile())
                .unwrap_or_else(|error| die(error));
            print!("{plan}");
        }
        Some("rollback") if (args.len() == 3 || args.len() == 4) => {
            let pid = args[2].parse().unwrap_or_else(|_| usage());
            let count = args.get(3).map_or(1, |value| {
                value.parse::<usize>().unwrap_or_else(|_| usage())
            });
            if count == 0 {
                usage();
            }
            for _ in 0..count {
                rpc_platform::request_rollback(pid).unwrap_or_else(|e| die(e));
                thread::sleep(Duration::from_millis(550));
            }
        }
        Some("backup") if args.len() >= 4 => ops::backup(&args[2..]),
        Some("restore") if args.len() >= 4 => ops::restore(&args[2..]),
        Some("update") if args.len() == 7 => ops::update(&args[2..]),
        Some("fakebench") if args.len() == 3 => {
            fakebench(args[2].parse().unwrap_or_else(|_| usage()))
        }
        _ => usage(),
    }
}

fn parse_mode(s: &str) -> Mode {
    match s {
        "copy" => Mode::Copy,
        "splice" => Mode::Splice,
        _ => usage(),
    }
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("rpx: {msg}");
    std::process::exit(1);
}

fn serve(args: &[String]) {
    let mut cfg = Config::default();
    let mut cfg_path: Option<PathBuf> = None;
    let mut state_path: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().unwrap_or_else(|| usage());
        match a.strip_prefix("--") {
            Some("config") => cfg_path = Some(PathBuf::from(v)),
            Some("interception-state") => state_path = Some(PathBuf::from(v)),
            Some(k) => cfg.set(k, v).unwrap_or_else(|e| die(e)),
            None => usage(),
        }
    }
    // Flags are applied after the file so they win; reloads re-read the file only.
    let flags = cfg;
    let load = move || -> Result<Config, String> {
        let mut c = match &cfg_path {
            Some(p) => Config::load(p)?,
            None => Config::default(),
        };
        c.merge(&flags);
        c.validate()?;
        Ok(c)
    };
    let mut active_cfg = load().unwrap_or_else(|e| die(e));
    let cfg = active_cfg.clone();
    configure_copy_pool(cfg.buffer_pool_bytes.unwrap_or(DEFAULT_BUFFER_POOL_BYTES))
        .unwrap_or_else(|e| die(e));
    rpc_platform::install_sigusr1().unwrap_or_else(|e| die(format!("sigusr1: {e}")));
    let proxy_auth = cfg.load_proxy_auth().unwrap_or_else(|e| die(e));
    let mode = cfg.mode.unwrap_or(Mode::Splice);
    let mut outbounds = cfg.load_base_outbounds().unwrap_or_else(|e| die(e));
    let mark = outbounds.routing_mark;
    if mark != 0 {
        rpc_platform::bind_udp(([0, 0, 0, 0], 0).into(), mark)
            .unwrap_or_else(|e| die(format!("SO_MARK 0x{mark:x}: {e}")));
    }
    let graph_mode = cfg
        .domain_graph_mode
        .unwrap_or(rpc_intel::graph::GraphMode::Off);
    let graph = Arc::new(Mutex::new(
        rpc_intel::graph::DomainDependencyGraph::default(),
    ));
    if let Some(path) = &cfg.domain_graph_file {
        let (loaded, edges) = api::load_graph(path, Default::default()).unwrap_or_else(|e| die(e));
        *graph.lock().unwrap() = loaded;
        if edges != 0 {
            println!("domain graph: {edges} edges from {}", path.display());
        }
    }
    let initial = recovery::startup(&cfg, &outbounds).unwrap_or_else(|e| die(e));
    let config::CompiledRoute {
        router: first,
        document: initial_document,
        ..
    } = initial.route;
    let first = {
        let graph_state = graph.lock().unwrap();
        apply_graph_policies(first, &graph_state, graph_mode)
    };
    check_outbounds(&first, &outbounds).unwrap_or_else(|e| die(e));
    print_rule_diagnostics(&first);
    let router = Live::with_history(
        first,
        cfg.reload_history.map_or(8, std::num::NonZeroUsize::get),
    );
    router.set_flow_revoker(|| {
        rpc_net::stats::close_all();
    });
    let sub = cfg.effective_subscription().unwrap_or_else(|e| die(e));
    strict_runtime::prepare(&cfg, &mut outbounds, initial_document.as_ref())
        .unwrap_or_else(|error| die(error));
    let subscriptions = if sub.is_some() || cfg.admin_listen.is_some() {
        Some(
            subscription::Manager::start(
                &mut outbounds,
                sub,
                cfg.admin_token_file.as_deref(),
                router.clone(),
            )
            .unwrap_or_else(|e| die(e)),
        )
    } else {
        outbounds.validate_groups().unwrap_or_else(|e| die(e));
        check_outbounds(&router.get(), &outbounds).unwrap_or_else(|e| die(e));
        None
    };
    outbounds.bind_rule_groups(&router.get());
    rpc_net::serve::start_health_monitor(outbounds.clone()).unwrap_or_else(|error| die(error));
    let telemetry_outbounds = outbounds.clone();
    rpc_net::stats::set_traffic_observer(move |chain, finished, bytes, elapsed| {
        telemetry_outbounds.record_traffic(chain, finished, bytes, elapsed);
    });
    strict_runtime::start_monitor(cfg.clone(), outbounds.clone(), initial_document)
        .unwrap_or_else(|error| die(error));
    let reload_capacity = cfg.reload_history.map_or(8, std::num::NonZeroUsize::get);
    let mut config_history = std::collections::VecDeque::new();
    for (name, o) in outbounds.named.iter() {
        match o {
            NamedOutbound::Vless(o) => {
                println!("outbound {name}: vless+reality via {}", o.server())
            }
            NamedOutbound::Socks5(o) => println!("outbound {name}: socks5 via {}", o.server()),
        }
    }
    if cfg.rules.is_some() {
        println!("rules: {} loaded", router.get().len());
    }
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let kb = Arc::new(std::sync::Mutex::new(rpc_intel::kb::KnowledgeBase::new(
        Default::default(),
    )));
    if let Some(path) = &cfg.kb_file {
        let count =
            api::load_kb(path, &mut kb.lock().unwrap(), now_unix).unwrap_or_else(|e| die(e));
        println!("knowledge base: {count} entries from {}", path.display());
    }
    let adaptive = Arc::new(rpc_intel::adaptive::Adaptive::new(
        rpc_intel::adaptive::Config {
            enabled: cfg.adaptive_outbound.is_some(),
            failure_threshold: cfg.adaptive_failures.map_or(3, std::num::NonZeroU32::get),
            ..Default::default()
        },
    ));
    if let Some(outbound) = &cfg.adaptive_outbound {
        rpc_net::serve::set_adaptive_hook(api::AdaptiveBridge {
            engine: adaptive.clone(),
            outbound: outbound.clone(),
        });
        println!("adaptive routing: on, outbound {outbound}");
    }
    let mut api_state: Option<Arc<api::ApiState>> = None;
    if let Some(listen) = &cfg.admin_listen {
        let address = listen
            .parse::<std::net::SocketAddr>()
            .unwrap_or_else(|error| die(format!("admin-listen {listen:?}: {error}")));
        let security = load_admin_security(&cfg, listen).unwrap_or_else(|error| die(error));
        let listener = rpc_platform::admin_listener(address, cfg.admin_interface.as_deref())
            .unwrap_or_else(|error| die(format!("admin bind {listen}: {error}")));
        let mut state = api::ApiState::new(
            router.clone(),
            outbounds.clone(),
            format!("{mode:?}").to_ascii_lowercase(),
            cfg.rule_providers
                .iter()
                .map(|(name, behavior, format, _)| (name.clone(), behavior.clone(), format.clone()))
                .collect(),
        )
        .with_intel(adaptive.clone(), kb.clone(), cfg.kb_file.clone())
        .with_domain_graph(graph.clone(), cfg.domain_graph_file.clone(), graph_mode);
        state.subscriptions = subscriptions.clone();
        state.policy_config = Some(cfg.clone());
        state.releases = releases::Checker::start();
        let state = Arc::new(state);
        api::attach_learning(&state);
        api_state = Some(state.clone());
        thread::Builder::new()
            .name("clash-api".into())
            .spawn(move || {
                if let Err(error) = api::serve(listener, security, state) {
                    eprintln!("admin api stopped: {error}");
                }
            })
            .unwrap_or_else(|error| die(format!("admin api worker: {error}")));
        println!("admin api on {listen}");
    }
    let fake: Option<SharedFakeIp> = cfg.dns.as_ref().map(|listen| {
        let upstream = cfg.load_dns_upstream(&outbounds).unwrap_or_else(|e| die(e));
        let suffixes = Suffixes::new(
            cfg.fake
                .clone()
                .unwrap_or_default()
                .split(',')
                .map(String::from),
        );
        let store: SharedFakeIp = Arc::new(Mutex::new(match &cfg.fake_ip_snapshot {
            Some(path) => match FakeIp::load_snapshot(
                path,
                rpc_dns::fakeip::DEFAULT_BASE,
                rpc_dns::fakeip::DEFAULT_CAPACITY,
            ) {
                Ok((store, entries)) => {
                    if entries != 0 {
                        println!("fake-ip snapshot restored: {entries} entries");
                    }
                    store
                }
                Err(e) => die(format!("fake-ip snapshot {}: {e}", path.display())),
            },
            None => FakeIp::default(),
        }));
        let label = match &upstream {
            rpc_dns::Upstream::Plain(_) => "plain upstream",
            rpc_dns::Upstream::Encrypted(_) => "encrypted upstream",
        };
        let proxy_mode = cfg.dns_proxy_mode.unwrap_or_default();
        let proxy_sets: Option<Arc<dyn rpc_dns::server::ProxySets>> = (proxy_mode
            == rpc_dns::server::ProxyMode::RealIp)
            .then(|| Arc::new(rpc_dns::server::IpSetProxySets::default()) as Arc<_>);
        let dns = Arc::new(DnsConfig {
            interface: cfg
                .dns_interface
                .as_ref()
                .or(cfg.inbound_interface.as_ref())
                .cloned(),
            upstream,
            fake: store.clone(),
            suffixes,
            router: router.clone(),
            ttl: 1,
            upstream_timeout: Duration::from_secs(3),
            proxy_mode,
            proxy_sets,
            strict_dns: cfg.strict_dns_server.as_ref().map(|server| {
                let server: std::net::SocketAddr = server.parse().unwrap();
                let outbounds = outbounds.clone();
                Arc::new(move |node: &str, packet: &[u8]| {
                    rpc_net::egress_probe::protected_dns(&outbounds, node, server, packet)
                }) as Arc<rpc_dns::server::StrictDns>
            }),
        });
        let (udp, tcp) = rpc_platform::dns_listeners(
            listen.parse().unwrap(),
            cfg.dns_interface
                .as_deref()
                .or(cfg.inbound_interface.as_deref()),
            mark,
        )
        .unwrap_or_else(|e| die(format!("dns bind {listen}: {e}")));
        let local = udp.local_addr().unwrap_or_else(|e| die(e));
        rpc_dns::serve(udp, tcp, dns, 4, mark).unwrap_or_else(|e| die(format!("dns workers: {e}")));
        println!("dns on {local} (UDP/TCP), {label}, proxy_mode={proxy_mode:?}");
        store
    });
    if let (Some(state), Some(store)) = (&api_state, &fake) {
        let _ = state.fake.set(store.clone());
    }
    let explicit_limit = cfg.max_connections.unwrap_or(DEFAULT_EXPLICIT_CONNECTIONS);
    match rpc_platform::raise_nofile_limit() {
        Ok(limit) => println!("open file limit {limit}"),
        Err(e) => eprintln!("cannot raise the open file limit: {e}"),
    }
    if let Some(addr) = &cfg.socks {
        let (fake, router, outbounds) = (fake.clone(), router.clone(), outbounds.clone());
        let auth = proxy_auth.clone();
        let l = rpc_platform::proxy_listener(addr.as_str(), cfg.inbound_interface.as_deref())
            .unwrap_or_else(|e| die(format!("socks bind {addr}: {e}")));
        println!("socks5 on {addr}, mode={mode:?}");
        thread::spawn(move || {
            rpc_net::serve::serve_socks5_auth(
                l,
                mode,
                fake,
                router,
                outbounds,
                auth,
                explicit_limit,
            )
        });
    }
    if let Some(addr) = &cfg.http {
        let (fake, router, outbounds) = (fake.clone(), router.clone(), outbounds.clone());
        let l = rpc_platform::proxy_listener(addr.as_str(), cfg.inbound_interface.as_deref())
            .unwrap_or_else(|e| die(format!("http bind {addr}: {e}")));
        println!("http proxy on {addr}, mode={mode:?}");
        thread::spawn(move || {
            rpc_net::serve::serve_http(l, mode, fake, router, outbounds, proxy_auth, explicit_limit)
        });
    }
    let prefer_redirect = cfg.prefer_redirect.unwrap_or(false);
    let mut backend = None;
    let mut tcp_port = 0;
    if let Some(addr) = &cfg.tproxy {
        let sa = addr.parse().unwrap();
        let (fake, router, outbounds) = (fake.clone(), router.clone(), outbounds.clone());
        let (l, selected) =
            intercept_listener_on(sa, prefer_redirect, cfg.inbound_interface.as_deref())
                .unwrap_or_else(|e| die(format!("interception bind {addr}: {e}")));
        let local = l.local_addr().unwrap_or_else(|e| die(e));
        backend = Some(selected);
        tcp_port = local.port();
        let limit = cfg.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        let sniff_timeout = Duration::from_millis(u64::from(cfg.sniff_timeout_ms.unwrap_or(300)));
        println!(
            "{} on {local}, mode={mode:?}, max_connections={limit}",
            selected.name()
        );
        thread::spawn(move || {
            rpc_net::serve::serve_intercept(
                l,
                mode,
                fake,
                router,
                outbounds,
                InterceptOptions {
                    max_connections: limit,
                    backend: selected,
                    sniff_timeout,
                },
            )
        });
    }
    let udp_unavailable =
        backend == Some(TcpIntercept::Redirect) || (prefer_redirect && cfg.tproxy_udp.is_some());
    let udp_port = if udp_unavailable {
        eprintln!("warning: UDP interception is unavailable in REDIRECT mode");
        if backend.is_none() && cfg.socks.is_none() && cfg.http.is_none() && cfg.dns.is_none() {
            die("no active proxy listener");
        }
        0
    } else if let Some(addr) = &cfg.tproxy_udp {
        let port = start_udp_tproxy(
            addr,
            &cfg,
            router.clone(),
            fake.clone(),
            mark,
            outbounds.clone(),
        )
        .unwrap_or_else(|e| die(e));
        backend = Some(TcpIntercept::Tproxy);
        port
    } else {
        0
    };
    rpc_platform::install_sighup().unwrap_or_else(|e| die(format!("sighup: {e}")));
    rpc_platform::install_sigusr2().unwrap_or_else(|e| die(format!("sigusr2: {e}")));
    if let Some(path) = state_path {
        let backend = if cfg.admin_listen.is_some()
            && cfg.socks.is_none()
            && cfg.http.is_none()
            && cfg.dns.is_none()
            && cfg.tproxy.is_none()
            && cfg.tproxy_udp.is_none()
        {
            "admin"
        } else {
            backend.map_or("none", TcpIntercept::name)
        };
        let udp = if udp_unavailable {
            "unavailable"
        } else if udp_port != 0 {
            "active"
        } else {
            "disabled"
        };
        write_interception_state(&path, backend, tcp_port, udp_port, udp, mark)
            .unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
    }
    let snapshot_path = cfg.fake_ip_snapshot.clone();
    let snapshot_interval = Duration::from_secs(u64::from(
        cfg.fake_ip_snapshot_interval.map_or(600, |n| n.get()),
    ));
    let mut snapshot_last = Instant::now();
    let mut neighbors_last = Instant::now() - Duration::from_secs(60);
    // SIGHUP re-reads the config and swaps the rules. Listeners and DNS settings need a restart; a broken
    // file is reported and the previous rules stay active.
    loop {
        thread::sleep(Duration::from_millis(500));
        if neighbors_last.elapsed() >= Duration::from_secs(2) {
            neighbors_last = Instant::now();
            match rpc_platform::neighbor_devices() {
                Ok(devices) => router.update_devices(devices),
                Err(error) => eprintln!("warning: device neighbour refresh failed: {error}"),
            }
        }
        if snapshot_last.elapsed() >= snapshot_interval {
            snapshot_last = Instant::now();
            if let (Some(path), Some(fake)) = (&snapshot_path, &fake) {
                let mut store = fake.lock().unwrap();
                if store.is_dirty()
                    && let Err(e) = store.save_snapshot(path)
                {
                    eprintln!(
                        "warning: fake-ip snapshot write {} failed: {e}",
                        path.display()
                    );
                }
            }
        }
        if rpc_platform::take_stats_request() {
            let s = copy_pool_stats();
            println!(
                "relay_copy_pool capacity_bytes={} allocated={} available={} leased={} reused={} returned={} fallback_reads={}",
                s.capacity_bytes,
                s.allocated,
                s.available,
                s.leased,
                s.reused,
                s.returned,
                s.fallback_reads,
            );
            if let Some(fake) = &fake {
                let (entries, stats) = {
                    let store = fake.lock().unwrap();
                    (store.len(), store.stats())
                };
                println!(
                    "fake_ip entries={entries} active_sessions={} exhausted={} quota_rejected={}",
                    stats.active_sessions, stats.exhausted, stats.quota_rejected
                );
            }
        }
        if rpc_platform::take_reload() {
            match load()
                .and_then(|next| {
                    active_cfg.reload_compatibility(&next)?;
                    let candidate = recovery::load_reload(&next, &outbounds)?;
                    strict_runtime::validate_reload(&outbounds, candidate.document.as_ref())?;
                    Ok((next, candidate))
                })
                .and_then(|(next, candidate)| {
                    let config::CompiledRoute {
                        router: r,
                        source,
                        document: _,
                    } = candidate;
                    let graph_state = graph.lock().unwrap();
                    let r = apply_graph_policies(r, &graph_state, graph_mode);
                    if router.get().has_egress_rules() || r.has_egress_rules() {
                        rpc_net::stats::close_all();
                    }
                    outbounds.bind_rule_groups(&r);
                    if let Some(manager) = &subscriptions {
                        manager.replace_router_persisted(r, || {
                            recovery::persist_reload(&next, &source)
                        })?;
                    } else {
                        check_outbounds(&r, &outbounds)?;
                        recovery::persist_reload(&next, &source)?;
                        router.set(r);
                    }
                    Ok(next)
                }) {
                Ok(next) => {
                    let r = router.get();
                    print_rule_diagnostics(&r);
                    println!("reload: {} rules", r.len());
                    if reload_capacity != 0 {
                        config_history.push_back(active_cfg.clone());
                        while config_history.len() > reload_capacity {
                            config_history.pop_front();
                        }
                    }
                    active_cfg = next;
                }
                Err(e) => {
                    rpc_route::telemetry::reload_failed();
                    eprintln!("reload failed, keeping previous rules: {e}");
                }
            }
        }
        for _ in 0..rpc_platform::take_rollbacks() {
            match router.rollback() {
                Some(previous) => {
                    if previous.has_egress_rules() || !outbounds.egress.is_empty() {
                        rpc_net::stats::close_all();
                    }
                    if let Some(previous_config) = config_history.pop_back() {
                        active_cfg = previous_config;
                    }
                    refresh_graph_policies(&router, &graph, graph_mode);
                    println!(
                        "rollback: {} rules, {} versions remaining",
                        previous.len(),
                        router.rollback_count()
                    )
                }
                None => println!("rollback failed: no previous router version"),
            }
        }
    }
}

const DEFAULT_MAX_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(64).unwrap();
/// Explicit SOCKS5/HTTP listeners serve LAN clients that open many parallel connections.
const DEFAULT_EXPLICIT_CONNECTIONS: NonZeroUsize = NonZeroUsize::new(256).unwrap();

fn read_admin_token(path: &Path) -> Result<Vec<u8>, String> {
    let metadata =
        std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if metadata.len() > 4096 {
        return Err(format!("{}: admin token file is too large", path.display()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{}: admin token file must have mode 0600",
                path.display()
            ));
        }
    }
    let token = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let token = token
        .strip_suffix(b"\r\n")
        .or_else(|| token.strip_suffix(b"\n"))
        .unwrap_or(&token)
        .to_vec();
    if token.len() < 32 {
        return Err(format!(
            "{}: admin token must be at least 32 bytes",
            path.display()
        ));
    }
    Ok(token)
}

fn load_admin_security(
    config: &Config,
    listen: &str,
) -> Result<rpc_net::security::ApiSecurity, String> {
    let token = read_admin_token(
        config
            .admin_token_file
            .as_deref()
            .ok_or("admin-token-file is required")?,
    )?;
    let mut hosts = config.admin_hosts.clone();
    if hosts.is_empty() {
        hosts.push(listen.to_ascii_lowercase());
    }
    rpc_net::security::ApiSecurity::new(token, hosts)
        .map_err(str::to_owned)
        .map(|security| security.with_allowed_origins(config.admin_origins.clone()))
}

fn write_interception_state(
    path: &Path,
    backend: &str,
    tcp_port: u16,
    udp_port: u16,
    udp: &str,
    mark: u32,
) -> std::io::Result<()> {
    // Machine-readable status consumed by the init script and the netfilter hook.
    // Format: PID BACKEND TCP_PORT UDP_PORT UDP_STATUS ROUTING_MARK. Port 0 means no listener.
    let pid = std::process::id();
    let tmp = path.with_extension(format!("{pid}.tmp"));
    std::fs::write(
        &tmp,
        format!("{pid} {backend} {tcp_port} {udp_port} {udp} 0x{mark:x}\n"),
    )?;
    std::fs::rename(tmp, path)
}

#[cfg(target_os = "linux")]
fn start_udp_tproxy(
    addr: &str,
    cfg: &Config,
    router: Live,
    fake: Option<SharedFakeIp>,
    mark: u32,
    outbounds: rpc_net::serve::Outbounds,
) -> Result<u16, String> {
    let sock =
        rpc_platform::udp::listener_on(addr.parse().unwrap(), cfg.inbound_interface.as_deref())
            .map_err(|e| format!("tproxy-udp bind {addr}: {e}"))?;
    let local = sock
        .local_addr()
        .map_err(|e| format!("tproxy-udp local address: {e}"))?;
    let limit = cfg
        .max_udp_sessions
        .unwrap_or(NonZeroUsize::new(128).unwrap());
    let idle = cfg.udp_idle_seconds.map_or(30, |n| u64::from(n.get()));
    thread::Builder::new()
        .name("tproxy-udp".into())
        .spawn(move || {
            if let Err(e) = rpc_net::udp::serve(
                sock,
                router,
                fake,
                limit,
                Duration::from_secs(idle),
                mark,
                outbounds,
            ) {
                die(format!("tproxy-udp stopped: {e}"));
            }
        })
        .map_err(|e| format!("tproxy-udp worker: {e}"))?;
    println!("tproxy-udp on {local}, max_udp_sessions={limit}, udp_idle_seconds={idle}");
    Ok(local.port())
}

#[cfg(not(target_os = "linux"))]
fn start_udp_tproxy(
    _: &str,
    _: &Config,
    _: Live,
    _: Option<SharedFakeIp>,
    _: u32,
    _: rpc_net::serve::Outbounds,
) -> Result<u16, String> {
    Err("UDP TPROXY is Linux-only".into())
}

fn apply_graph_policies(
    router: Router,
    graph: &rpc_intel::graph::DomainDependencyGraph,
    mode: rpc_intel::graph::GraphMode,
) -> Router {
    let policies = graph_policy_actions(&router, graph, mode);
    router.with_inherited_policies(policies)
}

fn refresh_graph_policies(
    router: &Live,
    graph: &Arc<Mutex<rpc_intel::graph::DomainDependencyGraph>>,
    mode: rpc_intel::graph::GraphMode,
) {
    let graph_state = graph.lock().unwrap();
    let policies = graph_policy_actions(&router.get(), &graph_state, mode);
    router.set_inherited_policies(policies);
}

fn graph_policy_actions(
    router: &Router,
    graph: &rpc_intel::graph::DomainDependencyGraph,
    mode: rpc_intel::graph::GraphMode,
) -> Vec<(String, rpc_route::Action)> {
    if mode != rpc_intel::graph::GraphMode::Auto {
        return Vec::new();
    }
    graph
        .compile_policies(router, Default::default())
        .policies
        .into_iter()
        .map(|(domain, policy)| (domain, policy.action))
        .collect()
}

fn check(args: &[String]) {
    let Some(path) = args.first() else {
        usage();
    };
    let mut c = Config::load(Path::new(path)).unwrap_or_else(|e| die(e));
    let mut options = args[1..].iter();
    while let Some(option) = options.next() {
        let value = options.next().unwrap_or_else(|| usage());
        match option.as_str() {
            "--policy-snapshot" | "--policy-recovery-state" => {
                c.set(&option[2..], value).unwrap_or_else(|e| die(e));
            }
            _ => usage(),
        }
    }
    c.validate().unwrap_or_else(|e| die(e));
    c.load_proxy_auth().unwrap_or_else(|e| die(e));
    let o = c.load_outbounds().unwrap_or_else(|e| die(e));
    if c.dns.is_some() {
        c.dns_dial(&o).unwrap_or_else(|e| die(e));
    }
    if let Some(listen) = &c.admin_listen {
        load_admin_security(&c, listen).unwrap_or_else(|e| die(e));
    }
    let initial = recovery::startup(&c, &o).unwrap_or_else(|e| die(e));
    let recovered = initial.recovered;
    let r = initial.route.router;
    print_rule_diagnostics(&r);
    println!(
        "ok: {} rules, {} outbounds, recovery={}",
        r.len(),
        o.named.len(),
        if recovered { "recovered" } else { "current" }
    );
}

fn print_rule_diagnostics(router: &rpc_route::Router) {
    for diagnostic in router.diagnostics() {
        eprintln!(
            "warning: rule conflict {:?}: {}",
            diagnostic.kind, diagnostic.message
        );
    }
}

// Dev tool: reproduces spike S4 on top of rpc-net.
fn run_relay(mode: Mode, listen: &str, upstream: String) {
    let l = TcpListener::bind(listen).expect("bind");
    println!("relay mode={mode:?} {listen} -> {upstream}");
    for c in l.incoming().flatten() {
        let upstream = upstream.clone();
        thread::spawn(move || {
            let Ok(s) = TcpStream::connect(&upstream) else {
                return;
            };
            let t = Instant::now();
            match relay(c, s, mode) {
                Ok((up, down)) => {
                    let secs = t.elapsed().as_secs_f64();
                    let mbit = (up + down) as f64 * 8.0 / secs / 1e6;
                    println!("done up={up} down={down} in {secs:.2}s = {mbit:.1} Mbit/s");
                }
                Err(e) => println!("relay error: {e}"),
            }
        });
    }
}

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

// Dev tool: memory and speed of the Fake-IP store (target: <= 96 B/entry, see ADR-0008).
fn fakebench(n: u32) {
    let mut f = FakeIp::new(0xC612_0000, n.max(1));
    let r0 = rss_kb();
    let t = Instant::now();
    let ips: Vec<_> = (0..n)
        .map(|i| {
            f.alloc(&format!("host{i}.some-domain-{}.example.com", i % 977))
                .expect("benchmark pool has a slot")
        })
        .collect();
    let ins = t.elapsed();
    let r1 = rss_kb();
    let t = Instant::now();
    let hits = ips.iter().filter(|ip| f.lookup(**ip).is_some()).count();
    let lk = t.elapsed();
    let t = Instant::now();
    for i in 0..n {
        f.alloc(&format!("host{i}.some-domain-{}.example.com", i % 977))
            .expect("benchmark entry exists");
    }
    let again = t.elapsed();
    println!(
        "{n} entries: RSS +{} KiB (~{} B/entry), alloc {:?}/op, re-alloc(hit) {:?}/op, reverse {:?}/op (hits {hits})",
        r1 - r0,
        (r1 - r0) * 1024 / n as u64,
        ins / n,
        again / n,
        lk / n
    );
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn admin_token_requires_private_permissions_and_minimum_length() {
        let path = std::env::temp_dir().join(format!("rpx-admin-token-{}", std::process::id()));
        std::fs::write(&path, b"0123456789abcdef0123456789abcdef\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_admin_token(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_admin_token(&path).unwrap(),
            b"0123456789abcdef0123456789abcdef"
        );
        std::fs::remove_file(path).unwrap();
    }
}
