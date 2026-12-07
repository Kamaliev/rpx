use rpc_net::security::{AccessDenied, ApiSecurity};
use rpc_net::serve::{NamedOutbound, Outbounds, ProxyGroupKind};
use rpc_net::{Mode, stats};
use rpc_route::{Action, Live};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod events;
mod rest;
mod system;
mod ui;

pub struct ApiState {
    pub policy_config: Option<crate::config::Config>,
    pub policy_writer: std::sync::Mutex<()>,
    pub started: std::time::Instant,
    pub router: Live,
    pub outbounds: Outbounds,
    pub subscriptions: Option<Arc<crate::subscription::Manager>>,
    pub releases: Option<crate::releases::Checker>,
    pub mode: RwLock<String>,
    pub log_level: RwLock<String>,
    /// (name, behavior, format) for each configured rule provider.
    pub rule_providers: Vec<(String, String, String)>,
    /// Running WebSocket producer threads; a producer exists only while its subscriber is connected.
    pub ws_producers: AtomicUsize,
    pub fake: std::sync::OnceLock<rpc_dns::SharedFakeIp>,
    pub learning: Arc<rpc_intel::learning::Engine>,
    pub discovery: rpc_intel::discovery::Registry,
    pub kb: Arc<std::sync::Mutex<rpc_intel::kb::KnowledgeBase>>,
    pub kb_path: Option<std::path::PathBuf>,
    pub adaptive: Arc<rpc_intel::adaptive::Adaptive>,
    pub graph: Arc<std::sync::Mutex<rpc_intel::graph::DomainDependencyGraph>>,
    pub graph_path: Option<std::path::PathBuf>,
    pub graph_mode: rpc_intel::graph::GraphMode,
}

struct Producer<'a>(&'a AtomicUsize);

impl<'a> Producer<'a> {
    fn start(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for Producer<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl ApiState {
    pub fn with_intel(
        mut self,
        adaptive: Arc<rpc_intel::adaptive::Adaptive>,
        kb: Arc<std::sync::Mutex<rpc_intel::kb::KnowledgeBase>>,
        kb_path: Option<std::path::PathBuf>,
    ) -> Self {
        self.adaptive = adaptive;
        self.kb = kb;
        self.kb_path = kb_path;
        self
    }

    pub fn with_domain_graph(
        mut self,
        graph: Arc<std::sync::Mutex<rpc_intel::graph::DomainDependencyGraph>>,
        path: Option<std::path::PathBuf>,
        mode: rpc_intel::graph::GraphMode,
    ) -> Self {
        self.graph = graph;
        self.graph_path = path;
        self.graph_mode = mode;
        self
    }

    pub fn new(
        router: Live,
        outbounds: Outbounds,
        mode: String,
        rule_providers: Vec<(String, String, String)>,
    ) -> Self {
        Self {
            policy_config: None,
            policy_writer: std::sync::Mutex::new(()),
            started: std::time::Instant::now(),
            router,
            outbounds,
            subscriptions: None,
            releases: None,
            mode: RwLock::new(mode),
            log_level: RwLock::new("info".into()),
            rule_providers,
            ws_producers: AtomicUsize::new(0),
            fake: std::sync::OnceLock::new(),
            discovery: Default::default(),
            kb: Arc::new(std::sync::Mutex::new(rpc_intel::kb::KnowledgeBase::new(
                Default::default(),
            ))),
            kb_path: None,
            adaptive: Arc::new(rpc_intel::adaptive::Adaptive::new(Default::default())),
            graph: Arc::new(std::sync::Mutex::new(
                rpc_intel::graph::DomainDependencyGraph::default(),
            )),
            graph_path: None,
            graph_mode: rpc_intel::graph::GraphMode::Off,
            learning: Arc::new(rpc_intel::learning::Engine::new(
                rpc_intel::learning::Limits::default(),
                Box::new(TemporaryPolicy),
            )),
        }
    }
}

/// Knowledge-base file helpers: whole-file atomic replace, so a crash never leaves a partial base.
pub fn load_kb(
    path: &std::path::Path,
    kb: &mut rpc_intel::kb::KnowledgeBase,
    now: u64,
) -> Result<usize, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => kb
            .import(&text, now)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn save_kb(path: &std::path::Path, kb: &rpc_intel::kb::KnowledgeBase) -> io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(kb.export().as_bytes())?;
    file.sync_all()?;
    std::fs::rename(tmp, path)
}

pub fn load_graph(
    path: &std::path::Path,
    config: rpc_intel::graph::GraphConfig,
) -> Result<(rpc_intel::graph::DomainDependencyGraph, usize), String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((rpc_intel::graph::DomainDependencyGraph::new(config), 0));
        }
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    if text.len() > 32 << 20 {
        return Err(format!("{}: graph snapshot is too large", path.display()));
    }
    let Some((payload, checksum_line)) = text.rsplit_once("SHA1\t") else {
        return Err(format!(
            "{}: graph snapshot checksum missing",
            path.display()
        ));
    };
    let Some(checksum) = checksum_line.strip_suffix('\n') else {
        return Err(format!(
            "{}: malformed graph snapshot checksum",
            path.display()
        ));
    };
    let expected = format!("{:x}", Sha1::digest(payload.as_bytes()));
    if checksum != expected {
        return Err(format!(
            "{}: graph snapshot checksum mismatch",
            path.display()
        ));
    }
    let graph = rpc_intel::graph::DomainDependencyGraph::from_export(payload, config)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let edges = graph.edge_count();
    Ok((graph, edges))
}

pub fn save_graph(
    path: &std::path::Path,
    graph: &rpc_intel::graph::DomainDependencyGraph,
) -> io::Result<()> {
    let payload = graph.export();
    let checksum = format!("{:x}", Sha1::digest(payload.as_bytes()));
    let mut contents = payload;
    contents.push_str("SHA1\t");
    contents.push_str(&checksum);
    contents.push('\n');

    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = std::path::PathBuf::from(temporary);
    let result = (|| {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

/// Bridges the dial path to the adaptive engine; rules point at `outbound`.
pub struct AdaptiveBridge {
    pub engine: Arc<rpc_intel::adaptive::Adaptive>,
    pub outbound: String,
}

impl rpc_net::serve::AdaptiveHook for AdaptiveBridge {
    fn override_for(&self, domain: &str) -> Option<String> {
        self.engine.lookup(domain, std::time::Instant::now())
    }

    fn direct_failed(&self, domain: &str) {
        if let Some(rule) =
            self.engine
                .record_failure(domain, &self.outbound, std::time::Instant::now())
        {
            println!(
                "adaptive: {} -> {} for {}s",
                rule.domain,
                rule.outbound,
                rule.expires
                    .saturating_duration_since(std::time::Instant::now())
                    .as_secs()
            );
        }
    }
}

/// Learning's temporary device policy lives in the router's in-memory override table.
struct TemporaryPolicy;

impl rpc_intel::learning::Policy for TemporaryPolicy {
    fn apply(&self, device: &str, outbound: &str, ttl: std::time::Duration) {
        rpc_route::temporary::set(device, rpc_route::Action::Outbound(outbound.into()), ttl);
    }

    fn release(&self, device: &str) {
        rpc_route::temporary::clear(device);
    }
}

/// Feeds finished/started connections with a known domain into the learning engine.
pub fn attach_learning(state: &Arc<ApiState>) {
    let engine = state.learning.clone();
    let router = state.router.clone();
    stats::set_reachability_observer(move |source, host, port, started, outcome| {
        use rpc_intel::learning::Reachability;
        let outcome = match outcome {
            stats::Reachability::DirectFailed => Reachability::DirectFailed,
            stats::Reachability::DirectConnected => Reachability::DirectConnected,
            stats::Reachability::ProxyReplied => Reachability::ProxyReplied,
        };
        let device = router.device(source.ip());
        engine.record_reachability(
            &device,
            host,
            port,
            started,
            std::time::Instant::now(),
            outcome,
        );
    });
    let engine = state.learning.clone();
    let router = state.router.clone();
    rpc_net::stats::set_observer(move |event| {
        let Some(source) = event.source else { return };
        let device = router.device(source.ip());
        let now = std::time::Instant::now();
        if event.finished {
            engine.add_bytes(&device, event.host, event.bytes, now);
        } else {
            engine.observe(&device, event.host, now);
        }
    });
}

pub fn serve(listener: TcpListener, security: ApiSecurity, state: Arc<ApiState>) -> io::Result<()> {
    let security = Arc::new(security);
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        let security = security.clone();
        let state = state.clone();
        std::thread::Builder::new()
            .name("clash-api".into())
            .spawn(move || {
                if let Err(error) = handle(stream, &security, &state) {
                    eprintln!("admin api: {error}");
                }
            })?;
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// `POST /api/v1/discovery/{id}/observations` → the discovery id.
fn agent_target(request: &Request, path: &str) -> Option<u64> {
    if request.method != "POST" {
        return None;
    }
    path.strip_prefix("/api/v1/discovery/")?
        .strip_suffix("/observations")?
        .parse()
        .ok()
}

fn handle(mut stream: TcpStream, security: &ApiSecurity, state: &ApiState) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut buffer = Vec::with_capacity(4096);
    let mut scratch = [0; 4096];
    let mut header_end = None;
    while header_end.is_none() && buffer.len() <= 64 * 1024 {
        let read = stream.read(&mut scratch)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&scratch[..read]);
        header_end = buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|position| position + 4);
    }
    let header_end = header_end
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HTTP headers too large"))?;
    let request = parse_request(&buffer[..header_end])?;
    let expected = request
        .header("Content-Length")
        .unwrap_or("0")
        .parse::<usize>()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    if expected > 1024 * 1024 {
        return send(
            stream,
            413,
            "application/json",
            br#"{"message":"request too large"}"#,
            None,
        );
    }
    while buffer.len() < header_end + expected && buffer.len() <= header_end + 1024 * 1024 {
        let read = stream.read(&mut scratch)?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer.extend_from_slice(&scratch[..read]);
    }
    let mut request = request;
    request.body = buffer[header_end..header_end + expected].to_vec();
    let origin = request.header("Origin");
    if request.method == "OPTIONS" {
        return match security.authorize_preflight(request.header("Host").unwrap_or(""), origin) {
            Ok(()) => send(stream, 204, "application/json", b"", origin),
            Err(AccessDenied::Host | AccessDenied::Origin) => send(
                stream,
                403,
                "application/json",
                br#"{"message":"origin denied"}"#,
                None,
            ),
            Err(AccessDenied::Unauthorized | AccessDenied::RateLimited) => {
                unreachable!("preflight does not authenticate")
            }
        };
    }
    let is_websocket = request
        .header("Upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let path_only = request.path.split('?').next().unwrap_or("");
    let is_event_source = request.method == "GET" && path_only == "/api/v1/events";
    // The dashboard shell holds no secrets; its API calls still carry the Bearer token.
    if request.method == "GET" && (path_only == "/" || path_only.starts_with("/ui")) {
        return match security.authorize_preflight(request.header("Host").unwrap_or(""), origin) {
            Ok(()) => ui::serve(stream, path_only),
            Err(_) => send(
                stream,
                421,
                "application/json",
                br#"{"message":"invalid Host"}"#,
                None,
            ),
        };
    }
    // Native WebSocket and EventSource clients cannot set an Authorization header.
    let query_token = (is_websocket || is_event_source)
        .then(|| {
            query_param(&request, "token").map(|token| format!("Bearer {}", percent_decode(token)))
        })
        .flatten();
    // The external discovery agent holds a token that only allows reporting domains to its own discovery.
    if let Some(id) = agent_target(&request, path_only)
        && let Some(token) = request
            .header("Authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
        && state.discovery.id_for_agent_token(token) == Some(id)
        && security
            .authorize_preflight(request.header("Host").unwrap_or(""), origin)
            .is_ok()
    {
        return route(stream, request, state);
    }
    let client = stream.peer_addr()?.ip();
    let host = request.header("Host").unwrap_or("");
    let authorization = query_token.as_deref().or(request.header("Authorization"));
    match security.authorize(client, host, authorization, origin) {
        Ok(()) => {}
        Err(AccessDenied::Host) => {
            return send(
                stream,
                421,
                "application/json",
                br#"{"message":"invalid Host"}"#,
                None,
            );
        }
        Err(AccessDenied::Origin) => {
            return send(
                stream,
                403,
                "application/json",
                br#"{"message":"invalid Origin"}"#,
                None,
            );
        }
        Err(AccessDenied::RateLimited) => {
            return send(
                stream,
                429,
                "application/json",
                br#"{"message":"rate limited"}"#,
                origin,
            );
        }
        Err(AccessDenied::Unauthorized) => {
            return send(
                stream,
                401,
                "application/json",
                br#"{"message":"Unauthorized"}"#,
                origin,
            );
        }
    }
    if is_websocket {
        return websocket(stream, request, state);
    }
    if is_event_source {
        return events::serve(stream, &request, state);
    }
    route(stream, request, state)
}

fn parse_request(data: &[u8]) -> io::Result<Request> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(data) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
    }
    Ok(Request {
        method: request.method.ok_or(io::ErrorKind::InvalidData)?.into(),
        path: request.path.ok_or(io::ErrorKind::InvalidData)?.into(),
        headers: request
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.to_string(),
                    String::from_utf8_lossy(header.value).into_owned(),
                )
            })
            .collect(),
        body: Vec::new(),
    })
}

fn route(stream: TcpStream, request: Request, state: &ApiState) -> io::Result<()> {
    let origin = request.header("Origin");
    let path = request.path.split('?').next().unwrap_or("");
    if path.starts_with("/api/v1/") {
        return rest::route(stream, request, state);
    }
    let value = match (request.method.as_str(), path) {
        ("GET", "/version") => json!({"version": crate::releases::VERSION, "meta": true}),
        ("GET", "/proxies") => proxies(state),
        ("GET", "/debug/producers") => {
            json!({"producers": state.ws_producers.load(Ordering::Relaxed)})
        }
        ("GET", "/rules") => rules(state),
        ("GET", "/configs") => json!({
            "mode": state.mode.read().unwrap().clone(),
            "log-level": state.log_level.read().unwrap().clone(),
        }),
        ("PATCH", "/configs") => {
            let patch: Value = serde_json::from_slice(&request.body)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if let Some(mode) = patch.get("mode").and_then(Value::as_str) {
                if !matches!(mode, "copy" | "splice") {
                    return json_error(stream, 400, "mode must be copy or splice", origin);
                }
                stats::set_mode_override(Some(if mode == "copy" {
                    Mode::Copy
                } else {
                    Mode::Splice
                }));
                *state.mode.write().unwrap() = mode.into();
            }
            if let Some(level) = patch.get("log-level").and_then(Value::as_str) {
                *state.log_level.write().unwrap() = level.into();
            }
            json!({"mode": state.mode.read().unwrap().clone(), "log-level": state.log_level.read().unwrap().clone()})
        }
        ("GET", "/connections") => connections(state),
        ("DELETE", "/connections") => {
            stats::close_all();
            return send(stream, 204, "application/json", b"", origin);
        }
        ("GET", "/providers/proxies") => json!({"providers": {}}),
        ("GET", "/providers/rules") => {
            let providers = state
                .rule_providers
                .iter()
                .map(|(name, behavior, format)| {
                    (
                        name.clone(),
                        json!({
                            "name": name,
                            "type": "Rule",
                            "vehicleType": "File",
                            "behavior": behavior,
                            "format": format,
                        }),
                    )
                })
                .collect::<serde_json::Map<_, _>>();
            json!({"providers": providers})
        }
        ("PUT", _) if path.starts_with("/providers/rules/") => {
            let name = path.trim_start_matches("/providers/rules/");
            if !state.rule_providers.iter().any(|(known, ..)| known == name) {
                return json_error(stream, 404, "provider not found", origin);
            }
            // Providers are files compiled into the routing snapshot, so a refresh is a full validated reload.
            rpc_platform::request_reload();
            return send(stream, 204, "application/json", b"", origin);
        }
        ("PUT", _) if path.starts_with("/providers/proxies/") => {
            return json_error(stream, 404, "provider not found", origin);
        }
        _ if path.starts_with("/proxies/") => return proxy_route(stream, request, state),
        _ if path.starts_with("/group/") && path.ends_with("/delay") => {
            return group_delay(stream, &request, state);
        }
        _ if path.starts_with("/connections/") && request.method == "DELETE" => {
            let closed = path
                .trim_start_matches("/connections/")
                .parse::<u64>()
                .is_ok_and(stats::close_connection);
            return if closed {
                send(stream, 204, "application/json", b"", origin)
            } else {
                json_error(stream, 404, "connection not found", origin)
            };
        }
        _ => return json_error(stream, 404, "not found", origin),
    };
    let body = serde_json::to_vec(&value).map_err(io::Error::other)?;
    send(stream, 200, "application/json", &body, origin)
}

fn proxy_route(stream: TcpStream, request: Request, state: &ApiState) -> io::Result<()> {
    let outbounds = state.outbounds.snapshot();
    let origin = request.header("Origin");
    let path = request.path.split('?').next().unwrap_or("");
    let rest = path.trim_start_matches("/proxies/").trim_end_matches('/');
    let (name, delay) = rest
        .strip_suffix("/delay")
        .map_or((rest, false), |name| (name, true));
    if delay && request.method == "GET" {
        if !outbounds.contains(name) {
            return json_error(stream, 404, "proxy not found", origin);
        }
        let (url, timeout) = match delay_params(&request, state) {
            Ok(params) => params,
            Err(error) => return json_error(stream, 400, &error, origin),
        };
        let members = match outbounds.candidates(name) {
            Ok(members) => members,
            Err(_) => return json_error(stream, 504, "No usable proxy members", origin),
        };
        let best = members
            .iter()
            .filter_map(|member| outbounds.probe_url(member, &url, timeout))
            .min();
        return match best {
            Some(delay) => send_json(stream, 200, &json!({"delay": delay.as_millis()}), origin),
            None => json_error(stream, 504, "Timeout", origin),
        };
    }
    if let Some(outbound) = outbounds.named.get(name) {
        if request.method == "GET" {
            return send_json(stream, 200, &node_value(name, outbound), origin);
        }
        return json_error(stream, 400, "concrete proxy cannot be selected", origin);
    }
    let Some(group) = outbounds.groups.get(name) else {
        return json_error(stream, 404, "proxy or group not found", origin);
    };
    if request.method != "PUT" {
        return send_json(stream, 200, &proxy_value(name, group), origin);
    }
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let member = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing name"))?;
    match group.select(member) {
        Ok(()) => send(stream, 204, "application/json", b"", origin),
        Err(error) => json_error(stream, 400, &error, origin),
    }
}

fn query_param<'a>(request: &'a Request, key: &str) -> Option<&'a str> {
    request
        .path
        .split_once('?')?
        .1
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(name, value)| (name == key).then_some(value))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = (bytes[index] == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Delay probes use the configured health URL unless the caller supplies a public one.
fn delay_params(request: &Request, state: &ApiState) -> Result<(String, Duration), String> {
    let url = match query_param(request, "url") {
        Some(url) => {
            let url = percent_decode(url);
            rpc_net::security::validate_diagnostic_url(&url)?;
            url
        }
        None => state.outbounds.health_url.to_string(),
    };
    let timeout = query_param(request, "timeout")
        .and_then(|value| value.parse::<u64>().ok())
        .map_or(state.outbounds.health_timeout, |ms| {
            Duration::from_millis(ms.clamp(100, 30_000))
        });
    Ok((url, timeout))
}

fn group_delay(stream: TcpStream, request: &Request, state: &ApiState) -> io::Result<()> {
    let outbounds = state.outbounds.snapshot();
    let origin = request.header("Origin");
    let path = request.path.split('?').next().unwrap_or("");
    let name = path
        .trim_start_matches("/group/")
        .trim_end_matches("/delay");
    let Some(group) = outbounds.groups.get(name) else {
        return json_error(stream, 404, "group not found", origin);
    };
    let (url, timeout) = match delay_params(request, state) {
        Ok(params) => params,
        Err(error) => return json_error(stream, 400, &error, origin),
    };
    let delays = group
        .members()
        .iter()
        .map(|member| {
            let delay = outbounds.probe_url(member, &url, timeout);
            outbounds.record_result(name, member, delay);
            (
                member.clone(),
                json!(delay.map_or(0, |delay| delay.as_millis())),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    send_json(stream, 200, &Value::Object(delays), origin)
}

fn proxies(state: &ApiState) -> Value {
    let outbounds = state.outbounds.snapshot();
    let mut proxies = serde_json::Map::new();
    for (name, node) in outbounds.named.iter() {
        proxies.insert(name.clone(), node_value(name, node));
    }
    for (name, group) in outbounds.groups.iter() {
        proxies.insert(name.clone(), proxy_value(name, group));
    }
    // Clash clients (Zashboard) list proxies through the GLOBAL group and expect DIRECT/REJECT to exist.
    let mut all = vec!["DIRECT".to_owned(), "REJECT".to_owned()];
    for kind in ["DIRECT", "REJECT"] {
        proxies.insert(
            kind.into(),
            json!({"name": kind, "type": if kind == "DIRECT" { "Direct" } else { "Reject" }, "alive": true, "all": [], "now": kind}),
        );
    }
    let mut names: Vec<String> = proxies
        .keys()
        .filter(|n| n.as_str() != "DIRECT" && n.as_str() != "REJECT")
        .cloned()
        .collect();
    names.sort();
    all.extend(names);
    proxies.insert(
        "GLOBAL".into(),
        json!({"name": "GLOBAL", "type": "Selector", "alive": true, "all": all, "now": "DIRECT"}),
    );
    json!({"proxies": proxies})
}

fn node_value(name: &str, outbound: &NamedOutbound) -> Value {
    let kind = match outbound {
        NamedOutbound::Vless(_) => "Vless",
        NamedOutbound::Socks5(_) => "Socks5",
    };
    json!({"name": name, "type": kind, "all":[name], "now":name, "alive":true})
}

fn proxy_value(name: &str, group: &rpc_net::serve::ProxyGroup) -> Value {
    let kind = match group.kind() {
        ProxyGroupKind::Select => "Selector",
        ProxyGroupKind::UrlTest => "URLTest",
        ProxyGroupKind::Fallback => "Fallback",
        ProxyGroupKind::Throughput => "HighestThroughput",
        ProxyGroupKind::LeastLoaded => "LeastLoaded",
        ProxyGroupKind::Weighted => "Weighted",
        ProxyGroupKind::StickyDevice => "StickyDevice",
        ProxyGroupKind::StickyService => "StickyService",
        ProxyGroupKind::ConsistentHash => "ConsistentHash",
        ProxyGroupKind::Adaptive => "Adaptive",
    };
    json!({
        "name": name,
        "type": kind,
        "all": group.members(),
        "now": group.selected(),
        "alive": true,
        "history": []
    })
}

fn rules(state: &ApiState) -> Value {
    let router = state.router.get();
    let rules = router
        .summaries()
        .into_iter()
        .map(|rule| {
            json!({
                "type": rule.kind,
                "payload": rule.payload,
                "proxy": action_name(rule.action),
                "id": rule.index,
                "line": rule.line,
                "hits": rule.hits,
            })
        })
        .collect::<Vec<_>>();
    json!({"rules": rules, "policy_hits": router.policy_hits()})
}

fn action_name(action: Action) -> String {
    match action {
        Action::Direct => "DIRECT".into(),
        Action::Reject => "REJECT".into(),
        Action::Drop => "DROP".into(),
        Action::Outbound(name) => name.to_string(),
        Action::Strict(node) => format!("STRICT:{node}"),
    }
}

fn connections(state: &ApiState) -> Value {
    let (upload, download) = stats::totals();
    let router = state.router.get();
    let list = stats::connections()
        .iter()
        .map(|info| {
            let (host_part, port) = info
                .destination
                .rsplit_once(':')
                .unwrap_or((info.destination.as_str(), ""));
            let host_part = host_part.trim_matches(['[', ']']);
            let destination_ip = if info.host.is_some() { "" } else { host_part };
            // Re-classified with the current rules: the dashboard shows which rule sends this flow where.
            let source_ip = info.source.map(|source| source.ip().to_canonical());
            let device = source_ip.map(|ip| state.router.device(ip));
            let parsed_ip = host_part.parse::<std::net::IpAddr>().ok();
            let (_, rule) = router.classify(&rpc_route::RouteContext {
                domain: info.host.as_deref().or(parsed_ip.is_none().then_some(host_part)),
                destination_ip: parsed_ip,
                source_ip,
                destination_port: port.parse().ok(),
                source_port: info.source.map(|source| source.port()),
                network: Some(info.network),
                device: device.as_deref(),
                ..rpc_route::RouteContext::default()
            });
            let summary = rule.and_then(|index| router.summary(index));
            json!({
                "id": info.id.to_string(),
                "metadata": {
                    "network": info.network,
                    "type": "Intercept",
                    "sourceIP": info.source.map(|source| source.ip().to_string()).unwrap_or_default(),
                    "sourcePort": info.source.map(|source| source.port().to_string()).unwrap_or_default(),
                    "destinationIP": destination_ip,
                    "destinationPort": port,
                    "host": info.host.clone().unwrap_or_default(),
                    "hostSource": info.identity.source,
                    "hostConfidence": info.identity.confidence,
                    "dnsMode": "normal",
                    "processPath": "",
                },
                "upload": info.meter.up(),
                "download": info.meter.down(),
                "start": rfc3339(info.started),
                "chains": info.chain(),
                "rule": summary.as_ref().map_or("Policy", |rule| rule.kind.as_str()),
                "rulePayload": summary.as_ref().map_or("", |rule| rule.payload.as_str()),
                "ruleLine": summary.as_ref().map(|rule| rule.line),
                "device": device,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "downloadTotal": download,
        "uploadTotal": upload,
        "connections": list,
    })
}

fn rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

fn websocket(mut stream: TcpStream, request: Request, state: &ApiState) -> io::Result<()> {
    let key = request
        .header("Sec-WebSocket-Key")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing websocket key"))?;
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(sha.finalize());
    use base64::Engine;
    write!(
        stream,
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Content-Security-Policy: {}\r\n\r\n",
        rpc_net::security::ApiSecurity::CSP
    )?;
    let path = request.path.split('?').next().unwrap_or("");
    let _producer = Producer::start(&state.ws_producers);
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let level = query_param(&request, "level").map(str::to_owned);
    let rank = |level: &str| match level {
        "debug" => 0,
        "info" => 1,
        "warning" => 2,
        "error" => 3,
        _ => 1,
    };
    let minimum = rank(level.as_deref().unwrap_or("info"));
    let mut last_totals = stats::totals();
    let mut last_log = stats::logs_after(0).1;
    loop {
        let values = match path {
            "/traffic" => {
                let totals = stats::totals();
                let value = json!({
                    "up": totals.0.saturating_sub(last_totals.0),
                    "down": totals.1.saturating_sub(last_totals.1),
                });
                last_totals = totals;
                vec![value]
            }
            "/memory" => vec![json!({"inuse": rss_bytes(), "oslimit": 0})],
            "/connections" => vec![connections(state)],
            "/logs" => {
                let (entries, latest) = stats::logs_after(last_log);
                last_log = latest;
                entries
                    .into_iter()
                    .filter(|(entry, _)| rank(entry) >= minimum)
                    .map(|(entry, payload)| json!({"type": entry, "payload": payload}))
                    .collect()
            }
            _ => return Err(io::Error::new(io::ErrorKind::NotFound, "unknown websocket")),
        };
        for value in values {
            write_frame(
                &mut stream,
                serde_json::to_string(&value).unwrap().as_bytes(),
            )?;
        }
        std::thread::sleep(Duration::from_secs(1));
        // Idle streams such as /logs never write, so notice a closed peer here and free the thread.
        stream.set_nonblocking(true)?;
        let closed = matches!(stream.peek(&mut [0]), Ok(0));
        stream.set_nonblocking(false)?;
        if closed {
            return Ok(());
        }
        let _ = state;
    }
}

fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> io::Result<()> {
    if payload.len() > 4 * 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_all(&[0x81])?;
    if payload.len() <= 125 {
        stream.write_all(&[payload.len() as u8])?;
    } else if payload.len() <= 65_535 {
        stream.write_all(&[126])?;
        stream.write_all(&(payload.len() as u16).to_be_bytes())?;
    } else {
        stream.write_all(&[127])?;
        stream.write_all(&(payload.len() as u64).to_be_bytes())?;
    }
    stream.write_all(payload)
}

fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u64>().ok())
        })
        .unwrap_or(0)
        * 1024
}

fn json_error(
    stream: TcpStream,
    status: u16,
    message: &str,
    origin: Option<&str>,
) -> io::Result<()> {
    let body = serde_json::to_vec(&json!({"message": message})).map_err(io::Error::other)?;
    send(stream, status, "application/json", &body, origin)
}

fn send_json(
    stream: TcpStream,
    status: u16,
    value: &Value,
    origin: Option<&str>,
) -> io::Result<()> {
    send(
        stream,
        status,
        "application/json",
        &serde_json::to_vec(value).map_err(io::Error::other)?,
        origin,
    )
}

fn send(
    mut stream: TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    origin: Option<&str>,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: {}\r\n",
        body.len(),
        ApiSecurity::CSP
    )?;
    if let Some(origin) = origin {
        write!(
            stream,
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Headers: Authorization, Content-Type\r\n\
             Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
             Vary: Origin\r\n"
        )?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn start_api() -> (std::net::SocketAddr, String) {
        let (address, token, _) = start_api_with_state();
        (address, token)
    }

    fn start_api_with_state() -> (std::net::SocketAddr, String, Arc<ApiState>) {
        start_api_with_policy(None)
    }

    fn start_api_with_policy(
        config: Option<crate::config::Config>,
    ) -> (std::net::SocketAddr, String, Arc<ApiState>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let token = "0123456789abcdef0123456789abcdef".to_string();
        let security = ApiSecurity::new(token.clone(), [address.to_string()]).unwrap();
        let group = rpc_net::serve::ProxyGroup::new(
            ProxyGroupKind::Select,
            vec!["one".into(), "two".into()],
        );
        let mut state = ApiState::new(
            Live::new(rpc_route::Router::all(Action::Direct)),
            Outbounds {
                groups: Arc::new(HashMap::from([("choice".into(), Arc::new(group))])),
                ..Outbounds::default()
            },
            "splice".into(),
            vec![("ads".into(), "domain".into(), "text".into())],
        );
        state.policy_config = config;
        let state = Arc::new(state);
        let server_state = Arc::clone(&state);
        std::thread::spawn(move || serve(listener, security, server_state).unwrap());
        (address, token, state)
    }

    fn request(
        address: std::net::SocketAddr,
        token: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\n\
             Host: {address}\r\n\
             Authorization: Bearer {token}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let status = response[9..12].parse().unwrap();
        let body = response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap()
            .to_string();
        (status, body)
    }

    #[test]
    fn policy_editor_validates_persists_and_never_publishes_invalid_input() {
        let path = std::env::temp_dir().join(format!(
            "rpx-policy-api-{}-{:x}.json",
            std::process::id(),
            u64::from_ne_bytes(rpc_platform::random_bytes::<8>().unwrap())
        ));
        let original = "version: 2\nrules: []";
        std::fs::write(&path, original).unwrap();
        let (address, token, state) = start_api_with_policy(Some(crate::config::Config {
            policies: Some(path.clone()),
            ..Default::default()
        }));
        let text = "version: 2\ndefault: {type: reject}\nrules:\n - id: video\n   match: {domain_suffix: video.test}\n   action: {type: direct}\n";
        let payload = json!({"text": text}).to_string();
        assert_eq!(
            request(
                address,
                &token,
                "POST",
                "/api/v1/policies/validate",
                &payload
            )
            .0,
            200
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(
            state.router.get().route_domain("unmatched.test"),
            Action::Direct
        );
        assert_eq!(
            request(address, &token, "PUT", "/api/v1/policies", &payload).0,
            200
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(
            state.router.get().route_domain("unmatched.test"),
            Action::Reject
        );
        assert_eq!(
            state.router.get().route_domain("a.video.test"),
            Action::Direct
        );
        let bad = json!({"text": "version: 2\nrules: [{id: invalid, match: {domain_regex: '['}, action: {type: direct}}]"}).to_string();
        assert_eq!(
            request(address, &token, "PUT", "/api/v1/policies", &bad).0,
            400
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(
            state.router.get().route_domain("unmatched.test"),
            Action::Reject
        );
        let (_, exported) = request(address, &token, "GET", "/api/v1/policies", "");
        assert_eq!(
            serde_json::from_str::<Value>(&exported).unwrap()["document"]["rules"][0]["id"],
            "video"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn learning_sessions_follow_the_state_machine_over_rest() {
        let (address, token) = start_api();
        let call =
            |method: &str, path: &str, body: &str| request(address, &token, method, path, body);
        let (status, _) = call(
            "POST",
            "/api/v1/learning/sessions",
            r#"{"device":"d","outbound":"nope"}"#,
        );
        assert_eq!(status, 400, "unknown outbound is refused");
        let (status, body) = call(
            "POST",
            "/api/v1/learning/sessions",
            r#"{"device":"rest-learn-dev","service":"video","outbound":"choice"}"#,
        );
        assert_eq!(status, 200);
        let session: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(session["state"], "baseline");
        let id = session["id"].as_u64().unwrap();
        let path = |suffix: &str| format!("/api/v1/learning/sessions/{id}{suffix}");
        assert_eq!(call("POST", &path("/activate"), "").0, 409);
        assert_eq!(
            call("POST", &path("/arm"), "").0,
            409,
            "baseline has not elapsed"
        );
        assert_eq!(
            call(
                "POST",
                "/api/v1/learning/sessions",
                r#"{"device":"REST-learn-dev","outbound":"choice"}"#
            )
            .0,
            409
        );
        let (_, body) = call("GET", &path(""), "");
        assert!(serde_json::from_str::<Value>(&body).unwrap()["observations"].is_array());
        assert_eq!(call("GET", &path("/recommendations"), "").0, 409);
        assert_eq!(call("POST", &path("/discard"), "").0, 200);
        assert_eq!(call("GET", "/api/v1/learning/sessions/999999", "").0, 404);
    }

    #[test]
    fn learning_recommendations_use_current_knowledge_for_the_sessions_service() {
        let (address, token, state) = start_api_with_state();
        let call =
            |method: &str, path: &str, body: &str| request(address, &token, method, path, body);
        let finish = std::time::Instant::now();
        let active = finish - Duration::from_secs(30);
        let device = "rest-learn-kb";
        let prior_device = "rest-learn-history";
        let prior_active = active - Duration::from_secs(400);
        let prior_id = state
            .learning
            .start(
                prior_device,
                "video",
                "choice",
                prior_active - Duration::from_secs(300),
            )
            .unwrap();
        state.learning.arm(prior_id, prior_active).unwrap();
        state.learning.activate(prior_id, prior_active).unwrap();
        for _ in 0..4 {
            state
                .learning
                .observe(prior_device, "api.video.example", prior_active);
        }
        state
            .learning
            .finish(prior_id, prior_active + Duration::from_secs(60))
            .unwrap();
        let id = state
            .learning
            .start(device, "video", "choice", active - Duration::from_secs(300))
            .unwrap();
        state.learning.arm(id, active).unwrap();
        state.learning.activate(id, active).unwrap();
        for domain in [
            "api.video.example",
            "static.video.example",
            "other.video.example",
            "missing.example",
            "stale.example",
            "zero.example",
        ] {
            for _ in 0..4 {
                state.learning.observe(device, domain, active);
            }
        }
        state.learning.finish(id, finish).unwrap();

        let path = format!("/api/v1/learning/sessions/{id}/recommendations");
        let recommendations = || {
            let (status, body) = call("GET", &path, "");
            assert_eq!(status, 200, "{body}");
            serde_json::from_str::<Value>(&body).unwrap()
        };
        let find = |response: &Value, domain, kind| {
            response["recommendations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["domain"] == domain && item["kind"] == kind)
                .unwrap()
                .clone()
        };
        let before = find(&recommendations(), "api.video.example", "fqdn");
        assert!(before["reasons"].as_array().unwrap().contains(&json!({
            "feature": "temporal", "value": 1.0, "contribution": 0.75
        })));
        assert!(before["reasons"].as_array().unwrap().contains(&json!({
            "feature": "recurrence", "value": 1.0, "contribution": 1.0
        })));
        let import = r#"{"data":"video.example\tvideo\t0.8\t9999999999\nother.video.example\tmusic\t1\t9999999999\nzero.example\tvideo\t0\t9999999999\n"}"#;
        assert_eq!(call("PUT", "/api/v1/kb", import).0, 200);
        // Simulate entries that expired after import, before the next write prunes them.
        {
            let mut kb = state.kb.lock().unwrap();
            assert!(kb.upsert("stale.example", "video", 1.0, 0));
            assert!(kb.upsert("static.video.example", "music", 1.0, 0));
        }

        let response = recommendations();
        let prior = |item: &Value| {
            item["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .find(|reason| reason["feature"] == "kb_prior")
                .unwrap()["contribution"]
                .as_f64()
                .unwrap()
        };
        let after = find(&response, "api.video.example", "fqdn");
        assert!(after["score"].as_f64().unwrap() > before["score"].as_f64().unwrap());
        assert_eq!(prior(&before), 0.0);
        assert_eq!(prior(&after), 1.5);
        assert_eq!(prior(&find(&response, "static.video.example", "fqdn")), 1.5);
        for domain in [
            "other.video.example",
            "missing.example",
            "stale.example",
            "zero.example",
        ] {
            assert_eq!(prior(&find(&response, domain, "fqdn")), 0.0, "{domain}");
        }
        let suffix = find(&response, "video.example", "suffix");
        assert_eq!(prior(&suffix), 1.5);
    }

    #[test]
    fn discovery_agent_token_is_scoped_and_input_is_validated() {
        let (address, admin) = start_api();
        let (status, body) = request(
            address,
            &admin,
            "POST",
            "/api/v1/discovery",
            r#"{"name":"video","related":["video.io"]}"#,
        );
        assert_eq!(status, 200);
        let created: Value = serde_json::from_str(&body).unwrap();
        let (id, agent) = (
            created["id"].as_u64().unwrap(),
            created["agent_token"].as_str().unwrap().to_owned(),
        );
        let submit = format!("/api/v1/discovery/{id}/observations");
        let batch = r#"{"domains":["cdn.video.io","127.0.0.1","http://x.com","router.lan","track.other.com"]}"#;
        let (status, body) = request(address, &agent, "POST", &submit, batch);
        assert_eq!(status, 200, "{body}");
        let counts: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (counts["accepted"].clone(), counts["rejected"].clone()),
            (2.into(), 3.into())
        );
        // The agent token opens nothing else, and a token for another discovery opens nothing here.
        assert_eq!(
            request(
                address,
                &agent,
                "GET",
                &format!("/api/v1/discovery/{id}"),
                ""
            )
            .0,
            401
        );
        assert_eq!(request(address, &agent, "GET", "/api/v1/status", "").0, 401);
        assert_eq!(
            request(
                address,
                &agent,
                "POST",
                "/api/v1/discovery/999/observations",
                batch
            )
            .0,
            401
        );
        assert_eq!(request(address, "wrong", "POST", &submit, batch).0, 401);
        let (_, body) = request(
            address,
            &admin,
            "GET",
            &format!("/api/v1/discovery/{id}"),
            "",
        );
        let detail: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["domains"][0]["sources"][0], "agent");
        assert_eq!(detail["candidates"], 2);
        assert_eq!(
            request(
                address,
                &admin,
                "PUT",
                "/api/v1/kb",
                r#"{"data":"cdn.video.io\tvideo\t0.8\t9999999999\nassets.video.io\tvideo\t0.8\t9999999999\nevilvideo.io\tvideo\t0.8\t9999999999\n"}"#
            )
            .0,
            200
        );
        let discovery_path = format!("/api/v1/discovery/{id}");
        let (status, body) = request(
            address,
            &admin,
            "POST",
            &format!("{discovery_path}/provider"),
            "",
        );
        assert_eq!(status, 200);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["accepted"], 2);
        let (_, body) = request(address, &admin, "GET", &discovery_path, "");
        let detail: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["candidates"], 3);
        assert!(detail["domains"].as_array().unwrap().iter().any(|entry| {
            entry["domain"] == "cdn.video.io" && entry["sources"] == json!(["provider", "agent"])
        }));
        assert_eq!(
            request(
                address,
                &admin,
                "DELETE",
                &format!("/api/v1/discovery/{id}"),
                ""
            )
            .0,
            204
        );
        assert_eq!(
            request(address, &agent, "POST", &submit, batch).0,
            401,
            "deleted token is dead"
        );
    }

    #[test]
    fn websocket_frame_handles_small_and_extended_payloads() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let payload = vec![b'x'; 130];
        write_frame(&mut server, &payload).unwrap();
        let mut bytes = vec![0x81, 126, 0, 130];
        bytes.extend_from_slice(&payload);
        let mut actual = vec![0; 134];
        client.read_exact(&mut actual).unwrap();
        assert_eq!(actual, bytes);
    }

    #[test]
    fn clash_routes_are_available_and_group_selection_works() {
        let (address, token) = start_api();
        for path in [
            "/version",
            "/proxies",
            "/proxies/choice",
            "/group/choice/delay",
            "/rules",
            "/configs",
            "/connections",
            "/providers/proxies",
            "/providers/rules",
        ] {
            let (status, body) = request(address, &token, "GET", path, "");
            assert_eq!(status, 200, "{path}: {body}");
            let _: Value = serde_json::from_str(&body).unwrap();
        }
        let (status, _) = request(
            address,
            &token,
            "PUT",
            "/proxies/choice",
            r#"{"name":"two"}"#,
        );
        assert_eq!(status, 204);
        let (_, body) = request(address, &token, "GET", "/proxies/choice", "");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["now"], "two");
        assert_eq!(
            request(
                address,
                &token,
                "PATCH",
                "/configs",
                r#"{"mode":"copy","log-level":"debug"}"#
            )
            .0,
            200
        );
        assert_eq!(
            request(address, &token, "DELETE", "/connections", "").0,
            204
        );
        assert_eq!(rpc_net::stats::effective_mode(Mode::Splice), Mode::Copy);
        rpc_net::stats::set_mode_override(None);
        assert_eq!(
            request(address, &token, "PUT", "/providers/rules/ads", "").0,
            204
        );
        assert_eq!(
            request(address, &token, "PUT", "/providers/rules/none", "").0,
            404
        );
        assert!(rpc_platform::take_reload());
    }

    #[test]
    fn connections_expose_live_bytes_and_can_be_closed() {
        let (address, token) = start_api();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        let registration = stats::register(
            stats::Descriptor {
                network: "tcp",
                source: Some(peer),
                destination: "example.org:443".into(),
                identity: rpc_net::stats::Identity::resolve(Some("example.org"), true, None),
                chain: vec!["VLESS".into()],
            },
            Some(&server),
        );
        registration.meter.add_up(7);
        registration.meter.add_down(9);
        let (_, body) = request(address, &token, "GET", "/connections", "");
        let body: Value = serde_json::from_str(&body).unwrap();
        let entry = body["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["metadata"]["host"] == "example.org")
            .expect("registered connection is listed");
        assert_eq!(entry["upload"], 7);
        assert_eq!(entry["download"], 9);
        assert_eq!(entry["metadata"]["destinationPort"], "443");
        assert_eq!(entry["chains"][0], "VLESS");
        assert_eq!(entry["metadata"]["hostSource"], "fake-ip");
        assert_eq!(entry["metadata"]["hostConfidence"], 95);
        assert!(entry["start"].as_str().unwrap().ends_with('Z'));
        let id = entry["id"].as_str().unwrap().to_owned();
        assert_eq!(
            request(address, &token, "DELETE", &format!("/connections/{id}"), "").0,
            204
        );
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut byte = [0];
        assert_eq!(client.read(&mut byte).unwrap(), 0);
        assert_eq!(
            request(address, &token, "DELETE", "/connections/999999999", "").0,
            404
        );
    }

    #[test]
    fn delay_reports_timeout_and_rejects_private_urls() {
        let (address, token) = start_api();
        let (status, _) = request(address, &token, "GET", "/proxies/choice/delay", "");
        assert_eq!(status, 504);
        let (status, _) = request(
            address,
            &token,
            "GET",
            "/proxies/choice/delay?url=http%3A%2F%2F192.168.1.1%2F",
            "",
        );
        assert_eq!(status, 400);
    }

    #[test]
    fn knowledge_base_file_roundtrips_and_missing_file_is_empty() {
        let path = std::env::temp_dir().join(format!("rpx-kb-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut kb = rpc_intel::kb::KnowledgeBase::new(Default::default());
        assert_eq!(load_kb(&path, &mut kb, 1000), Ok(0));
        kb.upsert("a.example", "svc", 0.5, 900);
        save_kb(&path, &kb).unwrap();
        let mut loaded = rpc_intel::kb::KnowledgeBase::new(Default::default());
        assert_eq!(load_kb(&path, &mut loaded, 1000), Ok(1));
        assert_eq!(loaded.export(), kb.export());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn domain_graph_snapshot_roundtrips_and_detects_corruption() {
        let path = std::env::temp_dir().join(format!("rpx-graph-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut graph = rpc_intel::graph::DomainDependencyGraph::default();
        let id = graph
            .observe(
                "root.example",
                "child.example",
                rpc_intel::graph::EdgeType::Manual,
                rpc_intel::graph::EvidenceSource::Manual,
                true,
                100,
            )
            .unwrap();
        graph.confirm(id).unwrap();
        save_graph(&path, &graph).unwrap();
        let (loaded, edge_count) = load_graph(&path, Default::default()).unwrap();
        assert_eq!(edge_count, 1);
        assert_eq!(
            loaded
                .edge_between("root.example", "child.example")
                .unwrap()
                .status,
            rpc_intel::graph::EdgeStatus::Confirmed
        );
        std::fs::write(
            &path,
            std::fs::read_to_string(&path)
                .unwrap()
                .replace("root.example", "evil.example"),
        )
        .unwrap();
        assert!(load_graph(&path, Default::default()).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn rest_v1_serves_every_documented_operation() {
        let (address, token, state) = start_api_with_state();
        state
            .graph
            .lock()
            .unwrap()
            .record_activity("example.com")
            .unwrap();
        let (status, body) = request(address, &token, "GET", "/api/v1/openapi.json", "");
        assert_eq!(status, 200);
        let document: Value = serde_json::from_str(&body).unwrap();
        for operation in rest::OPERATIONS {
            assert!(document["paths"][operation.path].is_object());
            let path = operation
                .path
                .replace("{name}", "choice")
                .replace("{id}", "999999999")
                .replace("{domain}", "example.com");
            let payload = match operation.id {
                "selectProxy" => r#"{"name":"two"}"#,
                "addServer" => r#"{"link":"socks5://127.0.0.1:1080"}"#,
                "addGraphEdge" => r#"{"parent":"example.com","child":"child.example"}"#,
                "pinGraphEdge" => r#"{"confidence":0.95}"#,
                "importGraph" => r#"{"data":"RPX-DDG\t1\nN\t0\texample.com\t1\n"}"#,
                "explainRoute" => r#"{"domain":"example.com","port":443,"network":"tcp"}"#,
                "startLearningSession" => r#"{"device":"walk-dev","outbound":"choice"}"#,
                "createDiscovery" | "discoverPassive" => "{}",
                "submitObservations" => r#"{"domains":[]}"#,
                "validatePolicies" | "putPolicies" => r#"{"text":"version: 2\nrules: []"}"#,
                "importClashPolicies" => {
                    r#"{"text":"DOMAIN-SUFFIX,example.test,DIRECT\nMATCH,REJECT"}"#
                }
                "importKnowledgeBase" => r#"{"data":"a.example\tsvc\t0.5\t9999999999\n"}"#,
                _ => "",
            };
            let (status, body) = request(
                address,
                &token,
                operation.method,
                &format!("/api/v1{path}"),
                payload,
            );
            let expected = if matches!(
                operation.id,
                "setSubscription" | "deleteSubscription" | "addServer" | "deleteServer"
            ) {
                503
            } else if matches!(operation.id, "validatePolicies" | "putPolicies") {
                409
            } else if operation.id == "closeConnection"
                || ((operation.path.starts_with("/learning/sessions/")
                    || operation.path.starts_with("/discovery/"))
                    && path.contains("999999999"))
                || matches!(
                    operation.id,
                    "confirmGraphEdge" | "rejectGraphEdge" | "pinGraphEdge" | "deleteGraphEdge"
                )
            {
                404
            } else {
                operation.success
            };
            assert_eq!(status, expected, "{} {}: {body}", operation.method, path);
        }
        let (_, body) = request(
            address,
            &token,
            "POST",
            "/api/v1/rules/explain",
            r#"{"domain":"example.com"}"#,
        );
        let explained: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(explained["action"], "DIRECT");
        let (status, _) = request(
            address,
            &token,
            "PUT",
            "/api/v1/kb",
            r#"{"data":"bad line"}"#,
        );
        assert_eq!(status, 400);
        let (_, body) = request(address, &token, "GET", "/api/v1/kb", "");
        let kb: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(kb["entries"], 1);
        assert_eq!(request(address, &token, "POST", "/api/v1/rules", "").0, 405);
        assert_eq!(request(address, &token, "GET", "/api/v1/nope", "").0, 404);
        assert_eq!(
            request(address, &token, "POST", "/api/v1/rules/explain", "{").0,
            400
        );
        assert_eq!(
            request(
                address,
                &token,
                "POST",
                "/api/v1/rules/explain",
                r#"{"port":70000}"#
            )
            .0,
            400
        );
        let _ = (rpc_platform::take_reload(), rpc_platform::take_rollbacks());
    }

    #[test]
    fn dashboard_shell_is_public_but_host_checked_and_ws_accepts_query_token() {
        let (address, token) = start_api();
        let fetch = |request: String| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut received = Vec::new();
            let mut chunk = [0; 4096];
            while !received.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).unwrap();
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..read]);
            }
            String::from_utf8_lossy(&received).into_owned()
        };
        let page = fetch(format!("GET /ui/ HTTP/1.1\r\nHost: {address}\r\n\r\n"));
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(page.contains("text/html"));
        let script = fetch(format!(
            "GET /ui/app.js HTTP/1.1\r\nHost: {address}\r\n\r\n"
        ));
        assert!(script.contains("text/javascript"));
        let wrong_host = fetch("GET /ui/ HTTP/1.1\r\nHost: evil.example\r\n\r\n".into());
        assert!(wrong_host.starts_with("HTTP/1.1 421"), "{wrong_host}");
        let ws = |query: &str| {
            fetch(format!(
                "GET /traffic{query} HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            ))
        };
        assert!(ws(&format!("?token={token}")).starts_with("HTTP/1.1 101"));
        assert!(ws("?token=wrong-wrong-wrong-wrong-wrong-wrong").starts_with("HTTP/1.1 401"));
        assert!(ws("").starts_with("HTTP/1.1 401"));
    }

    #[test]
    fn event_stream_requires_auth_and_sends_repeated_snapshots() {
        use std::io::{BufRead, BufReader};
        let (address, token) = start_api();
        let path = "/api/v1/events?topics=2000%3A%2Fstatus%2C2000%3A%2Fconnections";
        assert_eq!(request(address, "", "GET", path, "").0, 401);
        assert_eq!(
            request(
                address,
                &token,
                "GET",
                "/api/v1/events?topics=2000:/openapi.json",
                ""
            )
            .0,
            400
        );
        assert_eq!(
            request(
                address,
                "",
                "GET",
                &format!("/api/v1/status?token={token}"),
                ""
            )
            .0,
            401
        );

        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET {path}&token={token} HTTP/1.1\r\nHost: {address}\r\nAccept: text/event-stream\r\n\r\n"
        ).unwrap();
        let mut lines = BufReader::new(stream).lines().map(Result::unwrap);
        assert_eq!(lines.next().as_deref(), Some("HTTP/1.1 200 OK"));
        let headers: Vec<_> = lines.by_ref().take_while(|line| !line.is_empty()).collect();
        assert!(
            headers
                .iter()
                .any(|header| header == "Content-Type: text/event-stream")
        );
        let mut events = lines.filter_map(|line| {
            line.strip_prefix("data: ")
                .map(|data| serde_json::from_str::<Value>(data).unwrap())
        });
        let status = events.next().unwrap();
        assert_eq!(status["path"], "/status");
        assert!(status["data"]["version"].is_string());
        let connections = events.next().unwrap();
        assert_eq!(connections["path"], "/connections");
        assert!(connections["data"]["connections"].is_array());
        let next_status = events.next().unwrap();
        assert_eq!(next_status["path"], "/status");
        assert!(
            next_status["data"]["uptime_seconds"].as_u64()
                > status["data"]["uptime_seconds"].as_u64()
        );
    }

    #[test]
    fn rfc3339_formats_known_instants() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_secs(1_709_164_800 + 3_661)),
            "2024-02-29T01:01:01Z"
        );
    }

    #[test]
    fn clash_api_rejects_bad_auth_host_and_origin() {
        let (address, token) = start_api();
        let (status, _) = request(address, "wrong", "GET", "/version", "");
        assert_eq!(status, 401);
        let mut stream = TcpStream::connect(address).unwrap();
        write!(
            stream,
            "GET /version HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 421 "));
    }

    #[test]
    fn cors_preflight_accepts_only_allowlisted_origin() {
        let (address, token) = start_api();
        let allowed = format!("http://{address}");
        for (origin, expected) in [(allowed.as_str(), "204"), ("https://evil.example", "403")] {
            let mut stream = TcpStream::connect(address).unwrap();
            write!(
                stream,
                "OPTIONS /proxies HTTP/1.1\r\n\
                 Host: {address}\r\n\
                 Origin: {origin}\r\n\
                 Authorization: Bearer {token}\r\n\
                 Connection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {expected} ")));
            if origin == allowed {
                assert!(response.contains("Access-Control-Allow-Origin"));
            } else {
                assert!(!response.contains("Access-Control-Allow-Origin"));
            }
        }
    }

    #[test]
    fn confirmed_graph_edge_updates_live_routes_and_deletion_removes_inheritance() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let token = "0123456789abcdef0123456789abcdef".to_string();
        let security = ApiSecurity::new(token.clone(), [address.to_string()]).unwrap();
        let router =
            rpc_route::Router::parse("DOMAIN,service.example,proxy\nMATCH,DIRECT").unwrap();
        let mut api_state = ApiState::new(
            Live::new(router),
            Outbounds::default(),
            "splice".into(),
            Vec::new(),
        );
        api_state.graph_mode = rpc_intel::graph::GraphMode::Auto;
        let state = Arc::new(api_state);
        let server_state = Arc::clone(&state);
        std::thread::spawn(move || serve(listener, security, server_state).unwrap());

        let (status, body) = request(
            address,
            &token,
            "POST",
            "/api/v1/graph/edges",
            r#"{"parent":"service.example","child":"cdn.example"}"#,
        );
        assert_eq!(status, 201, "{body}");
        let edge_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_u64()
            .unwrap();
        let context = rpc_route::RouteContext {
            domain: Some("cdn.example"),
            ..rpc_route::RouteContext::default()
        };
        assert_eq!(
            state.router.get().route(&context),
            Action::Outbound("proxy".into())
        );
        let (status, body) = request(
            address,
            &token,
            "DELETE",
            &format!("/api/v1/graph/edges/{edge_id}"),
            "",
        );
        assert_eq!(status, 204, "{body}");
        assert_eq!(state.router.get().route(&context), Action::Direct);
    }

    #[test]
    fn graph_edges_are_available_through_authenticated_management_api() {
        let (address, token) = start_api();
        let (status, body) = request(
            address,
            &token,
            "POST",
            "/api/v1/graph/edges",
            r#"{"parent":"root.example","child":"cdn.example"}"#,
        );
        assert_eq!(status, 201, "{body}");
        let edge_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_u64()
            .unwrap();
        let (status, body) = request(address, &token, "GET", "/api/v1/graph/stats", "");
        assert_eq!(status, 200, "{body}");
        let stats: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(stats["edges"], 1);
        let (status, body) = request(
            address,
            &token,
            "GET",
            "/api/v1/graph/domain/cdn.example",
            "",
        );
        assert_eq!(status, 200, "{body}");
        let domain: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(domain["parents"][0]["id"], edge_id);
        let (status, _) = request(
            address,
            &token,
            "POST",
            &format!("/api/v1/graph/edges/{edge_id}/reject"),
            "",
        );
        assert_eq!(status, 200);
        let (status, body) = request(address, &token, "GET", "/api/v1/graph/edges", "");
        assert_eq!(status, 200, "{body}");
        let edges: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(edges["edges"][0]["status"], "rejected");
    }

    #[test]
    fn websocket_endpoints_complete_handshake_and_send_frames() {
        let (address, token) = start_api();
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            stream,
            "GET /traffic HTTP/1.1\r\n\
             Host: {address}\r\n\
             Authorization: Bearer {token}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .unwrap();
        let mut received = Vec::new();
        let mut chunk = [0; 256];
        while !received.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut chunk).unwrap();
            received.extend_from_slice(&chunk[..read]);
        }
        let response = String::from_utf8_lossy(&received);
        assert!(response.contains("HTTP/1.1 101 Switching Protocols"));
        assert!(response.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    }

    #[test]
    fn websocket_producers_exist_only_while_subscribed() {
        let (address, token) = start_api();
        let producers = || {
            let (_, body) = request(address, &token, "GET", "/debug/producers", "");
            serde_json::from_str::<Value>(&body).unwrap()["producers"]
                .as_u64()
                .unwrap()
        };
        assert_eq!(producers(), 0);
        let mut stream = TcpStream::connect(address).unwrap();
        write!(
            stream,
            "GET /traffic HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {token}\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut chunk = [0; 512];
        assert!(stream.read(&mut chunk).unwrap() > 0);
        assert_eq!(producers(), 1);
        drop(stream);
        for _ in 0..40 {
            if producers() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("producer outlived its subscriber");
    }
}
