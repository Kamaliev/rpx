//! REST v1 control plane. The OpenAPI document is generated from `OPERATIONS`, the same table the
//! router is tested against, so documented paths cannot drift from implemented ones.

use super::{ApiState, Request, action_name, connections, json_error, proxies, proxy_value, rules};
use super::{send, send_json};
use rpc_net::stats;
use rpc_route::RouteContext;
use serde_json::{Value, json};
use std::io;
use std::net::{IpAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) struct Operation {
    pub method: &'static str,
    pub path: &'static str,
    pub id: &'static str,
    pub summary: &'static str,
    pub tag: &'static str,
    pub success: u16,
    pub body: bool,
}

pub(super) const OPERATIONS: &[Operation] = &[
    op(
        "GET",
        "/subscription",
        "getSubscription",
        "Current subscription and refresh status",
        "proxies",
        200,
        false,
    ),
    op(
        "PUT",
        "/subscription",
        "setSubscription",
        "Validate and save subscription settings",
        "proxies",
        200,
        true,
    ),
    op(
        "DELETE",
        "/subscription",
        "deleteSubscription",
        "Remove the dashboard-saved subscription",
        "proxies",
        204,
        false,
    ),
    op(
        "GET",
        "/servers",
        "listServers",
        "Servers added one by one in the dashboard",
        "proxies",
        200,
        false,
    ),
    op(
        "POST",
        "/servers",
        "addServer",
        "Validate and save a vless:// or socks5:// server in the manual group",
        "proxies",
        201,
        true,
    ),
    op(
        "DELETE",
        "/servers/{name}",
        "deleteServer",
        "Remove a manually added server",
        "proxies",
        204,
        false,
    ),
    op(
        "GET",
        "/status",
        "getStatus",
        "Daemon status",
        "system",
        200,
        false,
    ),
    op(
        "GET",
        "/system",
        "getSystem",
        "Host CPU, memory, load, temperature and interface counters",
        "system",
        200,
        false,
    ),
    op(
        "GET",
        "/proxies",
        "listProxies",
        "Outbounds and proxy groups",
        "proxies",
        200,
        false,
    ),
    op(
        "GET",
        "/proxies/{name}",
        "getProxy",
        "One outbound or group",
        "proxies",
        200,
        false,
    ),
    op(
        "PUT",
        "/proxies/{name}/selection",
        "selectProxy",
        "Select a member of a select group",
        "proxies",
        204,
        true,
    ),
    op(
        "GET",
        "/learning/sessions",
        "listLearningSessions",
        "Learning sessions",
        "learning",
        200,
        false,
    ),
    op(
        "POST",
        "/learning/sessions",
        "startLearningSession",
        "Start a learning session (baseline phase)",
        "learning",
        200,
        true,
    ),
    op(
        "GET",
        "/learning/sessions/{id}",
        "getLearningSession",
        "One learning session with observed domains",
        "learning",
        200,
        false,
    ),
    op(
        "GET",
        "/learning/sessions/{id}/recommendations",
        "getLearningRecommendations",
        "Scored domain recommendations with reasons (review or applied sessions)",
        "learning",
        200,
        false,
    ),
    op(
        "POST",
        "/learning/sessions/{id}/arm",
        "armLearningSession",
        "Baseline finished; wait for the app to be opened",
        "learning",
        200,
        false,
    ),
    op(
        "POST",
        "/learning/sessions/{id}/activate",
        "activateLearningSession",
        "Start the active phase and route the device through the proxy",
        "learning",
        200,
        false,
    ),
    op(
        "POST",
        "/learning/sessions/{id}/finish",
        "finishLearningSession",
        "End the active phase and restore the device's routing",
        "learning",
        200,
        false,
    ),
    op(
        "POST",
        "/learning/sessions/{id}/apply",
        "applyLearningSession",
        "Accept the reviewed session",
        "learning",
        200,
        false,
    ),
    op(
        "POST",
        "/learning/sessions/{id}/discard",
        "discardLearningSession",
        "Cancel or discard a session",
        "learning",
        200,
        false,
    ),
    op(
        "GET",
        "/discovery",
        "listDiscoveries",
        "Discovery runs",
        "discovery",
        200,
        false,
    ),
    op(
        "POST",
        "/discovery",
        "createDiscovery",
        "Create a discovery; returns the agent token once",
        "discovery",
        200,
        true,
    ),
    op(
        "GET",
        "/discovery/{id}",
        "getDiscovery",
        "Candidates with sources and confidence",
        "discovery",
        200,
        false,
    ),
    op(
        "DELETE",
        "/discovery/{id}",
        "deleteDiscovery",
        "Delete a discovery",
        "discovery",
        204,
        false,
    ),
    op(
        "POST",
        "/discovery/{id}/passive",
        "discoverPassive",
        "Add domains from a learning session",
        "discovery",
        200,
        true,
    ),
    op(
        "POST",
        "/discovery/{id}/provider",
        "discoverProvider",
        "Add related domains from local rules and providers",
        "discovery",
        200,
        false,
    ),
    op(
        "POST",
        "/discovery/{id}/observations",
        "submitObservations",
        "Agent: report domains seen by a browser (agent token allowed)",
        "discovery",
        200,
        true,
    ),
    op(
        "GET",
        "/rules",
        "listRules",
        "Compiled rules in match order",
        "rules",
        200,
        false,
    ),
    op(
        "GET",
        "/rules/diagnostics",
        "listRuleDiagnostics",
        "Shadowed, unreachable and duplicate rules",
        "rules",
        200,
        false,
    ),
    op(
        "POST",
        "/rules/explain",
        "explainRoute",
        "Trace first-match routing",
        "rules",
        200,
        true,
    ),
    op(
        "GET",
        "/kb",
        "exportKnowledgeBase",
        "Export the knowledge base (tab-separated text in `data`)",
        "intelligence",
        200,
        false,
    ),
    op(
        "PUT",
        "/kb",
        "importKnowledgeBase",
        "Merge an exported knowledge base ({\"data\": text}); malformed input changes nothing",
        "intelligence",
        200,
        true,
    ),
    op(
        "GET",
        "/adaptive",
        "getAdaptive",
        "Adaptive routing state and temporary rules",
        "intelligence",
        200,
        false,
    ),
    op(
        "GET",
        "/fake-ip",
        "getFakeIp",
        "Fake-IP pool statistics",
        "dns",
        200,
        false,
    ),
    op(
        "GET",
        "/devices",
        "listDevices",
        "LAN devices seen in active connections, with temporary routing overrides",
        "devices",
        200,
        false,
    ),
    op(
        "GET",
        "/update",
        "getUpdateStatus",
        "Running version and whether a previous binary is kept for rollback",
        "system",
        200,
        false,
    ),
    op(
        "GET",
        "/connections",
        "listConnections",
        "Active connections",
        "connections",
        200,
        false,
    ),
    op(
        "DELETE",
        "/connections",
        "closeConnections",
        "Close all connections",
        "connections",
        204,
        false,
    ),
    op(
        "DELETE",
        "/connections/{id}",
        "closeConnection",
        "Close one connection",
        "connections",
        204,
        false,
    ),
    op(
        "POST",
        "/config/reload",
        "reloadConfig",
        "Validate and apply the config file",
        "config",
        202,
        false,
    ),
    op(
        "POST",
        "/config/rollback",
        "rollbackConfig",
        "Return to the previous config",
        "config",
        202,
        false,
    ),
    op(
        "GET",
        "/openapi.json",
        "getOpenApi",
        "This document",
        "system",
        200,
        false,
    ),
];

const fn op(
    method: &'static str,
    path: &'static str,
    id: &'static str,
    summary: &'static str,
    tag: &'static str,
    success: u16,
    body: bool,
) -> Operation {
    Operation {
        method,
        path,
        id,
        summary,
        tag,
        success,
        body,
    }
}

pub(super) fn openapi() -> Value {
    let mut paths = serde_json::Map::new();
    let mut tags = std::collections::BTreeSet::new();
    for operation in OPERATIONS {
        tags.insert(operation.tag);
        let mut parameters = Vec::new();
        for name in ["name", "id"] {
            if operation.path.contains(&format!("{{{name}}}")) {
                parameters.push(json!({
                    "name": name, "in": "path", "required": true, "schema": {"type": "string"}
                }));
            }
        }
        let mut responses = serde_json::Map::new();
        responses.insert(
            operation.success.to_string(),
            if operation.success == 200 {
                json!({"description": "Success", "content": {"application/json": {"schema": {"type": "object"}}}})
            } else {
                json!({"description": "Success"})
            },
        );
        for status in [400, 401, 403, 404, 409, 429] {
            responses.insert(
                status.to_string(),
                json!({"$ref": "#/components/responses/Error"}),
            );
        }
        let mut value = json!({
            "operationId": operation.id,
            "description": operation.summary,
            "tags": [operation.tag],
            "parameters": parameters,
            "responses": responses,
        });
        if operation.body {
            value["requestBody"] = json!({
                "required": true,
                "content": {"application/json": {"schema": {"type": "object"}}}
            });
        }
        paths
            .entry(operation.path.to_string())
            .or_insert_with(|| json!({}))[operation.method.to_ascii_lowercase()] = value;
    }
    json!({
        "openapi": "3.0.3",
        "info": {"title": "rpx management API", "version": "1.0.0", "description": "REST v1 control plane for rpx."},
        "servers": [{"url": "/api/v1"}],
        "security": [{"bearer": []}],
        "tags": tags.into_iter().map(|name| json!({"name": name})).collect::<Vec<_>>(),
        "paths": paths,
        "components": {
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "responses": {
                "Error": {
                    "description": "Error",
                    "content": {"application/json": {"schema": {
                        "type": "object",
                        "required": ["message"],
                        "properties": {"message": {"type": "string"}}
                    }}}
                }
            }
        }
    })
}

fn matches(template: &str, path: &str) -> Option<Option<String>> {
    match template.split_once('{') {
        None => (template == path).then_some(None),
        Some((prefix, rest)) => {
            let suffix = rest.split_once('}').map_or("", |(_, suffix)| suffix);
            let middle = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
            (!middle.is_empty() && !middle.contains('/')).then(|| Some(middle.to_string()))
        }
    }
}

pub(super) fn route(stream: TcpStream, request: Request, state: &ApiState) -> io::Result<()> {
    let origin = request.header("Origin");
    let path = request.path.split('?').next().unwrap_or("");
    let path = path.trim_start_matches("/api/v1").trim_end_matches('/');
    let mut path_matched = false;
    for operation in OPERATIONS {
        let Some(parameter) = matches(operation.path, path) else {
            continue;
        };
        path_matched = true;
        if operation.method == request.method {
            return dispatch(stream, &request, state, operation, parameter.as_deref());
        }
    }
    if path_matched {
        json_error(stream, 405, "method not allowed", origin)
    } else {
        json_error(stream, 404, "not found", origin)
    }
}

fn session_value(session: &rpc_intel::learning::Session, now: Instant, detail: bool) -> Value {
    let mut value = json!({
        "id": session.id,
        "device": session.device,
        "service": session.service,
        "outbound": session.outbound,
        "state": session.state.as_str(),
        "reason": session.reason,
        "age_seconds": session.age(now).as_secs(),
        "domains": session.observations.len(),
        "dropped": session.dropped,
    });
    if detail {
        let mut domains: Vec<_> = session.observations.iter().collect();
        domains
            .sort_by(|a, b| (b.1.active, b.1.baseline, a.0).cmp(&(a.1.active, a.1.baseline, b.0)));
        value["observations"] = Value::Array(
            domains
                .into_iter()
                .take(500)
                .map(|(domain, o)| {
                    json!({"domain": domain, "baseline": o.baseline, "active": o.active, "bytes": o.bytes})
                })
                .collect(),
        );
    }
    value
}

fn learning_response(state: &ApiState, id: u64, now: Instant) -> Value {
    state
        .learning
        .get(id, now)
        .map_or(Value::Null, |session| session_value(&session, now, false))
}

fn discovery_summary(d: &rpc_intel::discovery::Discovery) -> Value {
    json!({
        "id": d.id,
        "name": d.name,
        "related": d.related,
        "candidates": d.candidates().len(),
        "dropped": d.dropped,
    })
}

fn discovery_detail(d: &rpc_intel::discovery::Discovery) -> Value {
    let mut value = discovery_summary(d);
    value["domains"] = Value::Array(
        d.candidates()
            .iter()
            .map(|c| {
                json!({
                    "domain": c.domain,
                    "sources": c.sources.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                    "confidence": (c.confidence() * 1000.0).round() / 1000.0,
                })
            })
            .collect(),
    );
    value
}

fn discovery_error(
    stream: TcpStream,
    error: rpc_intel::discovery::Error,
    origin: Option<&str>,
) -> io::Result<()> {
    use rpc_intel::discovery::Error;
    let status = match error {
        Error::NotFound => 404,
        Error::TooMany => 429,
        Error::Invalid(_) => 400,
    };
    json_error(stream, status, &error.to_string(), origin)
}

fn learning_error(
    stream: TcpStream,
    error: rpc_intel::learning::Error,
    origin: Option<&str>,
) -> io::Result<()> {
    use rpc_intel::learning::Error;
    let status = match error {
        Error::NotFound => 404,
        Error::Conflict(_) => 409,
        Error::TooMany => 429,
        Error::Invalid(_) => 400,
    };
    json_error(stream, status, &error.to_string(), origin)
}

fn devices(state: &ApiState) -> Value {
    let mut seen: std::collections::BTreeMap<String, (String, usize, u64, u64)> =
        Default::default();
    for info in stats::connections() {
        let Some(source) = info.source else { continue };
        let ip = source.ip().to_canonical();
        let entry = seen
            .entry(ip.to_string())
            .or_insert_with(|| (state.router.device(ip), 0, 0, 0));
        entry.1 += 1;
        entry.2 += info.meter.up();
        entry.3 += info.meter.down();
    }
    let items = seen
        .into_iter()
        .map(|(ip, (name, connections, upload, download))| {
            json!({
                "ip": ip,
                "name": name,
                "connections": connections,
                "upload": upload,
                "download": download,
                "override": rpc_route::temporary::lookup(&name).map(action_name),
            })
        })
        .collect::<Vec<_>>();
    json!({"devices": items})
}

fn update_status(state: &ApiState) -> Value {
    let executable = std::env::current_exe().ok();
    let previous = executable.as_ref().and_then(|path| {
        let mut name = path.as_os_str().to_owned();
        name.push(".prev");
        std::fs::metadata(std::path::PathBuf::from(name)).ok()
    });
    json!({
        "version": crate::releases::VERSION,
        "github": state.releases.as_ref().map(crate::releases::Checker::snapshot),
        "binary": executable.map(|path| path.display().to_string()),
        "previous_available": previous.is_some(),
        "previous_size": previous.map(|meta| meta.len()),
    })
}

pub(super) fn live_topic(path: &str) -> Option<(&'static str, Option<String>)> {
    OPERATIONS
        .iter()
        .filter(|operation| operation.method == "GET")
        .find_map(|operation| {
            let parameter = matches(operation.path, path)?;
            match operation.id {
                "getLearningSession" if parameter.as_deref()?.parse::<u64>().is_err() => None,
                "getSubscription"
                | "getStatus"
                | "getSystem"
                | "listProxies"
                | "listRules"
                | "listRuleDiagnostics"
                | "listDevices"
                | "getFakeIp"
                | "listLearningSessions"
                | "getLearningSession"
                | "listDiscoveries"
                | "listConnections"
                | "getUpdateStatus" => Some((operation.id, parameter)),
                _ => None,
            }
        })
}

pub(super) fn snapshot(
    state: &ApiState,
    id: &str,
    parameter: Option<&str>,
) -> Option<Result<Value, &'static str>> {
    Some(Ok(match id {
        "getSubscription" => state
            .subscriptions
            .as_ref()
            .map_or_else(|| json!({"configured":false}), |m| m.status()),
        "getStatus" => {
            let (upload, download) = stats::totals();
            json!({
                "version": crate::releases::VERSION,
                "uptime_seconds": state.started.elapsed().as_secs(),
                "relay_mode": state.mode.read().unwrap().clone(),
                "rules": state.router.get().len(),
                "connections": stats::connections().len(),
                "upload_total": upload,
                "download_total": download,
                "ws_producers": state.ws_producers.load(Ordering::Relaxed),
            })
        }
        "getSystem" => super::system::snapshot(),
        "listProxies" => proxies(state),
        "listRules" => rules(state),
        "listRuleDiagnostics" => {
            let router = state.router.get();
            let items = router
                .diagnostics()
                .iter()
                .map(|diagnostic| {
                    json!({
                        "kind": format!("{:?}", diagnostic.kind).to_ascii_lowercase(),
                        "line": diagnostic.line,
                        "message": diagnostic.message,
                    })
                })
                .collect::<Vec<_>>();
            json!({"diagnostics": items})
        }
        "listDevices" => devices(state),
        "getFakeIp" => match state.fake.get() {
            Some(store) => {
                let store = store.lock().unwrap();
                let stats = store.stats();
                json!({
                    "enabled": true,
                    "entries": store.len(),
                    "active_sessions": stats.active_sessions,
                    "exhausted": stats.exhausted,
                    "quota_rejected": stats.quota_rejected,
                })
            }
            None => json!({"enabled": false}),
        },
        "listLearningSessions" => {
            let now = Instant::now();
            json!({"sessions": state.learning.sessions(now).iter()
                .map(|session| session_value(session, now, false)).collect::<Vec<_>>()})
        }
        "getLearningSession" => {
            let now = Instant::now();
            match parameter
                .and_then(|id| id.parse::<u64>().ok())
                .and_then(|id| state.learning.get(id, now))
            {
                Some(session) => session_value(&session, now, true),
                None => return Some(Err("session not found")),
            }
        }
        "listDiscoveries" => json!({"discoveries": state.discovery.list(discovery_summary)}),
        "listConnections" => connections(state),
        "getUpdateStatus" => update_status(state),
        _ => return None,
    }))
}

fn dispatch(
    stream: TcpStream,
    request: &Request,
    state: &ApiState,
    operation: &Operation,
    parameter: Option<&str>,
) -> io::Result<()> {
    let origin = request.header("Origin");
    let body = || -> Result<Value, String> {
        serde_json::from_slice(&request.body).map_err(|error| format!("invalid JSON body: {error}"))
    };
    if let Some(result) = snapshot(state, operation.id, parameter) {
        return match result {
            Ok(value) => send_json(stream, operation.success, &value, origin),
            Err(error) => json_error(stream, 404, error, origin),
        };
    }
    let outbounds = state.outbounds.snapshot();
    let value = match operation.id {
        "setSubscription" => {
            let Some(manager) = &state.subscriptions else {
                return json_error(stream, 503, "Subscription management unavailable", origin);
            };
            let input = match body() {
                Ok(v) => v,
                Err(e) => return json_error(stream, 400, &e, origin),
            };
            if let Err((status, e)) = manager.configure(&input) {
                return json_error(stream, status, &e, origin);
            }
            manager.status()
        }
        "getProxy" => {
            let name = parameter.unwrap_or_default();
            match (outbounds.groups.get(name), outbounds.named.get(name)) {
                (Some(group), _) => proxy_value(name, group),
                (None, Some(node)) => super::node_value(name, node),
                _ => return json_error(stream, 404, "proxy not found", origin),
            }
        }
        "selectProxy" => {
            let name = parameter.unwrap_or_default();
            let Some(group) = outbounds.groups.get(name) else {
                return json_error(stream, 404, "proxy group not found", origin);
            };
            let member = match body() {
                Ok(body) => body.get("name").and_then(Value::as_str).map(str::to_owned),
                Err(error) => return json_error(stream, 400, &error, origin),
            };
            let Some(member) = member else {
                return json_error(stream, 400, "missing name", origin);
            };
            return match group.select(&member) {
                Ok(()) => send(stream, 204, "application/json", b"", origin),
                Err(error) => json_error(stream, 400, &error, origin),
            };
        }
        "deleteSubscription" => {
            let Some(manager) = &state.subscriptions else {
                return json_error(stream, 503, "Subscription management unavailable", origin);
            };
            return match manager.remove_subscription() {
                Ok(()) => send(stream, 204, "application/json", b"", origin),
                Err((status, e)) => json_error(stream, status, &e, origin),
            };
        }
        "listServers" => state.subscriptions.as_ref().map_or_else(
            || json!({"group": crate::subscription::MANUAL_GROUP, "servers": []}),
            |m| m.servers(),
        ),
        "addServer" => {
            let Some(manager) = &state.subscriptions else {
                return json_error(stream, 503, "Server management unavailable", origin);
            };
            let input = match body() {
                Ok(input) => input,
                Err(error) => return json_error(stream, 400, &error, origin),
            };
            match manager.add_server(&input) {
                Ok(value) => value,
                Err((status, e)) => return json_error(stream, status, &e, origin),
            }
        }
        "deleteServer" => {
            let Some(manager) = &state.subscriptions else {
                return json_error(stream, 503, "Server management unavailable", origin);
            };
            return match manager.remove_server(parameter.unwrap_or_default()) {
                Ok(()) => send(stream, 204, "application/json", b"", origin),
                Err((status, e)) => json_error(stream, status, &e, origin),
            };
        }
        "explainRoute" => {
            let input = match body() {
                Ok(input) => input,
                Err(error) => return json_error(stream, 400, &error, origin),
            };
            let ip = |key: &str| -> Result<Option<IpAddr>, String> {
                input
                    .get(key)
                    .and_then(Value::as_str)
                    .map(|value| {
                        value
                            .parse()
                            .map_err(|_| format!("{key} is not an IP address"))
                    })
                    .transpose()
            };
            let (destination_ip, source_ip) = match (ip("ip"), ip("source_ip")) {
                (Ok(destination), Ok(source)) => (destination, source),
                (Err(error), _) | (_, Err(error)) => {
                    return json_error(stream, 400, &error, origin);
                }
            };
            let text = |key: &str| input.get(key).and_then(Value::as_str);
            let network = text("network");
            if network.is_some_and(|network| !matches!(network, "tcp" | "udp")) {
                return json_error(stream, 400, "network must be tcp or udp", origin);
            }
            let port = match input
                .get("port")
                .map(|port| port.as_u64().and_then(|p| u16::try_from(p).ok()))
            {
                Some(None) => return json_error(stream, 400, "port must be 0-65535", origin),
                Some(port) => port,
                None => None,
            };
            let explanation = state.router.get().route_explain(&RouteContext {
                domain: text("domain"),
                destination_ip,
                source_ip,
                destination_port: port,
                network,
                device: text("device"),
                ..RouteContext::default()
            });
            json!({
                "action": action_name(explanation.action),
                "selected_rule": explanation.selected_rule,
                "steps": explanation.steps.iter().map(|step| json!({
                    "rule": step.rule_index,
                    "line": step.line,
                    "kind": step.kind,
                    "matched": step.matched,
                    "selected": step.selected,
                })).collect::<Vec<_>>(),
            })
        }
        "exportKnowledgeBase" => {
            let kb = state.kb.lock().unwrap();
            json!({"entries": kb.len(), "data": kb.export()})
        }
        "importKnowledgeBase" => {
            let input = match body() {
                Ok(input) => input,
                Err(error) => return json_error(stream, 400, &error, origin),
            };
            let Some(data) = input.get("data").and_then(Value::as_str) else {
                return json_error(stream, 400, "data must be a string", origin);
            };
            if data.len() > 4 << 20 {
                return json_error(stream, 413, "data too large", origin);
            }
            let now = unix_now();
            let mut kb = state.kb.lock().unwrap();
            match kb.import(data, now) {
                Ok(count) => {
                    if let Some(path) = &state.kb_path
                        && let Err(error) = super::save_kb(path, &kb)
                    {
                        return json_error(stream, 500, &format!("saving kb: {error}"), origin);
                    }
                    json!({"imported": count, "entries": kb.len()})
                }
                Err(error) => return json_error(stream, 400, &error.to_string(), origin),
            }
        }
        "getAdaptive" => {
            let now = Instant::now();
            json!({
                "enabled": state.adaptive.enabled(),
                "rules": state.adaptive.active_rules(now).iter().map(|r| json!({
                    "domain": r.domain,
                    "outbound": r.outbound,
                    "expires_in_seconds": r.expires.saturating_duration_since(now).as_secs(),
                })).collect::<Vec<_>>(),
            })
        }
        "startLearningSession" => {
            let input = match body() {
                Ok(input) => input,
                Err(error) => return json_error(stream, 400, &error, origin),
            };
            let text = |key: &str| input.get(key).and_then(Value::as_str).unwrap_or("");
            let outbound = text("outbound");
            if !outbounds.named.contains_key(outbound) && !outbounds.groups.contains_key(outbound) {
                return json_error(stream, 400, "unknown outbound", origin);
            }
            let now = Instant::now();
            match state
                .learning
                .start(text("device"), text("service"), outbound, now)
            {
                Ok(id) => learning_response(state, id, now),
                Err(error) => return learning_error(stream, error, origin),
            }
        }
        "getLearningRecommendations" => {
            use rpc_intel::learning::State;
            let now = Instant::now();
            let Some((session, recurrence)) = parameter
                .and_then(|id| id.parse::<u64>().ok())
                .and_then(|id| state.learning.recommendation_snapshot(id, now))
            else {
                return json_error(stream, 404, "session not found", origin);
            };
            if !matches!(session.state, State::Review | State::Applied) {
                return json_error(
                    stream,
                    409,
                    "session has not finished its active phase",
                    origin,
                );
            }
            let mut context = {
                let kb = state.kb.lock().unwrap();
                rpc_intel::scoring::Context::from_knowledge_base(&session, &kb, unix_now())
            };
            context.recurrence = recurrence;
            context.blocked_direct = session
                .blocked_direct_domains()
                .map(str::to_owned)
                .collect();
            let router = state.router.get();
            let category = session.service.trim().to_ascii_lowercase();
            context.include_known(&session, |domain| {
                router.geosite_contains(&category, domain)
            });
            let items = rpc_intel::scoring::recommend(&session, &context);
            let round = |value: f64| (value * 1000.0).round() / 1000.0;
            json!({"threshold": rpc_intel::scoring::THRESHOLD, "recommendations": items.iter().map(|r| json!({
                "domain": r.domain,
                "kind": match r.kind { rpc_intel::scoring::Kind::Fqdn => "fqdn", _ => "suffix" },
                "score": round(r.score),
                "recommended": r.recommended,
                "requires_confirmation": r.requires_confirmation,
                "reasons": r.reasons.iter().map(|x| json!({
                    "feature": x.feature, "value": round(x.value), "contribution": round(x.contribution),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>()})
        }
        "armLearningSession"
        | "activateLearningSession"
        | "finishLearningSession"
        | "applyLearningSession"
        | "discardLearningSession" => {
            let Some(id) = parameter.and_then(|id| id.parse::<u64>().ok()) else {
                return json_error(stream, 404, "session not found", origin);
            };
            let now = Instant::now();
            let engine = &state.learning;
            let result = match operation.id {
                "armLearningSession" => engine.arm(id, now),
                "activateLearningSession" => engine.activate(id, now),
                "finishLearningSession" => engine.finish(id, now),
                "applyLearningSession" => engine.apply(id, now),
                _ => engine.discard(id, now),
            };
            match result {
                Ok(()) => learning_response(state, id, now),
                Err(error) => return learning_error(stream, error, origin),
            }
        }
        "createDiscovery" => {
            let input = match body() {
                Ok(input) => input,
                Err(error) => return json_error(stream, 400, &error, origin),
            };
            let related: Vec<String> = input
                .get("related")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let token = match rpc_platform::random_bytes::<24>() {
                Ok(bytes) => bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                Err(_) => return json_error(stream, 500, "no randomness available", origin),
            };
            let name = input.get("name").and_then(Value::as_str).unwrap_or("");
            match state.discovery.create(name, &related, token.clone()) {
                Ok(id) => {
                    let mut value = state.discovery.with(id, discovery_summary).unwrap();
                    value["agent_token"] = json!(token);
                    value
                }
                Err(error) => return discovery_error(stream, error, origin),
            }
        }
        "getDiscovery" | "deleteDiscovery" | "discoverPassive" | "discoverProvider"
        | "submitObservations" => {
            use rpc_intel::discovery::Source;
            let Some(id) = parameter.and_then(|id| id.parse::<u64>().ok()) else {
                return json_error(stream, 404, "discovery not found", origin);
            };
            let discovery = &state.discovery;
            let added = match operation.id {
                "getDiscovery" => {
                    return match discovery.with(id, discovery_detail) {
                        Some(value) => send_json(stream, 200, &value, origin),
                        None => json_error(stream, 404, "discovery not found", origin),
                    };
                }
                "deleteDiscovery" => {
                    return if discovery.remove(id) {
                        send(stream, 204, "application/json", b"", origin)
                    } else {
                        json_error(stream, 404, "discovery not found", origin)
                    };
                }
                "discoverPassive" => {
                    let session = match body() {
                        Ok(input) => input.get("session").and_then(Value::as_u64),
                        Err(error) => return json_error(stream, 400, &error, origin),
                    }
                    .and_then(|sid| state.learning.get(sid, Instant::now()));
                    let Some(session) = session else {
                        return json_error(stream, 404, "session not found", origin);
                    };
                    discovery.add_passive(id, &session)
                }
                "discoverProvider" => {
                    let Some(sites) = discovery.sites(id) else {
                        return json_error(stream, 404, "discovery not found", origin);
                    };
                    let router = state.router.get();
                    let mut names: Vec<String> = sites
                        .iter()
                        .flat_map(|site| {
                            router.domains_under(site, rpc_intel::discovery::MAX_BATCH)
                        })
                        .collect();
                    {
                        let kb = state.kb.lock().unwrap();
                        names.extend(
                            kb.current_domains(unix_now())
                                .filter(|domain| {
                                    sites.iter().any(|site| {
                                        *domain == site
                                            || domain
                                                .strip_suffix(site)
                                                .is_some_and(|prefix| prefix.ends_with('.'))
                                    })
                                })
                                .map(str::to_owned),
                        );
                    }
                    names.sort_unstable();
                    names.dedup();
                    discovery.add(id, Source::Provider, names)
                }
                _ => {
                    let domains = match body() {
                        Ok(input) => input.get("domains").and_then(Value::as_array).map(|list| {
                            list.iter()
                                .map(|v| v.as_str().unwrap_or("").to_owned())
                                .collect::<Vec<_>>()
                        }),
                        Err(error) => return json_error(stream, 400, &error, origin),
                    };
                    let Some(domains) = domains else {
                        return json_error(stream, 400, "domains must be an array", origin);
                    };
                    discovery.add(id, Source::Agent, domains)
                }
            };
            match added {
                Ok(added) => json!({"accepted": added.accepted, "rejected": added.rejected}),
                Err(error) => return discovery_error(stream, error, origin),
            }
        }
        "closeConnections" => {
            stats::close_all();
            return send(stream, 204, "application/json", b"", origin);
        }
        "closeConnection" => {
            return if parameter
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(stats::close_connection)
            {
                send(stream, 204, "application/json", b"", origin)
            } else {
                json_error(stream, 404, "connection not found", origin)
            };
        }
        "reloadConfig" => {
            rpc_platform::request_reload();
            return send_json(stream, 202, &json!({"status": "reload requested"}), origin);
        }
        "rollbackConfig" => {
            rpc_platform::request_local_rollback();
            return send_json(
                stream,
                202,
                &json!({"status": "rollback requested"}),
                origin,
            );
        }
        "getOpenApi" => openapi(),
        _ => return json_error(stream, 404, "not found", origin),
    };
    send_json(stream, operation.success, &value, origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_lists_every_operation_with_unique_ids() {
        let document = openapi();
        assert_eq!(document["openapi"], "3.0.3");
        let mut ids = std::collections::HashSet::new();
        for operation in OPERATIONS {
            let entry = &document["paths"][operation.path][operation.method.to_ascii_lowercase()];
            assert_eq!(entry["operationId"], operation.id);
            assert!(ids.insert(operation.id), "duplicate {}", operation.id);
            assert!(entry["responses"][operation.success.to_string()].is_object());
        }
    }

    #[test]
    fn path_templates_match_one_segment() {
        assert_eq!(
            matches("/proxies/{name}", "/proxies/a"),
            Some(Some("a".into()))
        );
        assert_eq!(matches("/proxies/{name}", "/proxies/a/b"), None);
        assert_eq!(
            matches("/proxies/{name}/selection", "/proxies/g/selection"),
            Some(Some("g".into()))
        );
        assert_eq!(matches("/rules", "/rules"), Some(None));
        assert_eq!(matches("/proxies/{name}", "/proxies/"), None);
    }
}
