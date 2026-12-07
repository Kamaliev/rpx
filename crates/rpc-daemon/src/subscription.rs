//! A subscription publishes immutable outbound snapshots. Only its worker touches the cache.
use base64::{Engine as _, engine::general_purpose};
use rpc_net::serve::{NamedOutbound, Outbounds, ProxyGroup, ProxyGroupKind};
use rpc_net::socks5_client::Socks5Client;
use rpc_proto::Vless;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

mod yaml;

const LIMIT: usize = 1 << 20;
const MAX_NODES: usize = 256;

#[derive(Clone, PartialEq)]
pub struct Subscription {
    pub group: String,
    url: String,
    interval: Duration,
    pub cache: PathBuf,
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription")
            .field("group", &self.group)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl Subscription {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut fields = input.split_whitespace();
        let usage = "subscription needs GROUP INTERVAL URL (for example 30m or 6h)";
        let group = fields.next().ok_or(usage)?;
        let interval = fields.next().ok_or(usage)?;
        let url = fields.next().ok_or(usage)?;
        if fields.next().is_some()
            || !group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || matches!(
                group.to_ascii_uppercase().as_str(),
                "DIRECT" | "REJECT" | "GLOBAL"
            )
        {
            return Err(usage.into());
        }
        let (digits, scale) = match interval.as_bytes().last() {
            Some(b's') => (&interval[..interval.len() - 1], 1),
            Some(b'm') => (&interval[..interval.len() - 1], 60),
            Some(b'h') => (&interval[..interval.len() - 1], 3600),
            Some(b'd') => (&interval[..interval.len() - 1], 86400),
            _ => (interval, 1),
        };
        let secs = digits
            .parse::<u32>()
            .ok()
            .and_then(|n| n.checked_mul(scale))
            .filter(|n| *n > 0)
            .ok_or(usage)?;
        let authority = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .unwrap_or("")
            .split(['/', '?'])
            .next()
            .unwrap_or("");
        if authority.is_empty()
            || url
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'\\'))
        {
            return Err("subscription requires an HTTP(S) URL".into());
        }
        let key = Sha1::digest(url.as_bytes());
        Ok(Self {
            group: group.into(),
            interval: Duration::from_secs(secs.into()),
            url: url.into(),
            cache: format!(".rpx-sub-{key:x}.cache").into(),
        })
    }

    fn layer(&self, body: &[u8]) -> Result<Layer, String> {
        let text = std::str::from_utf8(body)
            .map_err(|_| "invalid text encoding")?
            .trim()
            .trim_start_matches('\u{feff}');
        let looks_yaml = |text: &str| {
            let first = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'));
            first.is_some_and(|line| {
                line.starts_with(['{', '%'])
                    || line == "---"
                    || line
                        .split_once(':')
                        .is_some_and(|(_, rest)| !rest.starts_with("//"))
            })
        };
        let decoded;
        let list = if looks_yaml(text) || text.contains("://") {
            text
        } else {
            let compact: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
            decoded = [
                general_purpose::STANDARD,
                general_purpose::STANDARD_NO_PAD,
                general_purpose::URL_SAFE,
                general_purpose::URL_SAFE_NO_PAD,
            ]
            .iter()
            .find_map(|e| e.decode(&compact).ok())
            .ok_or("invalid Base64 subscription")?;
            std::str::from_utf8(&decoded)
                .map_err(|_| "invalid decoded text")?
                .trim()
        };
        if looks_yaml(list) {
            return Ok(Layer {
                group: self.group.clone(),
                kind: ProxyGroupKind::UrlTest,
                nodes: yaml::nodes(&self.group, list)?,
            });
        }
        let mut nodes = vec![];
        let mut seen = std::collections::HashSet::new();
        for (i, line) in list.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((scheme, _)) = line.split_once("://") else {
                return Err(format!("invalid link at line {}", i + 1));
            };
            let (link, label) = split_label(line);
            if !SCHEMES.contains(&scheme) || !seen.insert(link) {
                continue;
            }
            let node = parse_node(link)
                .map_err(|()| format!("invalid {scheme} node at line {}", i + 1))?;
            if nodes.len() >= MAX_NODES {
                return Err("too many subscription nodes".into());
            }
            nodes.push((node_name(&self.group, label, link), node));
        }
        if nodes.is_empty() {
            return Err("subscription has no supported nodes".into());
        }
        Ok(Layer {
            group: self.group.clone(),
            kind: ProxyGroupKind::UrlTest,
            nodes,
        })
    }
}

/// Group that holds servers added one by one from the dashboard.
pub const MANUAL_GROUP: &str = "manual";
const MAX_MANUAL: usize = 64;
const SCHEMES: [&str; 3] = ["vless", "socks5", "socks5h"];

/// Nodes contributed by one source, published as a single proxy group.
#[derive(Clone)]
struct Layer {
    group: String,
    kind: ProxyGroupKind,
    nodes: Vec<(String, NamedOutbound)>,
}

/// A downloaded subscription: parsed layer, body digest and the body for the cache.
type Update = (Layer, [u8; 20], Vec<u8>);

/// One dashboard-managed server. `line` is the stored `link#label` form.
#[derive(Clone)]
struct Manual {
    name: String,
    line: String,
    node: NamedOutbound,
}

fn split_label(line: &str) -> (&str, &str) {
    line.split_once('#').unwrap_or((line, ""))
}

fn parse_node(link: &str) -> Result<NamedOutbound, ()> {
    match link.split_once("://").map(|(scheme, _)| scheme) {
        Some("vless") => Vless::parse_link(link)
            .map(NamedOutbound::Vless)
            .map_err(|_| ()),
        Some("socks5" | "socks5h") => Socks5Client::parse_link(link)
            .map(NamedOutbound::Socks5)
            .map_err(|_| ()),
        _ => Err(()),
    }
}

fn node_name(group: &str, label: &str, link: &str) -> String {
    let digest = format!("{:x}", Sha1::digest(link.as_bytes()));
    // Keep generated names usable in rule files and URL path segments.
    let slug: String = label
        .chars()
        .take(40)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        format!("{group}-{}", &digest[..12])
    } else {
        format!("{group}-{slug}-{}", &digest[..12])
    }
}

fn manual_entry(line: &str) -> Result<Manual, String> {
    let (link, label) = split_label(line.trim());
    if !SCHEMES.iter().any(|s| link.starts_with(&format!("{s}://"))) {
        return Err("Enter a vless:// or socks5:// link".into());
    }
    let node = parse_node(link).map_err(|()| "Unsupported or invalid link".to_owned())?;
    Ok(Manual {
        name: node_name(MANUAL_GROUP, label, link),
        line: if label.is_empty() {
            link.to_owned()
        } else {
            format!("{link}#{label}")
        },
        node,
    })
}

pub fn servers_path(token: &Path) -> PathBuf {
    let mut name = token.as_os_str().to_owned();
    name.push(".servers");
    name.into()
}

fn load_manual(path: &Path) -> Vec<Manual> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return vec![];
    };
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            manual_entry(line)
                .inspect_err(|e| eprintln!("manual server ignored: {e}"))
                .ok()
        })
        .collect()
}

/// True when the dashboard has saved servers, so rules may reference the manual group.
pub fn has_manual(token: &Path) -> bool {
    !load_manual(&servers_path(token)).is_empty()
}

fn node_value(name: &str, node: &NamedOutbound) -> Value {
    let (kind, address) = match node {
        NamedOutbound::Vless(v) => ("vless", v.server()),
        NamedOutbound::Socks5(s) => ("socks5", s.server().to_string()),
    };
    json!({"name": name, "type": kind, "address": address})
}

pub fn settings_path(token: &Path) -> PathBuf {
    let mut name = token.as_os_str().to_owned();
    name.push(".subscription");
    name.into()
}

pub fn saved(path: &Path) -> Result<Option<Subscription>, String> {
    let value = match std::fs::read_to_string(path) {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot read subscription settings".into()),
    };
    let mut sub = Subscription::parse(&value)?;
    sub.cache = path.with_file_name(&sub.cache);
    Ok(Some(sub))
}

#[derive(Clone)]
struct State {
    sub: Option<Subscription>,
    sub_layer: Option<Layer>,
    manual: Vec<Manual>,
    next: Instant,
    digest: Option<[u8; 20]>,
    error: Option<String>,
    last_success: Option<u64>,
}

fn initial_state(
    base: &Outbounds,
    sub: Option<Subscription>,
    token: Option<&Path>,
) -> Result<(State, Outbounds), String> {
    let servers = token.map(servers_path);
    let mut last_success = None;
    let manual = servers.as_deref().map(load_manual).unwrap_or_default();
    let mut sub_layer = None;
    let mut digest = None;
    let mut error = None;
    if let Some(sub) = &sub
        && let Ok(file) = File::open(&sub.cache)
    {
        match read_bounded(file)
            .and_then(|bytes| Ok((sub.layer(&bytes)?, Sha1::digest(&bytes).into())))
        {
            Ok((layer, hash)) => {
                sub_layer = Some(layer);
                digest = Some(hash);
                last_success = file_time(&sub.cache);
            }
            Err(e) => {
                let message = format!("Ignored invalid subscription cache: {e}");
                eprintln!("subscription {}: {message}", sub.group);
                error = Some(message);
            }
        }
    }
    let mut state = State {
        sub,
        sub_layer,
        manual,
        next: Instant::now(),
        digest,
        error,
        last_success,
    };
    let initial = match compose(base, None, &state) {
        Ok(snapshot) => snapshot,
        Err(error) if state.sub_layer.is_some() => {
            let message = format!("Ignored invalid subscription cache: {error}");
            eprintln!("{message}");
            state.error = Some(message);
            state.sub_layer = None;
            state.digest = None;
            state.last_success = None;
            compose(base, None, &state)?
        }
        Err(error) => return Err(error),
    };
    Ok((state, initial))
}

fn file_time(path: &Path) -> Option<u64> {
    path.metadata()
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn inspect(
    base: &Outbounds,
    sub: Option<Subscription>,
    token: Option<&Path>,
) -> Result<Outbounds, String> {
    initial_state(base, sub, token).map(|(_, snapshot)| snapshot)
}

pub struct Manager {
    base: Outbounds,
    live: Arc<RwLock<Outbounds>>,
    path: Option<PathBuf>,
    servers: Option<PathBuf>,
    state: Mutex<State>,
    wake: Condvar,
    refresh: Mutex<()>,
    router: rpc_route::Live,
}

impl Manager {
    /// `token` is the admin token file; dashboard settings are stored next to it.
    pub fn start(
        base: &mut Outbounds,
        sub: Option<Subscription>,
        token: Option<&Path>,
        router: rpc_route::Live,
    ) -> Result<Arc<Self>, String> {
        let (state, initial) = initial_state(base, sub, token)?;
        router.validate_outbounds(|name| initial.contains(name))?;
        let manager = Arc::new(Self {
            base: base.clone(),
            live: Arc::new(RwLock::new(initial)),
            path: token.map(settings_path),
            servers: token.map(servers_path),
            state: Mutex::new(state),
            wake: Condvar::new(),
            refresh: Mutex::new(()),
            router,
        });
        base.live = Some(manager.live.clone());
        let worker = manager.clone();
        std::thread::Builder::new()
            .name("subscription".into())
            .spawn(move || worker.run())
            .map_err(|e| e.to_string())?;
        Ok(manager)
    }

    fn run(&self) {
        loop {
            let state = self.state.lock().unwrap();
            if state.sub.is_none() {
                drop(self.wake.wait(state).unwrap());
                continue;
            }
            if let Some(delay) = state.next.checked_duration_since(Instant::now()) {
                drop(self.wake.wait_timeout(state, delay).unwrap());
                continue;
            }
            drop(state);
            let _guard = self.refresh.lock().unwrap();
            let state = self.state.lock().unwrap();
            let Some(sub) = state.sub.clone().filter(|_| state.next <= Instant::now()) else {
                continue;
            };
            let digest = state.digest;
            drop(state);
            let result = self.download(&sub, digest);
            let mut state = self.state.lock().unwrap();
            let result = result.and_then(|update| self.publish(&mut state, update));
            if let Err(error) = &result {
                eprintln!("subscription {}: {error}", sub.group);
            }
            if result.is_ok() {
                state.last_success = Some(unix_time());
            }
            state.error = result.err();
            state.next = Instant::now() + sub.interval;
        }
    }

    fn download(
        &self,
        sub: &Subscription,
        previous: Option<[u8; 20]>,
    ) -> Result<Option<Update>, String> {
        let bytes = fetch(&sub.url)?;
        let hash = Sha1::digest(&bytes).into();
        if previous == Some(hash) {
            return Ok(None);
        }
        Ok(Some((sub.layer(&bytes)?, hash, bytes)))
    }

    fn publish(&self, state: &mut State, update: Option<Update>) -> Result<(), String> {
        let Some((layer, hash, bytes)) = update else {
            return Ok(());
        };
        let mut next = state.clone();
        next.sub_layer = Some(layer);
        next.digest = Some(hash);
        let snapshot = self.compose(&next)?;
        if let Some(sub) = &next.sub {
            save(&sub.cache, &bytes)?;
        }
        *self.live.write().unwrap() = snapshot;
        *state = next;
        Ok(())
    }

    fn compose(&self, state: &State) -> Result<Outbounds, String> {
        let snapshot = compose(&self.base, Some(&self.live.read().unwrap()), state)?;
        self.router
            .validate_outbounds(|name| snapshot.contains(name))?;
        Ok(snapshot)
    }

    pub fn replace_router_persisted(
        &self,
        router: rpc_route::Router,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let _guard = self.refresh.lock().unwrap();
        crate::config::check_outbounds(&router, &self.live.read().unwrap())?;
        persist()?;
        self.router.set(router);
        Ok(())
    }

    pub fn configure(&self, input: &Value) -> Result<(), (u16, String)> {
        let path = self
            .path
            .as_ref()
            .ok_or((503, "no subscription settings path".into()))?;
        let _guard = self
            .refresh
            .try_lock()
            .map_err(|_| (409, "Refresh in progress. Try again shortly.".into()))?;
        let state = self.state.lock().unwrap();
        let old = state.sub.as_ref();
        let group = input["group"]
            .as_str()
            .ok_or((400, "group is required".into()))?;
        if old.is_some_and(|s| s.group != group) {
            return Err((
                409,
                "Keep the current group name so existing rules continue to work.".into(),
            ));
        }
        if group.eq_ignore_ascii_case(MANUAL_GROUP) {
            return Err((
                409,
                "The manual group is reserved for single servers".into(),
            ));
        }
        if old.is_none() && self.base.contains(group) {
            return Err((409, "Group name is already in use".into()));
        }
        let interval = input["interval"]
            .as_str()
            .ok_or((400, "interval is required".into()))?;
        let url = match input.get("url") {
            None => old
                .map(|s| s.url.as_str())
                .ok_or((400, "URL is required".into()))?,
            Some(v) => v.as_str().ok_or((400, "invalid URL".into()))?,
        };
        if [group, interval, url]
            .iter()
            .any(|v| v.is_empty() || v.contains(char::is_whitespace))
        {
            return Err((400, "Invalid subscription fields".into()));
        }
        let line = format!("{group} {interval} {url}");
        let mut sub = Subscription::parse(&line).map_err(|e| (400, e))?;
        sub.cache = path.with_file_name(&sub.cache);
        let same = old.is_some_and(|s| s.url == sub.url && s.cache == sub.cache);
        let digest = if same { state.digest } else { None };
        drop(state);
        let interval_only = input.get("url").is_none() && digest.is_some();
        let update = if interval_only {
            None
        } else {
            self.download(&sub, digest).map_err(|e| (422, e))?
        };
        let mut state = self.state.lock().unwrap();
        let mut next = state.clone();
        next.sub = Some(sub.clone());
        let snapshot = if let Some((layer, hash, bytes)) = update {
            next.sub_layer = Some(layer);
            next.digest = Some(hash);
            let snapshot = self.compose(&next).map_err(|error| (422, error))?;
            save(&sub.cache, &bytes).map_err(|error| (500, error))?;
            Some(snapshot)
        } else {
            None
        };
        if !interval_only {
            next.error = None;
            next.last_success = Some(unix_time());
        }
        next.next = Instant::now() + sub.interval;
        save(path, line.as_bytes())
            .map_err(|_| (500, "Cannot save subscription settings".into()))?;
        if let Some(snapshot) = snapshot {
            *self.live.write().unwrap() = snapshot;
        }
        *state = next;
        self.wake.notify_one();
        Ok(())
    }

    /// Forgets a dashboard-saved subscription. Subscriptions from rpx.conf stay in place.
    pub fn remove_subscription(&self) -> Result<(), (u16, String)> {
        let path = self
            .path
            .as_ref()
            .ok_or((503, "no subscription settings path".into()))?;
        let _guard = self
            .refresh
            .try_lock()
            .map_err(|_| (409, "Refresh in progress. Try again shortly.".into()))?;
        let mut state = self.state.lock().unwrap();
        let Some(sub) = state.sub.clone() else {
            return Err((404, "No subscription configured".into()));
        };
        if !path.exists() {
            return Err((409, "This subscription is defined in rpx.conf".into()));
        }
        let mut next = state.clone();
        next.sub = None;
        next.sub_layer = None;
        next.digest = None;
        next.last_success = None;
        next.error = None;
        let snapshot = self.compose(&next).map_err(|error| (409, error))?;
        std::fs::remove_file(path)
            .map_err(|_| (500, "Cannot remove subscription settings".into()))?;
        let _ = std::fs::remove_file(&sub.cache);
        *self.live.write().unwrap() = snapshot;
        *state = next;
        Ok(())
    }

    pub fn status(&self) -> Value {
        let state = self.state.lock().unwrap();
        let Some(sub) = &state.sub else {
            return json!({"configured":false});
        };
        let live = self.live.read().unwrap();
        json!({"configured":true,"group":sub.group,"interval_seconds":sub.interval.as_secs(),
            "nodes": live.groups.get(&sub.group).map_or(0, |g|g.members().len()),"error":state.error,
            "last_success": state.last_success,
            "removable": self.path.as_ref().is_some_and(|p| p.exists())})
    }

    pub fn servers(&self) -> Value {
        let state = self.state.lock().unwrap();
        let servers: Vec<Value> = state
            .manual
            .iter()
            .map(|m| node_value(&m.name, &m.node))
            .collect();
        json!({"group": MANUAL_GROUP, "servers": servers})
    }

    pub fn add_server(&self, input: &Value) -> Result<Value, (u16, String)> {
        let link = input["link"]
            .as_str()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .ok_or((400, "link is required".into()))?;
        let label = input["name"].as_str().map(str::trim).unwrap_or("");
        if label.contains(['#', '\n', '\r']) {
            return Err((400, "Name must not contain # or line breaks".into()));
        }
        let (link, own) = split_label(link);
        let label = if label.is_empty() { own } else { label };
        let line = if label.is_empty() {
            link.to_owned()
        } else {
            format!("{link}#{label}")
        };
        let entry = manual_entry(&line).map_err(|e| (400, e))?;
        if self.base.named.contains_key(MANUAL_GROUP)
            || self
                .base
                .groups
                .get(MANUAL_GROUP)
                .is_some_and(|g| !g.members().is_empty())
        {
            return Err((
                409,
                "rpx.conf already defines an outbound named manual".into(),
            ));
        }
        let mut state = self.state.lock().unwrap();
        if state.manual.iter().any(|m| split_label(&m.line).0 == link) {
            return Err((409, "This server is already added".into()));
        }
        if state.manual.len() >= MAX_MANUAL {
            return Err((409, "Too many servers".into()));
        }
        let value = node_value(&entry.name, &entry.node);
        let mut manual = state.manual.clone();
        manual.push(entry);
        self.replace_manual(&mut state, manual)?;
        Ok(value)
    }

    pub fn remove_server(&self, name: &str) -> Result<(), (u16, String)> {
        let mut state = self.state.lock().unwrap();
        let mut manual = state.manual.clone();
        let before = manual.len();
        manual.retain(|m| m.name != name);
        if manual.len() == before {
            return Err((404, "server not found".into()));
        }
        self.replace_manual(&mut state, manual)
    }

    fn replace_manual(&self, state: &mut State, manual: Vec<Manual>) -> Result<(), (u16, String)> {
        let path = self
            .servers
            .as_ref()
            .ok_or((503, "Server management unavailable".into()))?;
        let previous = std::mem::replace(&mut state.manual, manual);
        let result = self
            .compose(state)
            .map_err(|e| (409, e))
            .and_then(|snapshot| {
                let text: String = state.manual.iter().map(|m| m.line.clone() + "\n").collect();
                save(path, text.as_bytes()).map_err(|_| (500, "Cannot save servers".into()))?;
                *self.live.write().unwrap() = snapshot;
                Ok(())
            });
        if result.is_err() {
            state.manual = previous;
        }
        result
    }
}

/// Builds the published outbounds: rpx.conf, then manual servers, then the subscription.
/// Groups whose kind and members are unchanged keep their selection and health state.
fn compose(
    base: &Outbounds,
    current: Option<&Outbounds>,
    state: &State,
) -> Result<Outbounds, String> {
    let manual = (!state.manual.is_empty()).then(|| Layer {
        group: MANUAL_GROUP.into(),
        kind: ProxyGroupKind::Select,
        nodes: state
            .manual
            .iter()
            .map(|m| (m.name.clone(), m.node.clone()))
            .collect(),
    });
    let mut snapshot = base.clone();
    if let Some(current) = current {
        for (name, group) in Arc::make_mut(&mut snapshot.groups) {
            if let Some(active) = current.groups.get(name)
                && active.kind() == group.kind()
                && active.members() == group.members()
            {
                *group = active.clone();
            }
        }
    }
    for layer in manual.iter().chain(state.sub_layer.as_ref()) {
        let named = Arc::make_mut(&mut snapshot.named);
        for (name, node) in &layer.nodes {
            if named.insert(name.clone(), node.clone()).is_some() {
                return Err(format!("node name conflict: {name}"));
            }
        }
        let members: Vec<String> = layer.nodes.iter().map(|(n, _)| n.clone()).collect();
        let old = current
            .and_then(|c| c.groups.get(&layer.group))
            .filter(|g| g.kind() == layer.kind);
        let group = old
            .filter(|g| g.members() == members.as_slice())
            .cloned()
            .unwrap_or_else(|| {
                let group = ProxyGroup::new(layer.kind, members);
                if let Some(old) = old.filter(|_| layer.kind == ProxyGroupKind::Select) {
                    let _ = group.select(&old.selected());
                }
                Arc::new(group)
            });
        Arc::make_mut(&mut snapshot.groups).insert(layer.group.clone(), group);
    }
    if state.sub.is_none()
        && let Some(base_group) = base
            .groups
            .iter()
            .find(|(name, group)| group.members().is_empty() && name.as_str() != MANUAL_GROUP)
    {
        Arc::make_mut(&mut snapshot.groups).remove(base_group.0);
    }
    snapshot.validate_groups()?;
    Ok(snapshot)
}

fn read_bounded(r: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = vec![];
    r.take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "read failed")?;
    if bytes.len() > LIMIT {
        return Err("subscription exceeds 1 MiB".into());
    }
    Ok(bytes)
}

fn fetch(url: &str) -> Result<Vec<u8>, String> {
    // The URL may contain a bearer token. Pass it through stdin, outside process listings.
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--fail",
            "--globoff",
            "--location",
            "--max-redirs",
            "3",
            "--proto",
            "=https,http",
            "--proto-redir",
            "=https",
            "--max-time",
            "30",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "cannot start curl")?;
    let sent = writeln!(child.stdin.take().unwrap(), "url = \"{url}\"");
    let result = sent
        .map_err(|_| "curl input failed".to_owned())
        .and_then(|()| read_bounded(child.stdout.take().unwrap()));
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| "curl wait failed")?;
    let bytes = result?;
    if !status.success() {
        return Err(format!("download failed ({status})"));
    }
    Ok(bytes)
}

fn save(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let nonce = rpc_platform::random_bytes::<8>().map_err(|_| "no randomness for cache")?;
    let tmp = path.with_extension(format!("{:016x}.tmp", u64::from_ne_bytes(nonce)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| "cannot create subscription cache")?;
    let result: io::Result<()> = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|_| "cannot save subscription cache".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    const VLESS: &str = "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&flow=xtls-rprx-vision";
    fn sub() -> Subscription {
        Subscription::parse("feed 2h https://example.org/private").unwrap()
    }

    #[test]
    fn interval_is_positive_and_bounded() {
        for (interval, seconds) in [
            ("12", 12),
            ("12s", 12),
            ("30m", 1800),
            ("2h", 7200),
            ("1d", 86400),
        ] {
            let config =
                Subscription::parse(&format!("feed {interval} https://example.org/sub")).unwrap();
            assert_eq!(config.interval, Duration::from_secs(seconds));
        }
        for interval in ["0", "0h", "-1m", "1.5h", "99weeks", "5000000h"] {
            assert!(
                Subscription::parse(&format!("feed {interval} https://example.org/sub")).is_err()
            );
        }
    }

    fn names(layer: &Layer) -> Vec<String> {
        layer.nodes.iter().map(|(n, _)| n.clone()).collect()
    }

    #[test]
    fn plain_and_base64_produce_identical_members() {
        let list = format!("{VLESS}#one\r\n{VLESS}#same\nsocks5://host:1080#two\nss://ignored\n");
        let parser = sub();
        let parsed = parser.layer(list.as_bytes()).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        for engine in [
            general_purpose::STANDARD,
            general_purpose::STANDARD_NO_PAD,
            general_purpose::URL_SAFE,
            general_purpose::URL_SAFE_NO_PAD,
        ] {
            let bytes = engine.encode(&list);
            let wrapped = format!("{}\n{}", &bytes[..24], &bytes[24..]);
            let result = parser.layer(wrapped.as_bytes()).unwrap();
            assert_eq!(names(&result), names(&parsed));
        }
        for body in ["", "<html>", "vless://broken", "ss://unsupported"] {
            assert!(parser.layer(body.as_bytes()).is_err());
        }
    }

    #[test]
    fn yaml_node_ids_survive_endpoint_changes_and_invalid_fields_are_redacted() {
        let first = sub()
            .layer(
                b"proxies:
  - {name: main, type: socks5, server: 127.0.0.1, port: 1080}
",
            )
            .unwrap();
        let second = sub()
            .layer(b"proxies: [{name: main, type: socks5, server: '2001:db8::1', port: 8888}]")
            .unwrap();
        assert_eq!(names(&first), names(&second));
        let bad = sub().layer(b"proxies: [{name: main, type: socks5, server: localhost, port: 1080, password: SECRET, extra: SECRET}]");
        let Err(error) = bad else {
            panic!("invalid YAML node was accepted")
        };
        assert!(!error.contains("SECRET"));
        assert!(
            sub()
                .layer(
                    b"proxies: [{name: a, name: b, type: socks5, server: localhost, port: 1080}]"
                )
                .is_err()
        );
    }

    #[test]
    fn manual_servers_persist_and_coexist_with_subscription() {
        let dir = std::env::temp_dir().join(format!("rpx-manual-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let token = dir.join("admin.token");
        let mut base = Outbounds::default();
        let manager = Manager::start(
            &mut base,
            None,
            Some(&token),
            rpc_route::Live::new(rpc_route::Router::default()),
        )
        .unwrap();
        let add = |body: Value| manager.add_server(&body);
        let first = add(json!({"link": format!("{VLESS}#Home NL")})).unwrap();
        assert_eq!(first["type"], "vless");
        assert_eq!(first["address"], "example.org:443");
        assert!(
            first["name"]
                .as_str()
                .unwrap()
                .starts_with("manual-Home-NL-")
        );
        assert_eq!(
            add(json!({"link": format!("{VLESS}#again")}))
                .unwrap_err()
                .0,
            409
        );
        assert_eq!(add(json!({"link": "ss://nope"})).unwrap_err().0, 400);
        let second = add(json!({"link": "socks5://127.0.0.1:1080", "name": "lab"})).unwrap();
        let second = second["name"].as_str().unwrap().to_owned();
        let saved = servers_path(&token);
        assert_eq!(
            std::fs::metadata(&saved).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(has_manual(&token));

        let live = base.snapshot().into_owned();
        live.groups[MANUAL_GROUP].select(&second).unwrap();
        // A subscription refresh must keep manual nodes and the chosen member.
        let mut state = manager.state.lock().unwrap();
        let layer = sub().layer(b"socks5://host:1080#x").unwrap();
        manager
            .publish(&mut state, Some((layer, [0; 20], vec![])))
            .unwrap();
        drop(state);
        let live = base.snapshot().into_owned();
        assert_eq!(live.groups[MANUAL_GROUP].selected(), second);
        assert_eq!(live.groups["feed"].members().len(), 1);
        assert_eq!(live.named.len(), 3);

        manager.remove_server(&second).unwrap();
        assert_eq!(manager.remove_server(&second).unwrap_err().0, 404);
        let restarted = Manager::start(
            &mut Outbounds::default(),
            None,
            Some(&token),
            rpc_route::Live::new(rpc_route::Router::default()),
        )
        .unwrap();
        assert_eq!(restarted.servers()["servers"].as_array().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
