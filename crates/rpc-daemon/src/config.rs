//! Daemon config: `key value` lines, `#` comments. Command-line flags use the same keys (`--socks ADDR`).
//!
//! Keys: mode (copy|splice), buffer_pool_bytes, socks, http, proxy-auth-file, tproxy, max_connections, tproxy-udp, max_udp_sessions,
//! udp_idle_seconds, interception (auto|redirect), sniff_timeout_ms, routing_mark, dns, dns-interface, dns-upstream, dns-proxy-mode (fakeip|realip), fake (SUFFIX,SUFFIX or *), rules (file path,
//! relative paths are resolved against the config file's directory), outbound NAME LINK (repeatable; LINK is a
//! vless:// or socks5:// URL or a file holding one; outbounds need a restart to change), domain-graph-mode,
//! domain-graph-file.

use rpc_dns::encrypted::{EncryptedUpstream, Endpoint};
use rpc_dns::server::ProxyMode;
use rpc_intel::graph::GraphMode;
use rpc_net::Mode;
use rpc_net::inbound::Credentials;
use rpc_net::serve::{NamedOutbound, Outbounds, ProxyGroup, ProxyGroupKind};
use rpc_net::socks5_client::Socks5Client;
use rpc_proto::Vless;
use rpc_route::Router;
use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    LegacyRules,
    PolicyV2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteText {
    pub kind: RouteKind,
    pub text: String,
}

pub struct CompiledRoute {
    pub router: Router,
    pub source: RouteText,
    pub document: Option<crate::policy::Document>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteErrorKind {
    Read,
    Compile,
}

#[derive(Debug)]
pub struct RouteError {
    pub kind: RouteErrorKind,
    pub path: Option<PathBuf>,
    detail: String,
}

impl RouteError {
    fn new(kind: RouteErrorKind, path: Option<&Path>, detail: String) -> Self {
        Self {
            kind,
            path: path.map(Path::to_path_buf),
            detail,
        }
    }
}

impl std::fmt::Display for RouteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(path) = &self.path {
            write!(formatter, "{}: {}", path.display(), self.detail)
        } else {
            formatter.write_str(&self.detail)
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub mode: Option<Mode>,
    pub buffer_pool_bytes: Option<usize>,
    pub socks: Option<String>,
    pub http: Option<String>,
    pub proxy_auth_file: Option<PathBuf>,
    pub tproxy: Option<String>,
    pub max_connections: Option<NonZeroUsize>,
    pub tproxy_udp: Option<String>,
    pub max_udp_sessions: Option<NonZeroUsize>,
    pub udp_idle_seconds: Option<NonZeroU32>,
    pub prefer_redirect: Option<bool>,
    pub sniff_timeout_ms: Option<u16>,
    pub routing_mark: Option<u32>,
    pub dns: Option<String>,
    pub dns_interface: Option<String>,
    pub dns_upstream: Option<String>,
    pub dns_upstream_via: Option<String>,
    pub dns_bootstrap: Option<std::net::SocketAddr>,
    pub dns_ca_file: Option<PathBuf>,
    pub fake: Option<String>,
    pub dns_proxy_mode: Option<ProxyMode>,
    pub fake_ip_snapshot: Option<PathBuf>,
    pub fake_ip_snapshot_interval: Option<NonZeroU32>,
    pub rules: Option<PathBuf>,
    pub policies: Option<PathBuf>,
    pub policy_snapshot: Option<PathBuf>,
    pub policy_recovery_state: Option<PathBuf>,
    pub strict_interface: Option<String>,
    pub inbound_interface: Option<String>,
    pub strict_local: Vec<(String, String)>,
    pub strict_dns_server: Option<String>,
    pub geoip_file: Option<PathBuf>,
    pub geosite_file: Option<PathBuf>,
    pub rule_providers: Vec<(String, String, String, PathBuf)>,
    pub reload_history: Option<NonZeroUsize>,
    pub device_policies: Vec<(String, String)>,
    pub outbounds: Vec<(String, String)>,
    pub node_ids: Vec<(String, String)>,
    pub subscription: Option<crate::subscription::Subscription>,
    pub proxy_groups: Vec<(String, String, Vec<String>)>,
    pub proxy_selections: Vec<(String, String)>,
    pub proxy_weights: Vec<(String, String, u16)>,
    pub proxy_health_url: Option<String>,
    pub proxy_health_interval: Option<NonZeroU32>,
    pub proxy_health_timeout: Option<NonZeroU32>,
    pub adaptive_outbound: Option<String>,
    pub adaptive_failures: Option<NonZeroU32>,
    pub kb_file: Option<PathBuf>,
    pub domain_graph_file: Option<PathBuf>,
    pub domain_graph_mode: Option<GraphMode>,
    pub admin_listen: Option<String>,
    pub admin_interface: Option<String>,
    pub admin_token_file: Option<PathBuf>,
    pub admin_hosts: Vec<String>,
    pub admin_origins: Vec<String>,
    pub admin_allow_wan: Option<bool>,
}

impl Config {
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let v = value.trim().to_string();
        match key {
            "mode" => {
                self.mode = Some(match v.as_str() {
                    "copy" => Mode::Copy,
                    "splice" => Mode::Splice,
                    _ => return Err(format!("mode must be copy or splice, got {v:?}")),
                })
            }
            "buffer_pool_bytes" | "buffer-pool-bytes" => {
                self.buffer_pool_bytes = Some(
                    v.parse()
                        .map_err(|_| "buffer_pool_bytes must be a nonnegative integer")?,
                );
            }
            "socks" => self.socks = Some(v),
            "http" => self.http = Some(v),
            "proxy-auth-file" => self.proxy_auth_file = Some(PathBuf::from(v)),
            "tproxy" => self.tproxy = Some(v),
            "max_connections" | "max-connections" => {
                self.max_connections = Some(
                    v.parse()
                        .map_err(|_| "max_connections must be a positive integer")?,
                );
            }
            "tproxy-udp" => self.tproxy_udp = Some(v),
            "max_udp_sessions" | "max-udp-sessions" => {
                self.max_udp_sessions = Some(
                    v.parse()
                        .map_err(|_| "max_udp_sessions must be a positive integer")?,
                );
            }
            "udp_idle_seconds" | "udp-idle-seconds" => {
                self.udp_idle_seconds = Some(
                    v.parse()
                        .map_err(|_| "udp_idle_seconds must be a positive integer")?,
                );
            }
            "interception" => {
                self.prefer_redirect = Some(match v.as_str() {
                    "auto" => false,
                    "redirect" => true,
                    _ => return Err("interception must be auto or redirect".into()),
                });
            }
            "routing_mark" | "routing-mark" => self.routing_mark = Some(parse_mark(&v)?),
            "sniff_timeout_ms" | "sniff-timeout-ms" => {
                self.sniff_timeout_ms = Some(
                    v.parse::<u16>()
                        .ok()
                        .filter(|&n| n <= 300)
                        .ok_or("sniff_timeout_ms must be between 0 and 300")?,
                );
            }
            "dns" => self.dns = Some(v),
            "dns-interface" if !v.is_empty() => self.dns_interface = Some(v),
            "dns-upstream" => self.dns_upstream = Some(v),
            "dns-upstream-via" if !v.is_empty() => self.dns_upstream_via = Some(v),
            "dns-bootstrap" => {
                self.dns_bootstrap = Some(v.parse().map_err(|_| "dns-bootstrap must be IP:PORT")?)
            }
            "dns-ca-file" if !v.is_empty() => self.dns_ca_file = Some(PathBuf::from(v)),
            "fake" => self.fake = Some(v),
            "dns-proxy-mode" | "proxy-dns-mode" => {
                self.dns_proxy_mode = Some(match v.as_str() {
                    "fakeip" => ProxyMode::FakeIp,
                    "realip" => ProxyMode::RealIp,
                    _ => return Err("dns-proxy-mode must be fakeip or realip".into()),
                });
            }
            "fake-ip-snapshot" | "fake_ip_snapshot" => {
                self.fake_ip_snapshot = Some(PathBuf::from(v))
            }
            "fake-ip-snapshot-interval" | "fake_ip_snapshot_interval" => {
                self.fake_ip_snapshot_interval = Some(
                    v.parse()
                        .map_err(|_| "fake-ip-snapshot-interval must be a positive integer")?,
                );
            }
            "rules" => self.rules = Some(PathBuf::from(v)),
            "policies" => self.policies = Some(PathBuf::from(v)),
            "policy-snapshot" => self.policy_snapshot = Some(PathBuf::from(v)),
            "policy-recovery-state" => self.policy_recovery_state = Some(PathBuf::from(v)),
            "strict-interface" => self.strict_interface = Some(v),
            "inbound-interface" if !v.is_empty() => self.inbound_interface = Some(v),
            "strict-local" => {
                let mut fields = v.split_whitespace();
                let (Some(interface), Some(prefix), None) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err("strict-local requires INTERFACE LOCAL_CIDR".into());
                };
                let local = rpc_platform::strict::Prefix::parse(prefix)?;
                if !local.is_local() {
                    return Err(
                        "strict-local requires a private, loopback or link-local prefix".into(),
                    );
                }
                if self.strict_local.len() >= 64 {
                    return Err("at most 64 strict-local exceptions are supported".into());
                }
                self.strict_local.push((interface.into(), prefix.into()));
            }
            "strict-dns-server" => {
                let address: std::net::SocketAddr = v
                    .parse()
                    .map_err(|_| "strict-dns-server must be numeric IP:PORT")?;
                if !address.is_ipv4()
                    || address.port() == 0
                    || address.ip().is_unspecified()
                    || address.ip().is_multicast()
                {
                    return Err("strict-dns-server requires a unicast IPv4 address and nonzero port while strict IPv6 is blocked".into());
                }
                self.strict_dns_server = Some(v);
            }
            "geoip-file" => self.geoip_file = Some(PathBuf::from(v)),
            "geosite-file" => self.geosite_file = Some(PathBuf::from(v)),
            "rule-provider" => {
                let mut parts = v.split_whitespace();
                let (name, behavior, format, path) =
                    (parts.next(), parts.next(), parts.next(), parts.next());
                let (Some(name), Some(behavior), Some(format), Some(path)) =
                    (name, behavior, format, path)
                else {
                    return Err("rule-provider needs NAME BEHAVIOR FORMAT FILE".into());
                };
                if parts.next().is_some() {
                    return Err("rule-provider needs NAME BEHAVIOR FORMAT FILE".into());
                }
                if !matches!(behavior, "domain" | "ipcidr" | "classical") {
                    return Err("rule-provider BEHAVIOR must be domain, ipcidr or classical".into());
                }
                if !matches!(format, "text" | "yaml") {
                    return Err("rule-provider FORMAT must be text or yaml".into());
                }
                if self
                    .rule_providers
                    .iter()
                    .any(|(existing, _, _, _)| existing == name)
                {
                    return Err(format!("rule-provider {name:?} defined twice"));
                }
                self.rule_providers.push((
                    name.to_ascii_lowercase(),
                    behavior.to_ascii_lowercase(),
                    format.to_ascii_lowercase(),
                    PathBuf::from(path),
                ));
            }
            "reload-history" => {
                self.reload_history = Some(
                    v.parse()
                        .map_err(|_| "reload-history must be a positive integer")?,
                );
            }
            "device-policy" => {
                let (device, action) = v
                    .split_once(char::is_whitespace)
                    .ok_or("device-policy needs DEVICE ACTION")?;
                if device.is_empty() || action.trim().is_empty() {
                    return Err("device-policy needs DEVICE ACTION".into());
                }
                self.device_policies
                    .push((device.to_ascii_lowercase(), action.trim().to_string()));
            }
            "adaptive-outbound" => {
                if v.is_empty() {
                    return Err("adaptive-outbound needs an outbound name".into());
                }
                self.adaptive_outbound = Some(v);
            }
            "adaptive-failures" => {
                self.adaptive_failures = Some(
                    v.parse()
                        .map_err(|_| "adaptive-failures must be a positive integer")?,
                );
            }
            "kb-file" => self.kb_file = Some(PathBuf::from(v)),
            "domain-graph-file" => self.domain_graph_file = Some(PathBuf::from(v)),
            "domain-graph-mode" => {
                self.domain_graph_mode = Some(match v.as_str() {
                    "off" => GraphMode::Off,
                    "observe" => GraphMode::Observe,
                    "suggest" => GraphMode::Suggest,
                    "auto" => GraphMode::Auto,
                    _ => {
                        return Err(
                            "domain-graph-mode must be off, observe, suggest or auto".into()
                        );
                    }
                })
            }
            "subscription" => {
                if self.subscription.is_some() {
                    return Err("only one subscription is supported per configuration".into());
                }
                self.subscription = Some(crate::subscription::Subscription::parse(&v)?);
            }
            "proxy-health-url" => self.proxy_health_url = Some(v),
            "proxy-health-interval" => {
                self.proxy_health_interval = Some(
                    v.parse()
                        .map_err(|_| "proxy-health-interval must be a positive integer")?,
                );
            }
            "proxy-health-timeout" => {
                self.proxy_health_timeout = Some(
                    v.parse()
                        .map_err(|_| "proxy-health-timeout must be a positive integer")?,
                );
            }
            "proxy-group" => {
                let mut parts = v.split_whitespace();
                let (Some(name), Some(kind), Some(members)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err("proxy-group needs NAME TYPE MEMBER1,MEMBER2".into());
                };
                if parts.next().is_some() {
                    return Err("proxy-group needs NAME TYPE MEMBER1,MEMBER2".into());
                }
                if !matches!(
                    kind,
                    "select"
                        | "url-test"
                        | "fallback"
                        | "lowest-latency"
                        | "highest-throughput"
                        | "least-loaded"
                        | "weighted"
                        | "sticky-device"
                        | "sticky-service"
                        | "consistent-hash"
                        | "adaptive"
                ) {
                    return Err("unsupported proxy-group strategy".into());
                }
                if matches!(
                    name.to_ascii_uppercase().as_str(),
                    "DIRECT" | "REJECT" | "DROP" | "PASS"
                ) {
                    return Err(format!("proxy-group name {name:?} is reserved"));
                }
                let members: Vec<String> = members
                    .split(',')
                    .map(str::trim)
                    .filter(|member| !member.is_empty())
                    .map(|member| match member.to_ascii_uppercase().as_str() {
                        "DIRECT" => "DIRECT".into(),
                        "REJECT" => "REJECT".into(),
                        "PASS" => "PASS".into(),
                        _ => member.to_owned(),
                    })
                    .collect();
                if members.is_empty() {
                    return Err("proxy-group needs at least one member".into());
                }
                if self.proxy_groups.len() >= 256
                    || members.len() > 256
                    || self
                        .proxy_groups
                        .iter()
                        .map(|(_, _, members)| members.len())
                        .sum::<usize>()
                        + members.len()
                        > 4096
                {
                    return Err("proxy groups are limited to 256 groups, 256 members per group and 4096 total memberships".into());
                }
                for (index, member) in members.iter().enumerate() {
                    if members[..index].contains(member) {
                        return Err(format!("proxy-group {name:?} repeats member {member:?}"));
                    }
                }
                if self
                    .proxy_groups
                    .iter()
                    .any(|(existing, _, _)| existing == name)
                {
                    return Err(format!("proxy-group {name:?} defined twice"));
                }
                self.proxy_groups.push((name.into(), kind.into(), members));
            }
            "proxy-select" => {
                let mut fields = v.split_whitespace();
                let (Some(group), Some(member), None) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return Err("proxy-select needs GROUP MEMBER".into());
                };
                if self.proxy_selections.iter().any(|(name, _)| name == group) {
                    return Err(format!("proxy-select {group:?} defined twice"));
                }
                self.proxy_selections.push((group.into(), member.into()));
            }
            "proxy-weight" => {
                let mut fields = v.split_whitespace();
                let (Some(group), Some(member), Some(weight), None) =
                    (fields.next(), fields.next(), fields.next(), fields.next())
                else {
                    return Err("proxy-weight requires GROUP MEMBER WEIGHT".into());
                };
                let weight = weight
                    .parse::<u16>()
                    .ok()
                    .filter(|weight| *weight > 0)
                    .ok_or("weight must be 1–65535")?;
                if self.proxy_weights.len() >= 4096 {
                    return Err("at most 4096 proxy weights are supported".into());
                }
                self.proxy_weights
                    .push((group.into(), member.into(), weight));
            }
            "node-id" => {
                let mut fields = v.split_whitespace();
                let (Some(id), Some(name), None) = (fields.next(), fields.next(), fields.next())
                else {
                    return Err("node-id needs ID NODE_NAME".into());
                };
                rpc_net::node::NodeId::parse(id)?;
                let mut bindings = self.node_ids.clone();
                bindings.push((id.into(), name.into()));
                rpc_net::node::NodeBindings::compile(&bindings)?;
                self.node_ids = bindings;
            }
            "admin-listen" => self.admin_listen = Some(v),
            "admin-interface" if !v.is_empty() => self.admin_interface = Some(v),
            "admin-token-file" => self.admin_token_file = Some(PathBuf::from(v)),
            "admin-host" => self.admin_hosts.push(v.to_ascii_lowercase()),
            "admin-origin" => self.admin_origins.push(v.trim_end_matches('/').to_string()),
            "admin-allow-wan" => {
                self.admin_allow_wan = Some(match v.as_str() {
                    "true" | "yes" | "1" => true,
                    "false" | "no" | "0" => false,
                    _ => return Err("admin-allow-wan must be true or false".into()),
                });
            }
            "outbound" => {
                let (name, link) = v
                    .split_once(char::is_whitespace)
                    .ok_or("outbound needs NAME LINK")?;
                if matches!(
                    name.to_ascii_uppercase().as_str(),
                    "DIRECT" | "REJECT" | "DROP" | "PASS"
                ) {
                    return Err(format!("{name} is a reserved action name"));
                }
                self.outbounds
                    .push((name.to_string(), link.trim().to_string()));
            }
            _ => return Err(format!("unknown key {key:?}")),
        }
        Ok(())
    }

    pub fn parse(text: &str, base: &Path) -> Result<Config, String> {
        let mut c = Config::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| format!("line {}: expected `key value`", i + 1))?;
            c.set(k, v)
                .map_err(|e| format!("line {} field {k:?}: {e}", i + 1))?;
        }
        if let Some(sub) = &mut c.subscription {
            sub.cache = base.join(&sub.cache);
        }
        if let Some(r) = c.rules.as_ref().filter(|r| r.is_relative()) {
            c.rules = Some(base.join(r));
        }
        if let Some(p) = c.proxy_auth_file.as_ref().filter(|p| p.is_relative()) {
            c.proxy_auth_file = Some(base.join(p));
        }
        if let Some(p) = c.fake_ip_snapshot.as_ref().filter(|p| p.is_relative()) {
            c.fake_ip_snapshot = Some(base.join(p));
        }
        if let Some(p) = c.kb_file.as_ref().filter(|p| p.is_relative()) {
            c.kb_file = Some(base.join(p));
        }
        if let Some(p) = c.domain_graph_file.as_ref().filter(|p| p.is_relative()) {
            c.domain_graph_file = Some(base.join(p));
        }
        for path in [
            &mut c.geoip_file,
            &mut c.geosite_file,
            &mut c.policies,
            &mut c.policy_snapshot,
            &mut c.policy_recovery_state,
        ]
        .into_iter()
        .flatten()
        {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
        for (_, _, _, path) in &mut c.rule_providers {
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
        if let Some(path) = c
            .admin_token_file
            .as_ref()
            .filter(|path| path.is_relative())
        {
            c.admin_token_file = Some(base.join(path));
        }
        if let Some(path) = c.dns_ca_file.as_mut().filter(|p| p.is_relative()) {
            *path = base.join(&*path);
        }
        for (_, link) in c
            .outbounds
            .iter_mut()
            .filter(|(_, l)| !l.contains("://") && Path::new(l).is_relative())
        {
            *link = base.join(&*link).to_string_lossy().into_owned();
        }
        Ok(c)
    }

    /// Fills in fields set in `over` (command-line flags take precedence over the file).
    pub fn merge(&mut self, over: &Config) {
        macro_rules! take {
            ($($f:ident),*) => {$(if over.$f.is_some() { self.$f = over.$f.clone(); })*};
        }
        take!(
            mode,
            buffer_pool_bytes,
            socks,
            http,
            proxy_auth_file,
            tproxy,
            max_connections,
            tproxy_udp,
            max_udp_sessions,
            udp_idle_seconds,
            prefer_redirect,
            sniff_timeout_ms,
            routing_mark,
            dns,
            dns_interface,
            dns_upstream,
            dns_upstream_via,
            dns_bootstrap,
            dns_ca_file,
            fake,
            dns_proxy_mode,
            fake_ip_snapshot,
            fake_ip_snapshot_interval,
            rules,
            policies,
            policy_snapshot,
            policy_recovery_state,
            strict_interface,
            inbound_interface,
            strict_dns_server,
            geoip_file,
            geosite_file,
            reload_history,
            subscription,
            proxy_health_url,
            proxy_health_interval,
            proxy_health_timeout,
            adaptive_outbound,
            adaptive_failures,
            kb_file,
            domain_graph_file,
            domain_graph_mode,
            admin_listen,
            admin_interface,
            admin_token_file,
            admin_allow_wan
        );
        if !over.rule_providers.is_empty() {
            self.rule_providers = over.rule_providers.clone();
        }
        if !over.outbounds.is_empty() {
            self.outbounds = over.outbounds.clone();
        }
        if !over.node_ids.is_empty() {
            self.node_ids = over.node_ids.clone();
        }
        if !over.device_policies.is_empty() {
            self.device_policies = over.device_policies.clone();
        }
        if !over.proxy_groups.is_empty() {
            self.proxy_groups = over.proxy_groups.clone();
        }
        if !over.proxy_selections.is_empty() {
            self.proxy_selections = over.proxy_selections.clone();
        }
        if !over.proxy_weights.is_empty() {
            self.proxy_weights = over.proxy_weights.clone();
        }
        if !over.strict_local.is_empty() {
            self.strict_local = over.strict_local.clone();
        }
        if !over.admin_hosts.is_empty() {
            self.admin_hosts = over.admin_hosts.clone();
        }
        if !over.admin_origins.is_empty() {
            self.admin_origins = over.admin_origins.clone();
        }
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Config::parse(&text, path.parent().unwrap_or(Path::new(".")))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.socks.is_none()
            && self.http.is_none()
            && self.tproxy.is_none()
            && self.tproxy_udp.is_none()
            && self.dns.is_none()
            && self.admin_listen.is_none()
        {
            return Err("configure a proxy, DNS or admin listener".into());
        }
        if self.dns.is_some() && self.dns_upstream.is_none() {
            return Err("dns needs dns-upstream".into());
        }
        if self.domain_graph_mode == Some(GraphMode::Auto) && self.domain_graph_file.is_none() {
            return Err("domain-graph-mode auto needs domain-graph-file for persistence".into());
        }
        if let Some(url) = &self.proxy_health_url {
            rpc_net::serve::validate_health_url(url)?;
        }
        if self.admin_listen.is_some() != self.admin_token_file.is_some() {
            return Err("admin-listen and admin-token-file must be configured together".into());
        }
        if self.policy_snapshot.is_some() != self.policy_recovery_state.is_some() {
            return Err(
                "policy-snapshot and policy-recovery-state must be configured together".into(),
            );
        }
        if let (Some(snapshot), Some(recovery)) =
            (&self.policy_snapshot, &self.policy_recovery_state)
        {
            if snapshot == recovery {
                return Err(
                    "policy-snapshot and policy-recovery-state must be different files".into(),
                );
            }
            if self
                .rules
                .iter()
                .chain(self.policies.iter())
                .any(|active| active == snapshot || active == recovery)
            {
                return Err(
                    "policy recovery files must differ from the active rules/policies file".into(),
                );
            }
        }
        if let Some(listen) = &self.admin_listen {
            let address = listen
                .parse::<std::net::SocketAddr>()
                .map_err(|error| format!("admin-listen {listen:?}: {error}"))?;
            rpc_net::security::validate_admin_bind(
                address,
                self.admin_interface.as_deref(),
                self.admin_allow_wan.unwrap_or(false),
            )
            .map_err(str::to_owned)?;
        }
        if self.dns.is_some()
            && self.dns_proxy_mode == Some(ProxyMode::RealIp)
            && self.dns_upstream_via.is_none()
        {
            return Err("dns-proxy-mode realip needs dns-upstream-via".into());
        }
        for (k, v) in [
            ("socks", &self.socks),
            ("http", &self.http),
            ("tproxy", &self.tproxy),
            ("tproxy-udp", &self.tproxy_udp),
            ("dns", &self.dns),
        ] {
            if let Some(v) = v {
                v.parse::<std::net::SocketAddr>()
                    .map_err(|e| format!("{k} {v:?}: {e}"))?;
            }
        }
        if let (Some(dns), Some(upstream)) = (&self.dns, &self.dns_upstream) {
            let dns = dns.parse::<std::net::SocketAddr>().unwrap();
            if self.dns_interface.is_none() && !dns.ip().to_canonical().is_loopback() {
                return Err("non-loopback DNS needs dns-interface".into());
            }
            let encrypted = if let Ok(plain) = upstream.parse::<std::net::SocketAddr>() {
                if self.dns_bootstrap.is_some()
                    || self.dns_ca_file.is_some()
                    || self.dns_upstream_via.is_some()
                {
                    return Err("dns-bootstrap, dns-ca-file and dns-upstream-via require an encrypted DNS upstream".into());
                }
                if dns_loop(dns, plain) {
                    return Err("dns-upstream cannot be the DNS listener".into());
                }
                None
            } else {
                Some(Endpoint::parse(upstream).map_err(|e| format!("dns-upstream: {e}"))?)
            };
            if encrypted
                .as_ref()
                .is_some_and(|endpoint| endpoint.ip().is_none())
                && self.dns_bootstrap.is_none()
            {
                return Err("encrypted DNS upstream hostname needs dns-bootstrap IP:PORT".into());
            }
            if encrypted
                .and_then(|endpoint| endpoint.ip())
                .is_some_and(|address| dns_loop(dns, address))
            {
                return Err("dns-upstream cannot be the DNS listener".into());
            }
            if self
                .dns_bootstrap
                .is_some_and(|address| dns_loop(dns, address))
            {
                return Err("dns-bootstrap cannot be the DNS listener".into());
            }
        }
        Ok(())
    }

    pub fn dns_dial(&self, outbounds: &Outbounds) -> Result<rpc_dns::encrypted::Dial, String> {
        rpc_net::serve::dns_dial(outbounds.clone(), self.dns_upstream_via.as_deref())
    }

    pub fn load_dns_upstream(&self, outbounds: &Outbounds) -> Result<rpc_dns::Upstream, String> {
        let value = self.dns_upstream.as_deref().ok_or("missing dns-upstream")?;
        if let Ok(address) = value.parse() {
            return Ok(rpc_dns::Upstream::Plain(address));
        }
        let endpoint = Endpoint::parse(value)?;
        EncryptedUpstream::new(
            endpoint,
            self.dns_bootstrap,
            self.dns_ca_file.as_deref(),
            self.dns_dial(outbounds)?,
            outbounds.routing_mark,
        )
        .map(rpc_dns::Upstream::Encrypted)
        .map_err(|e| format!("encrypted DNS upstream: {e}"))
    }

    pub fn load_proxy_auth(&self) -> Result<Option<Arc<Credentials>>, String> {
        let Some(path) = &self.proxy_auth_file else {
            return Ok(None);
        };
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Credentials::parse(&text)
            .map(Arc::new)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn effective_subscription(
        &self,
    ) -> Result<Option<crate::subscription::Subscription>, String> {
        if let Some(token) = &self.admin_token_file
            && let Some(sub) =
                crate::subscription::saved(&crate::subscription::settings_path(token))?
        {
            return Ok(Some(sub));
        }
        Ok(self.subscription.clone())
    }

    pub fn load_outbounds(&self) -> Result<Outbounds, String> {
        crate::subscription::inspect(
            &self.load_base_outbounds()?,
            self.effective_subscription()?,
            self.admin_token_file.as_deref(),
        )
    }

    pub fn load_base_outbounds(&self) -> Result<Outbounds, String> {
        let node_ids = rpc_net::node::NodeBindings::compile(&self.node_ids)?;
        let mut m = HashMap::new();
        for (name, src) in &self.outbounds {
            let link = if src.contains("://") {
                src.clone()
            } else {
                std::fs::read_to_string(src).map_err(|e| format!("outbound {name}: {src}: {e}"))?
            };
            let link = link.trim();
            let outbound = if link.starts_with("socks5://") || link.starts_with("socks5h://") {
                Socks5Client::parse_link(link)
                    .map(NamedOutbound::Socks5)
                    .map_err(str::to_owned)
            } else {
                Vless::parse_link(link).map(NamedOutbound::Vless)
            }
            .map_err(|e| format!("outbound {name}: {e}"))?;
            if m.insert(name.clone(), outbound).is_some() {
                return Err(format!("outbound {name} defined twice"));
            }
        }
        let routing_mark = match self.routing_mark {
            Some(mark) => mark,
            None => match std::env::var("RPX_ROUTING_MARK") {
                Ok(value) => parse_mark(&value).map_err(|e| format!("RPX_ROUTING_MARK: {e}"))?,
                Err(std::env::VarError::NotPresent) => 0,
                Err(e) => return Err(format!("RPX_ROUTING_MARK: {e}")),
            },
        };
        let mut groups = HashMap::new();
        for (name, kind, members) in &self.proxy_groups {
            if m.contains_key(name) {
                return Err(format!("proxy group {name:?} conflicts with outbound"));
            }
            let kind = match kind.as_str() {
                "select" => ProxyGroupKind::Select,
                "url-test" | "lowest-latency" => ProxyGroupKind::UrlTest,
                "fallback" => ProxyGroupKind::Fallback,
                "highest-throughput" => ProxyGroupKind::Throughput,
                "least-loaded" => ProxyGroupKind::LeastLoaded,
                "weighted" => ProxyGroupKind::Weighted,
                "sticky-device" => ProxyGroupKind::StickyDevice,
                "sticky-service" => ProxyGroupKind::StickyService,
                "consistent-hash" => ProxyGroupKind::ConsistentHash,
                "adaptive" => ProxyGroupKind::Adaptive,
                _ => return Err(format!("proxy group {name:?}: bad type")),
            };
            groups.insert(
                name.clone(),
                Arc::new(ProxyGroup::new(kind, members.clone())),
            );
        }
        for (name, member) in &self.proxy_selections {
            let group = groups
                .get(name)
                .ok_or_else(|| format!("proxy-select refers to undefined group {name:?}"))?;
            group
                .select(member)
                .map_err(|error| format!("proxy-select {name:?}: {error}"))?;
        }
        for (group, member, weight) in &self.proxy_weights {
            groups
                .get(group)
                .ok_or("weight refers to undefined group")?
                .set_weight(member, *weight)?;
        }
        if let Some(sub) = self.effective_subscription()? {
            if m.contains_key(&sub.group) || groups.contains_key(&sub.group) {
                return Err(
                    "subscription group conflicts with a configured outbound or group".into(),
                );
            }
            groups.insert(
                sub.group.clone(),
                Arc::new(ProxyGroup::new(ProxyGroupKind::UrlTest, vec![])),
            );
        }
        let manual = crate::subscription::MANUAL_GROUP;
        if self
            .admin_token_file
            .as_deref()
            .is_some_and(crate::subscription::has_manual)
            && !m.contains_key(manual)
            && !groups.contains_key(manual)
        {
            // Filled by dashboard-managed servers once the daemon starts.
            groups.insert(
                manual.into(),
                Arc::new(ProxyGroup::new(ProxyGroupKind::Select, vec![])),
            );
        }
        if let Some(name) = &self.adaptive_outbound
            && !m.contains_key(name)
            && !groups.contains_key(name)
        {
            return Err(format!("adaptive-outbound {name:?} is not defined"));
        }
        Ok(Outbounds {
            live: None,
            named: Arc::new(m),
            node_ids: Arc::new(node_ids),
            egress: Arc::default(),
            groups: Arc::new(groups),
            routing_mark,
            health_url: Arc::new(
                self.proxy_health_url
                    .clone()
                    .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into()),
            ),
            health_interval: Duration::from_secs(u64::from(
                self.proxy_health_interval.map_or(300, NonZeroU32::get),
            )),
            strict_dns_server: self
                .strict_dns_server
                .as_deref()
                .map(|value| {
                    value
                        .parse()
                        .map_err(|_| "invalid strict DNS server".to_owned())
                })
                .transpose()?,
            health_timeout: Duration::from_secs(u64::from(
                self.proxy_health_timeout.map_or(3, NonZeroU32::get),
            )),
        })
    }

    pub fn compile_route(&self, kind: RouteKind, text: String) -> Result<CompiledRoute, String> {
        let (mut router, document) = match kind {
            RouteKind::PolicyV2 => {
                let document = crate::policy::Document::parse(&text)?;
                let sources = rpc_route::Sources::load(
                    self.geoip_file.as_deref(),
                    self.geosite_file.as_deref(),
                    &self.rule_providers,
                    &document.references()?,
                )?;
                (document.router(&sources)?, Some(document))
            }
            RouteKind::LegacyRules => {
                let router = Router::parse_with_loader(&text, |refs| {
                    rpc_route::Sources::load(
                        self.geoip_file.as_deref(),
                        self.geosite_file.as_deref(),
                        &self.rule_providers,
                        refs,
                    )
                })?;
                (router, None)
            }
        };
        router.set_device_policies(self.device_policies.clone())?;
        router.set_bound_interface(self.inbound_interface.as_deref());
        Ok(CompiledRoute {
            router,
            source: RouteText { kind, text },
            document,
        })
    }

    pub fn load_route(&self) -> Result<CompiledRoute, RouteError> {
        let (kind, path) = match (&self.policies, &self.rules) {
            (Some(_), Some(_)) => {
                return Err(RouteError::new(
                    RouteErrorKind::Compile,
                    self.policies.as_deref(),
                    "choose policies or legacy rules; importing Clash rules must preserve their declaration order".into(),
                ));
            }
            (Some(path), None) => (RouteKind::PolicyV2, Some(path)),
            (None, Some(path)) => (RouteKind::LegacyRules, Some(path)),
            (None, None) => (RouteKind::LegacyRules, None),
        };
        let text = match path {
            Some(path) => crate::policy::read_text(path)
                .map_err(|error| RouteError::new(RouteErrorKind::Read, Some(path), error))?,
            None => String::new(),
        };
        self.compile_route(kind, text).map_err(|error| {
            RouteError::new(RouteErrorKind::Compile, path.map(PathBuf::as_path), error)
        })
    }

    pub fn reload_compatibility(&self, next: &Config) -> Result<(), String> {
        let fields_match = self.mode == next.mode
            && self.buffer_pool_bytes == next.buffer_pool_bytes
            && self.socks == next.socks
            && self.http == next.http
            && self.proxy_auth_file == next.proxy_auth_file
            && self.strict_interface == next.strict_interface
            && self.inbound_interface == next.inbound_interface
            && self.strict_local == next.strict_local
            && self.strict_dns_server == next.strict_dns_server
            && self.tproxy == next.tproxy
            && self.max_connections == next.max_connections
            && self.tproxy_udp == next.tproxy_udp
            && self.max_udp_sessions == next.max_udp_sessions
            && self.udp_idle_seconds == next.udp_idle_seconds
            && self.prefer_redirect == next.prefer_redirect
            && self.sniff_timeout_ms == next.sniff_timeout_ms
            && self.routing_mark == next.routing_mark
            && self.dns == next.dns
            && self.dns_interface == next.dns_interface
            && self.dns_upstream == next.dns_upstream
            && self.dns_upstream_via == next.dns_upstream_via
            && self.dns_bootstrap == next.dns_bootstrap
            && self.dns_ca_file == next.dns_ca_file
            && self.fake == next.fake
            && self.dns_proxy_mode == next.dns_proxy_mode
            && self.fake_ip_snapshot == next.fake_ip_snapshot
            && self.fake_ip_snapshot_interval == next.fake_ip_snapshot_interval
            && self.policy_snapshot == next.policy_snapshot
            && self.policy_recovery_state == next.policy_recovery_state
            && self.subscription == next.subscription
            && self.outbounds == next.outbounds
            && self.node_ids == next.node_ids
            && self.proxy_groups == next.proxy_groups
            && self.proxy_selections == next.proxy_selections
            && self.proxy_weights == next.proxy_weights
            && self.proxy_health_url == next.proxy_health_url
            && self.proxy_health_interval == next.proxy_health_interval
            && self.proxy_health_timeout == next.proxy_health_timeout
            && self.adaptive_outbound == next.adaptive_outbound
            && self.adaptive_failures == next.adaptive_failures
            && self.kb_file == next.kb_file
            && self.domain_graph_file == next.domain_graph_file
            && self.domain_graph_mode == next.domain_graph_mode
            && self.admin_listen == next.admin_listen
            && self.admin_interface == next.admin_interface
            && self.admin_token_file == next.admin_token_file
            && self.admin_hosts == next.admin_hosts
            && self.admin_origins == next.admin_origins
            && self.admin_allow_wan == next.admin_allow_wan;
        if !fields_match {
            return Err("reloadable fields are rules, policies, geoip-file, geosite-file, rule-provider and reload-history; listener, DNS, outbound, policy-recovery or relay changes require restart".into());
        }
        Ok(())
    }
}

fn dns_loop(listener: std::net::SocketAddr, upstream: std::net::SocketAddr) -> bool {
    let listen_ip = listener.ip().to_canonical();
    let upstream_ip = upstream.ip().to_canonical();
    listener.port() == upstream.port() && listen_ip == upstream_ip
}

/// Every outbound named by a rule must be defined.
fn parse_mark(v: &str) -> Result<u32, String> {
    let value = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => v.parse(),
    };
    value.map_err(|_| "routing_mark must be a 32-bit decimal or hexadecimal integer".into())
}

pub fn check_outbounds(r: &Router, o: &Outbounds) -> Result<(), String> {
    match r.outbound_names().find(|n| !o.contains(n)) {
        Some(n) => Err(format!("rules use undefined outbound {n:?}")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn explicit_node_ids_are_validated_merged_and_not_hot_rebound() {
        let config = super::Config::parse(
            "outbound edge socks5://127.0.0.1:1080\nnode-id dedicated edge\n",
            std::path::Path::new("."),
        )
        .unwrap();
        let outbounds = config.load_base_outbounds().unwrap();
        assert_eq!(outbounds.node_ids.target("dedicated"), Some("edge"));
        assert!(outbounds.validate_groups().is_ok());
        let mut changed = config.clone();
        changed.node_ids[0].1 = "renamed".into();
        assert!(config.reload_compatibility(&changed).is_err());
        let mut merged = super::Config::default();
        merged.merge(&config);
        assert_eq!(merged.node_ids, config.node_ids);
        for text in [
            "node-id x edge\nnode-id x other\n",
            "node-id x DIRECT\n",
            "node-id x node:y\n",
            "node-id bad:id edge\n",
        ] {
            assert!(super::Config::parse(text, std::path::Path::new(".")).is_err());
        }
    }
    use super::*;

    #[test]
    fn adaptive_and_kb_settings_parse_validate_and_require_restart() {
        let config = Config::parse(
            "adaptive-outbound proxy\nadaptive-failures 5\nkb-file kb.tsv\n",
            Path::new("/etc/rpc"),
        )
        .unwrap();
        assert_eq!(config.adaptive_failures.map(NonZeroU32::get), Some(5));
        assert_eq!(config.kb_file, Some(PathBuf::from("/etc/rpc/kb.tsv")));
        let error = config.load_outbounds().err().unwrap();
        assert!(error.contains("adaptive-outbound"), "{error}");
        assert!(Config::default().set("adaptive-failures", "0").is_err());
    }

    #[test]
    fn domain_graph_modes_are_opt_in_and_auto_requires_persistence() {
        let config = Config::parse(
            "socks 127.0.0.1:1080\ndomain-graph-mode auto\ndomain-graph-file state/graph.ddg",
            Path::new("/etc/rpx"),
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.domain_graph_mode,
            Some(rpc_intel::graph::GraphMode::Auto)
        );
        assert_eq!(
            config.domain_graph_file,
            Some(PathBuf::from("/etc/rpx/state/graph.ddg"))
        );
        assert!(
            Config::parse(
                "socks 127.0.0.1:1080\ndomain-graph-mode automatic",
                Path::new(".")
            )
            .is_err()
        );
        let no_persistence = Config::parse(
            "socks 127.0.0.1:1080\ndomain-graph-mode auto",
            Path::new("."),
        )
        .unwrap();
        assert!(
            no_persistence
                .validate()
                .unwrap_err()
                .contains("domain-graph-file")
        );
        let old_config = Config::parse("socks 127.0.0.1:1080", Path::new(".")).unwrap();
        let mut changed = old_config.clone();
        changed.domain_graph_mode = Some(rpc_intel::graph::GraphMode::Observe);
        assert!(old_config.reload_compatibility(&changed).is_err());
    }

    #[test]
    fn clash_api_requires_safe_bind_and_paired_token() {
        let mut config = Config::parse(
            "socks 127.0.0.1:1080\n\
             admin-listen 127.0.0.1:9090\n\
             admin-token-file admin.token\n\
             admin-host 127.0.0.1:9090\n\
             admin-origin http://localhost:3000\n",
            Path::new("/etc/rpc"),
        )
        .unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.admin_token_file,
            Some(PathBuf::from("/etc/rpc/admin.token"))
        );
        config.admin_allow_wan = Some(false);
        config.admin_listen = Some("0.0.0.0:9090".into());
        assert!(config.validate().is_err());
        config.admin_allow_wan = Some(true);
        config.admin_interface = Some("br0".into());
        config.validate().unwrap();
    }

    #[test]
    fn loads_select_url_test_and_fallback_groups() {
        let config = Config::parse(
            "socks 127.0.0.1:1080\n\
             outbound a socks5://127.0.0.1:1001\n\
             outbound b socks5://127.0.0.1:1002\n\
             proxy-group chosen select a,b\n\
             proxy-group fast url-test a,b\n\
             proxy-group safe fallback a,b\n\
             proxy-health-url https://example.com/health\n\
             proxy-health-interval 120\n\
             proxy-health-timeout 2\n",
            Path::new("."),
        )
        .unwrap();
        config.validate().unwrap();
        let outbounds = config.load_outbounds().unwrap();
        for name in ["chosen", "fast", "safe"] {
            assert!(outbounds.contains(name));
        }
        assert_eq!(outbounds.candidates("chosen").unwrap(), ["a"]);
        assert_eq!(outbounds.groups["chosen"].members(), ["a", "b"]);
        outbounds.groups["chosen"].select("b").unwrap();
        assert_eq!(outbounds.candidates("chosen").unwrap(), ["b"]);
    }

    #[test]
    fn adaptive_group_weights_and_strict_dns_require_valid_references_and_addresses() {
        let config = Config::parse(
            "socks 127.0.0.1:1080\noutbound a socks5://127.0.0.1:1001\noutbound b socks5://127.0.0.1:1002\nproxy-group balanced weighted a,b\nproxy-weight balanced a 3\nproxy-group smart adaptive a,b\nstrict-dns-server 192.0.2.53:53",
            Path::new("."),
        ).unwrap();
        let outbounds = config.load_outbounds().unwrap();
        assert!(outbounds.contains("smart"));
        let selections: Vec<_> = (0..4)
            .map(|_| outbounds.candidates("balanced").unwrap()[0].clone())
            .collect();
        assert_eq!(selections.iter().filter(|name| *name == "a").count(), 3);
        let mut invalid = config.clone();
        invalid
            .proxy_weights
            .push(("balanced".into(), "missing".into(), 1));
        assert!(invalid.load_outbounds().is_err());
        for server in [
            "0.0.0.0:53",
            "192.0.2.53:0",
            "[2001:db8::53]:53",
            "resolver.test:53",
            "224.0.0.1:53",
        ] {
            assert!(Config::parse(&format!("strict-dns-server {server}"), Path::new(".")).is_err());
        }
    }

    #[test]
    fn resolves_nested_groups_and_reports_cycles() {
        let config = Config::parse(
            "proxy-group outer select inner,REJECT
proxy-group inner fallback DIRECT,server
outbound server socks5://127.0.0.1:1001
",
            Path::new("."),
        )
        .unwrap();
        let outbounds = config.load_outbounds().unwrap();
        assert_eq!(
            outbounds.preview_chain("outer").unwrap(),
            ["outer", "inner", "DIRECT"]
        );
        assert_eq!(outbounds.candidates("outer").unwrap(), ["DIRECT", "server"]);
        outbounds.groups["outer"].select("REJECT").unwrap();
        assert_eq!(outbounds.candidates("outer").unwrap(), ["REJECT"]);
        let cycle = Config::parse(
            "proxy-group a select b
proxy-group b fallback c
proxy-group c url-test a
",
            Path::new("."),
        )
        .unwrap()
        .load_outbounds()
        .err()
        .unwrap();
        assert!(cycle.contains("a -> b -> c -> a"));
    }

    #[test]
    fn rejects_invalid_or_unknown_group_members() {
        assert!(Config::parse("proxy-group broken round-robin a,b", Path::new(".")).is_err());
        let config = Config::parse(
            "outbound a socks5://127.0.0.1:1001\nproxy-group broken fallback missing\n",
            Path::new("."),
        )
        .unwrap();
        let error = match config.load_outbounds() {
            Ok(_) => panic!("missing member was accepted"),
            Err(error) => error,
        };
        assert!(error.contains("undefined outbound"));
        let bad_url = Config::parse(
            "socks 127.0.0.1:1080\nproxy-health-url ftp://example.com\n",
            Path::new("."),
        )
        .unwrap();
        assert!(bad_url.validate().is_err());
    }

    #[test]
    fn dns_only_supports_loopback_and_requires_a_device_on_network_addresses() {
        let base = Path::new(".");
        let mut cfg = Config::parse("dns 127.0.0.1:5300\ndns-upstream 127.0.0.1:53", base).unwrap();
        cfg.validate().unwrap();
        cfg.set("dns", "0.0.0.0:5300").unwrap();
        assert!(cfg.validate().is_err());
        cfg.set("dns-interface", "br0").unwrap();
        cfg.validate().unwrap();
        cfg.set("dns", "127.0.0.1:53").unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn parses_keys_comments_and_relative_rules() {
        let c = Config::parse(
            "# c\nmode copy\nsocks 0.0.0.0:1080  # inline\nrules r.txt\nfake *\n",
            Path::new("/etc/rpc"),
        )
        .unwrap();
        assert_eq!(c.mode, Some(Mode::Copy));
        assert_eq!(c.socks.as_deref(), Some("0.0.0.0:1080"));
        assert_eq!(c.rules, Some(PathBuf::from("/etc/rpc/r.txt")));
        assert_eq!(c.fake.as_deref(), Some("*"));
        c.validate().unwrap();
    }

    #[test]
    fn resolves_rule_provider_paths() {
        let c = Config::parse(
            "rules rules.txt\n\
             geoip-file geoip.dat\n\
             geosite-file geosite.dat\n\
             rule-provider ads domain yaml ads.yaml\n",
            Path::new("/etc/rpc"),
        )
        .unwrap();
        assert_eq!(c.geoip_file, Some(PathBuf::from("/etc/rpc/geoip.dat")));
        assert_eq!(c.geosite_file, Some(PathBuf::from("/etc/rpc/geosite.dat")));
        assert_eq!(c.rule_providers[0].3, PathBuf::from("/etc/rpc/ads.yaml"));
    }

    #[test]
    fn real_ip_dns_mode_requires_proxy_upstream() {
        let mut c = Config::parse(
            "dns 127.0.0.1:5300\ndns-upstream https://dns.example/dns-query\ndns-bootstrap 1.1.1.1:443\ndns-proxy-mode realip\n",
            Path::new("."),
        )
        .unwrap();
        assert!(c.validate().is_err());
        c.set("dns-upstream-via", "proxy").unwrap();
        c.validate().unwrap();
    }

    #[test]
    fn reload_rejects_listener_changes_but_allows_rule_sources() {
        let current =
            Config::parse("socks 127.0.0.1:1080\nrules old.txt\n", Path::new(".")).unwrap();
        let mut next = current.clone();
        next.rules = Some("new.txt".into());
        next.geoip_file = Some("geoip.dat".into());
        current.reload_compatibility(&next).unwrap();
        next.socks = Some("127.0.0.1:2080".into());
        let error = current.reload_compatibility(&next).unwrap_err();
        assert!(error.contains("require restart"));
    }

    #[test]
    fn policy_recovery_options_are_paired_resolved_and_restart_only() {
        let current = Config::parse(
            "socks 127.0.0.1:1080\npolicy-snapshot state/policy.last-good\npolicy-recovery-state state/policy.recovery\n",
            Path::new("/etc/rpx"),
        )
        .unwrap();
        assert_eq!(
            current.policy_snapshot,
            Some(PathBuf::from("/etc/rpx/state/policy.last-good"))
        );
        assert_eq!(
            current.policy_recovery_state,
            Some(PathBuf::from("/etc/rpx/state/policy.recovery"))
        );
        current.validate().unwrap();
        current.reload_compatibility(&current.clone()).unwrap();

        let mut changed = current.clone();
        changed.policy_snapshot = Some(PathBuf::from("/other/policy.last-good"));
        assert!(current.reload_compatibility(&changed).is_err());
        changed = current.clone();
        changed.policy_recovery_state = Some(PathBuf::from("/other/policy.recovery"));
        assert!(current.reload_compatibility(&changed).is_err());

        let unpaired = Config::parse(
            "socks 127.0.0.1:1080\npolicy-snapshot state/policy.last-good\n",
            Path::new("/etc/rpx"),
        )
        .unwrap();
        assert!(
            unpaired
                .validate()
                .err()
                .unwrap()
                .contains("must be configured together")
        );
        let mut merged = Config::default();
        merged.merge(&current);
        assert_eq!(merged.policy_snapshot, current.policy_snapshot);
        assert_eq!(merged.policy_recovery_state, current.policy_recovery_state);

        let mut aliased = current.clone();
        aliased.policy_recovery_state = aliased.policy_snapshot.clone();
        assert!(aliased.validate().is_err());
        let mut aliased = current.clone();
        aliased.rules = aliased.policy_snapshot.clone();
        assert!(aliased.validate().is_err());
    }

    #[test]
    fn device_policies_are_loaded_into_router() {
        let config = Config::parse(
            "socks 127.0.0.1:1080\ndevice-policy aa:bb:cc:dd:ee:ff REJECT\n",
            Path::new("."),
        )
        .unwrap();
        let router = config.load_route().unwrap().router;
        assert_eq!(
            router.route(&rpc_route::RouteContext {
                device: Some("aa:bb:cc:dd:ee:ff"),
                ..rpc_route::RouteContext::default()
            }),
            rpc_route::Action::Reject
        );
    }

    #[test]
    fn invalid_field_reports_line_and_key() {
        let error = Config::parse("socks 127.0.0.1:1\nmode fast\n", Path::new(".")).unwrap_err();
        assert!(error.contains("line 2"));
        assert!(error.contains("mode"));
    }

    #[test]
    fn outbounds_are_collected_and_relative_files_resolved() {
        let c = Config::parse(
            "outbound proxy s.txt\noutbound b vless://x@h:1?q=1",
            Path::new("/etc/rpc"),
        )
        .unwrap();
        assert_eq!(c.outbounds[0], ("proxy".into(), "/etc/rpc/s.txt".into()));
        assert_eq!(c.outbounds[1].1, "vless://x@h:1?q=1");
        assert!(Config::parse("outbound DIRECT s.txt", Path::new(".")).is_err());
        assert!(Config::parse("outbound lonely", Path::new(".")).is_err());
        let r = Router::parse("DOMAIN,example.test,proxy\nMATCH,DIRECT").unwrap();
        assert!(check_outbounds(&r, &Outbounds::default()).is_err());
    }

    #[test]
    fn loads_socks5_outbound_and_explicit_mark() {
        let c = Config::parse(
            "outbound upstream socks5://proxy.test:1080\nrouting_mark 0x40000000",
            Path::new("/etc/rpc"),
        )
        .unwrap();
        let outbounds = c.load_outbounds().unwrap();
        let Some(NamedOutbound::Socks5(proxy)) = outbounds.named.get("upstream") else {
            panic!("expected SOCKS5 outbound");
        };
        assert_eq!(proxy.server().to_string(), "proxy.test:1080");
        assert_eq!(outbounds.routing_mark, 0x40000000);
        assert_eq!(parse_mark("64").unwrap(), 64);
        assert!(parse_mark("0x100000000").is_err());
    }

    #[test]
    fn rejects_bad_input_with_line_numbers() {
        let base = Path::new(".");
        assert!(
            Config::parse("socks 1.2.3.4:1\nbogus x", base)
                .unwrap_err()
                .starts_with("line 2")
        );
        assert!(Config::parse("mode fast", base).is_err());
        assert!(Config::parse("socks", base).is_err());
        assert!(
            Config::parse("dns 0.0.0.0:53", base)
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            Config::parse("socks nonsense", base)
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(Config::default().validate().is_err());
    }

    #[test]
    fn tproxy_connection_limit_accepts_positive_values_and_flag_override() {
        let mut c = Config::parse("max_connections 32", Path::new(".")).unwrap();
        assert_eq!(c.max_connections.unwrap().get(), 32);
        let mut flags = Config::default();
        assert!(flags.set("max-connections", "0").is_err());
        flags.set("max-connections", "8").unwrap();
        c.merge(&flags);
        assert_eq!(c.max_connections.unwrap().get(), 8);
    }

    #[test]
    fn udp_tproxy_can_be_the_only_listener() {
        let base = Path::new(".");
        let c = Config::parse(
            "tproxy-udp [::]:12346\nmax_udp_sessions 4\nudp_idle_seconds 1",
            base,
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.max_udp_sessions.unwrap().get(), 4);
        assert_eq!(c.udp_idle_seconds.unwrap().get(), 1);
        assert!(Config::parse("max_udp_sessions 0", base).is_err());
        assert!(Config::parse("udp_idle_seconds 0", base).is_err());
    }

    #[test]
    fn interception_mode_accepts_redirect_override() {
        let base = Path::new(".");
        let mut c = Config::parse("interception auto", base).unwrap();
        let mut flags = Config::default();
        flags.set("interception", "redirect").unwrap();
        c.merge(&flags);
        assert_eq!(c.prefer_redirect, Some(true));
        assert!(Config::parse("interception unknown", base).is_err());
    }
}
