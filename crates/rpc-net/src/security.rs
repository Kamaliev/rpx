use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessDenied {
    Host,
    Origin,
    Unauthorized,
    RateLimited,
}

pub struct ApiSecurity {
    token: Secret<Vec<u8>>,
    allowed_hosts: HashSet<String>,
    allowed_origins: HashSet<String>,
    failures: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    max_failures: u32,
    failure_window: Duration,
}

impl ApiSecurity {
    pub fn new(
        token: impl Into<Vec<u8>>,
        allowed_hosts: impl IntoIterator<Item = String>,
    ) -> Result<Self, &'static str> {
        let token = token.into();
        if token.len() < 32 {
            return Err("admin token must be at least 32 bytes");
        }

        let allowed_hosts: HashSet<_> = allowed_hosts
            .into_iter()
            .map(|host| normalize_host(&host))
            .collect();
        if allowed_hosts.is_empty() {
            return Err("at least one allowed Host is required");
        }
        let allowed_origins = allowed_hosts
            .iter()
            .flat_map(|host| [format!("http://{host}"), format!("https://{host}")])
            .collect();
        Ok(Self {
            token: Secret::new(token),
            allowed_hosts,
            allowed_origins,
            failures: Mutex::new(HashMap::new()),
            max_failures: 10,
            failure_window: Duration::from_secs(60),
        })
    }

    pub fn with_allowed_origins(mut self, origins: impl IntoIterator<Item = String>) -> Self {
        self.allowed_origins.extend(
            origins
                .into_iter()
                .map(|origin| origin.trim_end_matches('/').to_ascii_lowercase()),
        );
        self
    }

    pub fn authorize(
        &self,
        client: IpAddr,
        host: &str,
        authorization: Option<&str>,
        origin: Option<&str>,
    ) -> Result<(), AccessDenied> {
        if !self.allowed_hosts.contains(&normalize_host(host)) {
            return Err(AccessDenied::Host);
        }
        if origin.is_some_and(|origin| !self.allowed_origins.contains(origin)) {
            return Err(AccessDenied::Origin);
        }
        let now = Instant::now();
        if self.failure_count(client, now) >= self.max_failures {
            return Err(AccessDenied::RateLimited);
        }
        let supplied = authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::as_bytes);
        let valid = supplied.is_some_and(|value| {
            let expected = self.token.expose();
            value.len() == expected.len() && value.ct_eq(expected.as_slice()).into()
        });
        if valid {
            self.failures.lock().unwrap().remove(&client);
            Ok(())
        } else {
            self.record_failure(client, now);
            Err(AccessDenied::Unauthorized)
        }
    }

    pub fn authorize_preflight(
        &self,
        host: &str,
        origin: Option<&str>,
    ) -> Result<(), AccessDenied> {
        if !self.allowed_hosts.contains(&normalize_host(host)) {
            return Err(AccessDenied::Host);
        }
        if origin.is_some_and(|origin| !self.allowed_origins.contains(origin)) {
            return Err(AccessDenied::Origin);
        }
        Ok(())
    }

    pub const CSP: &'static str = "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; \
         style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

    pub const COOKIE: &'static str = "HttpOnly; SameSite=Strict; Secure";

    fn failure_count(&self, client: IpAddr, now: Instant) -> u32 {
        let mut failures = self.failures.lock().unwrap();
        if failures.len() >= 1024 {
            failures.retain(|_, (at, _)| now.saturating_duration_since(*at) < self.failure_window);
        }
        match failures.get(&client) {
            Some((at, count)) if now.saturating_duration_since(*at) < self.failure_window => *count,
            Some(_) => {
                failures.remove(&client);
                0
            }
            None => 0,
        }
    }

    fn record_failure(&self, client: IpAddr, now: Instant) {
        let mut failures = self.failures.lock().unwrap();
        if failures.len() >= 1024 && !failures.contains_key(&client) {
            return;
        }
        let entry = failures.entry(client).or_insert((now, 0));
        entry.0 = now;
        entry.1 = entry.1.saturating_add(1);
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .to_string()
}

pub fn validate_admin_bind(
    address: SocketAddr,
    interface: Option<&str>,
    allow_wan: bool,
) -> Result<(), &'static str> {
    if address.ip().is_unspecified() && !allow_wan {
        return Err("wildcard admin bind requires explicit admin-allow-wan");
    }
    if !address.ip().is_loopback() && interface.is_none() {
        return Err("non-loopback admin bind requires admin-interface");
    }
    if !address.ip().is_loopback()
        && !address.ip().is_unspecified()
        && !is_non_public(address.ip())
        && !allow_wan
    {
        return Err("public admin bind requires explicit admin-allow-wan");
    }
    if allow_wan && interface.is_some() {
        return Ok(());
    }
    if !address.ip().is_loopback() && !allow_wan {
        return Ok(());
    }
    Ok(())
}

pub struct DiagnosticTarget {
    pub host: String,
    pub addresses: Vec<SocketAddr>,
}

pub fn validate_diagnostic_url(url: &str) -> Result<DiagnosticTarget, String> {
    let (scheme, rest) = url.split_once("://").ok_or("URL needs a scheme")?;
    if !matches!(scheme, "http" | "https") {
        return Err("only http and https URLs are allowed".into());
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .filter(|value| !value.is_empty())
        .ok_or("URL is missing a host")?;
    if authority.contains('@') {
        return Err("URL userinfo is not allowed".into());
    }
    let (host, port) = if let Some(value) = authority.strip_prefix('[') {
        let close = value.find(']').ok_or("unterminated IPv6 host")?;
        let host = &value[..close];
        let tail = &value[close + 1..];
        let port = match tail {
            "" => {
                if scheme == "https" {
                    443
                } else {
                    80
                }
            }
            value => value
                .strip_prefix(':')
                .ok_or("bad IPv6 authority")?
                .parse()
                .map_err(|_| "bad port")?,
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), port.parse().map_err(|_| "bad port")?)
    } else {
        (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    let addresses: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve diagnostic host {host:?}: {error}"))?
        .collect();
    validate_diagnostic_addresses(&addresses)?;
    if addresses.is_empty() {
        return Err("host did not resolve".into());
    }
    Ok(DiagnosticTarget { host, addresses })
}

pub fn validate_diagnostic_addresses(addresses: &[SocketAddr]) -> Result<(), String> {
    if addresses.is_empty() {
        return Err("target did not resolve".into());
    }
    for address in addresses {
        if is_non_public(address.ip()) {
            return Err(format!(
                "SSRF target {} is not a public address",
                address.ip()
            ));
        }
    }
    Ok(())
}

fn is_non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.octets()[0] == 0
                || matches!(ip.octets(), [100, b, ..] if (64..=127).contains(&b))
                || matches!(ip.octets(), [192, 0, 0, ..])
                || matches!(ip.octets(), [192, 0, 2, ..])
                || matches!(ip.octets(), [198, 51, 100, ..])
                || matches!(ip.octets(), [203, 0, 113, ..])
                || matches!(ip.octets(), [198, b, ..] if b == 18 || b == 19 || b == 51)
                || ip == Ipv4Addr::new(255, 255, 255, 255)
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|ip| is_non_public(IpAddr::V4(ip)))
                || matches!(ip.octets(), [0xfc | 0xfd, ..])
                || matches!(ip.octets(), [0xfe, b, ..] if (b & 0xc0) == 0x80)
                || matches!(ip.octets(), [0x20, 0x01, 0x0d, 0xb8, ..])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_and_display_are_redacted() {
        let secret = "uuid-9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f";
        let value = Secret::new(secret);
        assert_eq!(format!("{value:?}"), "[REDACTED]");
        assert_eq!(format!("{value}"), "[REDACTED]");
        assert!(!format!("{value:?}").contains(secret));
    }

    #[test]
    fn bearer_host_origin_and_bruteforce_are_enforced() {
        let security = ApiSecurity::new(
            "0123456789abcdef0123456789abcdef".to_owned(),
            ["192.0.2.1:9090".into()],
        )
        .unwrap();
        let client = "198.51.100.1".parse().unwrap();
        assert_eq!(
            security.authorize(client, "evil.example", None, None),
            Err(AccessDenied::Host)
        );
        assert_eq!(
            security.authorize(
                client,
                "192.0.2.1:9090",
                Some("Bearer 0123456789abcdef0123456789abcdef"),
                Some("https://evil.example"),
            ),
            Err(AccessDenied::Origin)
        );
        assert!(
            security
                .authorize(
                    client,
                    "192.0.2.1:9090",
                    Some("Bearer 0123456789abcdef0123456789abcdef"),
                    Some("https://192.0.2.1:9090"),
                )
                .is_ok()
        );
        for _ in 0..10 {
            assert_eq!(
                security.authorize(client, "192.0.2.1:9090", Some("Bearer wrong"), None),
                Err(AccessDenied::Unauthorized)
            );
        }
        assert_eq!(
            security.authorize(client, "192.0.2.1:9090", Some("Bearer wrong"), None),
            Err(AccessDenied::RateLimited)
        );
    }

    #[test]
    fn wildcard_admin_bind_requires_explicit_wan_permission() {
        let wildcard: SocketAddr = "0.0.0.0:9090".parse().unwrap();
        assert!(validate_admin_bind(wildcard, None, false).is_err());
        assert!(validate_admin_bind(wildcard, Some("br0"), true).is_ok());
        assert!(validate_admin_bind("127.0.0.1:9090".parse().unwrap(), None, false).is_ok());
        assert!(validate_admin_bind("192.168.1.1:9090".parse().unwrap(), None, false).is_err());
        assert!(
            validate_admin_bind("192.168.1.1:9090".parse().unwrap(), Some("br0"), false).is_ok()
        );
    }

    #[test]
    fn ssrf_blocks_private_link_local_loopback_and_reserved_targets() {
        let blocked = [
            "127.0.0.1:80",
            "10.0.0.1:80",
            "169.254.1.1:80",
            "192.168.1.1:80",
            "100.64.0.1:80",
            "198.18.0.1:80",
            "203.0.113.1:80",
            "[fc00::1]:80",
            "[fe80::1]:80",
            "[2001:db8::1]:80",
        ];
        for address in blocked {
            assert!(
                validate_diagnostic_addresses(&[address.parse().unwrap()]).is_err(),
                "{address} accepted"
            );
        }
        validate_diagnostic_addresses(&["8.8.8.8:443".parse().unwrap()]).unwrap();
        assert!(validate_diagnostic_url("file:///etc/passwd").is_err());
        assert!(validate_diagnostic_url("http://user@8.8.8.8/").is_err());
    }

    #[test]
    fn public_admin_bind_needs_wan_opt_in() {
        assert!(validate_admin_bind("8.8.8.8:9090".parse().unwrap(), Some("eth0"), false).is_err());
        assert!(validate_admin_bind("8.8.8.8:9090".parse().unwrap(), Some("eth0"), true).is_ok());
    }
}
