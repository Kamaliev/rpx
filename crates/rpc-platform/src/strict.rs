//! Independent nftables protection primitive for controlled Linux deployments.
//! Router activation additionally requires verified boot, offload and firewall-reload integration.
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};

const TABLE: &str = "rpx_strict_guard";
const OWNER: &str = "rpx strict guard v1";
const MAX_SELECTORS: usize = 256;
const MAX_LOCAL_PREFIXES: usize = 64;
const MAX_ENDPOINTS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    pub fn parse(value: &str) -> Result<Self, String> {
        let (address, length) = value.split_once('/').ok_or("expected IP/PREFIX")?;
        let address: IpAddr = address.parse().map_err(|_| "invalid prefix address")?;
        let length: u8 = length.parse().map_err(|_| "invalid prefix length")?;
        let address = match address {
            IpAddr::V4(ip) if length <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
                IpAddr::V4((u32::from(ip) & mask).into())
            }
            IpAddr::V6(ip) if length <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
                IpAddr::V6((u128::from(ip) & mask).into())
            }
            _ => return Err("prefix length exceeds address width".into()),
        };
        Ok(Self { address, length })
    }

    fn family(self) -> &'static str {
        if self.address.is_ipv4() { "ip" } else { "ip6" }
    }

    pub fn is_local(self) -> bool {
        match self.address {
            IpAddr::V4(ip) => {
                let octets = ip.octets();
                (self.length >= 8 && matches!(octets[0], 10 | 127))
                    || (self.length >= 12 && octets[0] == 172 && (16..=31).contains(&octets[1]))
                    || (self.length >= 16
                        && ((octets[0] == 192 && octets[1] == 168)
                            || (octets[0] == 169 && octets[1] == 254)))
            }
            IpAddr::V6(ip) => {
                (ip.is_unique_local() && self.length >= 7)
                    || (ip.is_unicast_link_local() && self.length >= 10)
                    || (ip.is_loopback() && self.length == 128)
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum Selector {
    Source(Prefix),
    Interface(String),
}

#[derive(Clone, Copy, Debug)]
pub struct PinnedEndpoint {
    pub mark: u32,
    pub address: SocketAddr,
    pub verification_required: bool,
}

#[derive(Clone, Debug)]
pub struct LocalDestination {
    pub interface: String,
    pub prefix: Prefix,
}

#[derive(Clone, Debug)]
pub struct KernelGuardPlan {
    pub protected: Vec<Selector>,
    pub local: Vec<LocalDestination>,
    pub strict_marks: Vec<u32>,
    pub endpoints: Vec<PinnedEndpoint>,
    pub input_ports: Vec<u16>,
    pub transparent_input: bool,
}

impl KernelGuardPlan {
    pub fn compile(&self) -> Result<String, String> {
        if self.protected.is_empty()
            || self.protected.len() > MAX_SELECTORS
            || self.local.len() > MAX_LOCAL_PREFIXES
            || self.strict_marks.len() > MAX_ENDPOINTS
            || self.endpoints.len() > MAX_ENDPOINTS
            || self.input_ports.len() > 16
            || self.input_ports.contains(&0)
        {
            return Err("kernel guard selectors or endpoint budget exceeded".into());
        }
        let marks: std::collections::HashSet<_> = self.strict_marks.iter().copied().collect();
        if marks.len() != self.strict_marks.len() || marks.contains(&0) {
            return Err("strict marks must be distinct and nonzero".into());
        }
        for endpoint in &self.endpoints {
            if !marks.contains(&endpoint.mark)
                || endpoint.address.port() == 0
                || endpoint.address.ip().is_unspecified()
                || endpoint.address.ip().is_multicast()
            {
                return Err("invalid pinned endpoint or undeclared strict mark".into());
            }
        }
        let mut selectors = Vec::with_capacity(self.protected.len());
        for selector in &self.protected {
            selectors.push(match selector {
                Selector::Source(prefix) => format!(
                    "{} saddr {}/{}",
                    prefix.family(),
                    prefix.address,
                    prefix.length
                ),
                Selector::Interface(name) if valid_interface(name) => {
                    format!("iifname \"{name}\"")
                }
                _ => return Err("invalid protected interface name".into()),
            });
        }
        let mut script = format!(
            "add table inet {TABLE}\ndelete table inet {TABLE}\n\
             table inet {TABLE} {{\n comment \"{OWNER}\"\n\
             set verified_marks {{ type mark; flags timeout; }}\n\
             chain protected_forward {{\n"
        );
        for local in &self.local {
            if !valid_interface(&local.interface) || !local.prefix.is_local() {
                return Err("invalid local interface name".into());
            }
            let prefix = local.prefix;
            writeln!(
                script,
                " oifname \"{}\" {} daddr {}/{} return",
                local.interface,
                prefix.family(),
                prefix.address,
                prefix.length
            )
            .unwrap();
        }
        script.push_str(" counter drop\n }\n chain forward_guard {\n type filter hook forward priority -300; policy accept;\n");
        for selector in &selectors {
            writeln!(script, " {selector} jump protected_forward").unwrap();
        }
        script.push_str(" }\n chain protected_input {\n");
        if self.transparent_input {
            script.push_str(" socket transparent 1 return\n");
        }
        for port in &self.input_ports {
            writeln!(
                script,
                " meta l4proto {{ tcp, udp }} th dport {port} return"
            )
            .unwrap();
        }
        script.push_str(" meta l4proto { tcp, udp } th dport { 53, 853 } counter drop\n");
        for local in &self.local {
            let prefix = local.prefix;
            writeln!(
                script,
                " iifname \"{}\" {} daddr {}/{} return",
                local.interface,
                prefix.family(),
                prefix.address,
                prefix.length
            )
            .unwrap();
        }
        script.push_str(" counter drop\n }\n chain input_guard {\n type filter hook input priority -300; policy accept;\n");
        for selector in &selectors {
            writeln!(script, " {selector} jump protected_input").unwrap();
        }
        script.push_str(
            " }\n chain egress_guard {\n type filter hook postrouting priority 200; policy accept;\n",
        );
        for endpoint in &self.endpoints {
            let family = if endpoint.address.is_ipv4() {
                "ip"
            } else {
                "ip6"
            };
            let verified = if endpoint.verification_required {
                " meta mark @verified_marks"
            } else {
                ""
            };
            writeln!(
                script,
                " meta mark {}{verified} {family} daddr {} tcp dport {} return",
                endpoint.mark,
                endpoint.address.ip(),
                endpoint.address.port()
            )
            .unwrap();
        }
        for mark in &self.strict_marks {
            writeln!(script, " meta mark {mark} counter drop").unwrap();
        }
        script.push_str(" }\n}\n");
        Ok(script)
    }

    /// Does not remove protection on drop or daemon exit. There is deliberately no ordinary
    /// shutdown cleanup: removing mandatory protection requires a separate deactivation protocol.
    pub fn install_controlled_linux(&self) -> io::Result<()> {
        let script = self.compile().map_err(io::Error::other)?;
        #[cfg(target_os = "linux")]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};
            let (success, rules) = inspect_nft(&["list", "ruleset"])?;
            if !success {
                return Err(io::Error::other("cannot inspect nftables ruleset"));
            }
            if String::from_utf8_lossy(&rules)
                .lines()
                .any(|line| line.trim_start().starts_with("flowtable "))
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "flow offload must be disabled before installing strict protection",
                ));
            }
            let (exists, current) = inspect_nft(&["list", "table", "inet", TABLE])?;
            let owner = format!("comment \"{OWNER}\"");
            if exists
                && !String::from_utf8_lossy(&current)
                    .lines()
                    .any(|line| line.trim() == owner)
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to replace an unowned strict guard table",
                ));
            }
            let mut child = Command::new("nft")
                .args(["-f", "-"])
                .stdin(Stdio::piped())
                .spawn()?;
            let result = child.stdin.take().unwrap().write_all(script.as_bytes());
            let status = child.wait()?;
            result?;
            if !status.success() {
                return Err(io::Error::other("atomic kernel guard installation failed"));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = script;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "strict kernel protection requires a supported Linux deployment",
            ))
        }
    }
}

pub fn control_mark(mark: u32) -> u32 {
    mark ^ 0x0080_0000
}

pub fn set_mark_verification(mark: u32, ttl: Option<std::time::Duration>) -> io::Result<()> {
    if mark == 0 || ttl.is_some_and(|ttl| ttl.is_zero() || ttl.as_secs() > 86400) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut script = format!("destroy element inet {TABLE} verified_marks {{ {mark} }}\n");
        if let Some(ttl) = ttl {
            writeln!(
                script,
                "add element inet {TABLE} verified_marks {{ {mark} timeout {}ms }}",
                ttl.as_millis()
            )
            .unwrap();
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let result = child.stdin.take().unwrap().write_all(script.as_bytes());
        let status = child.wait()?;
        result?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("kernel verification lease update failed"))
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(target_os = "linux")]
fn inspect_nft(arguments: &[&str]) -> io::Result<(bool, Vec<u8>)> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    const LIMIT: u64 = 1 << 20;
    let mut child = Command::new("nft")
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = Vec::new();
    let result = child
        .stdout
        .take()
        .unwrap()
        .take(LIMIT + 1)
        .read_to_end(&mut output);
    if result.is_err() || output.len() as u64 > LIMIT {
        let _ = child.kill();
        let _ = child.wait();
        result?;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "nftables inspection exceeds the 1 MiB safety budget",
        ));
    }
    Ok((child.wait()?.success(), output))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> KernelGuardPlan {
        KernelGuardPlan {
            protected: vec![
                Selector::Source(Prefix::parse("192.0.2.2/32").unwrap()),
                Selector::Source(Prefix::parse("2001:db8::2/128").unwrap()),
            ],
            local: vec![],
            strict_marks: vec![0x6000],
            endpoints: vec![PinnedEndpoint {
                mark: 0x6000,
                address: "198.51.100.2:1080".parse().unwrap(),
                verification_required: false,
            }],
            input_ports: Vec::new(),
            transparent_input: false,
        }
    }

    #[test]
    fn rejects_unsafe_or_unbounded_kernel_plans() {
        let mut value = plan();
        value
            .protected
            .push(Selector::Interface("lan\" accept".into()));
        assert!(value.compile().is_err());
        value = plan();
        value.strict_marks.push(0);
        assert!(value.compile().is_err());
        value = plan();
        value.endpoints[0].mark = 1;
        assert!(value.compile().is_err());
        value = plan();
        value.endpoints[0].address = "0.0.0.0:1080".parse().unwrap();
        assert!(value.compile().is_err());
        value = plan();
        value.protected = vec![value.protected[0].clone(); MAX_SELECTORS + 1];
        assert!(value.compile().is_err());
    }

    #[test]
    fn normalizes_prefixes_and_rejects_invalid_widths() {
        assert_eq!(
            Prefix::parse("192.0.2.255/24").unwrap().address,
            "192.0.2.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            Prefix::parse("2001:db8::1/0").unwrap().address,
            "::".parse::<IpAddr>().unwrap()
        );
        assert!(Prefix::parse("192.0.2.1/33").is_err());
        assert!(Prefix::parse("2001:db8::1/129").is_err());
    }
}
