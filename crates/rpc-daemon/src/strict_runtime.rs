use crate::{config::Config, policy::Document};
use rpc_net::serve::Outbounds;
use rpc_platform::strict::{KernelGuardPlan, PinnedEndpoint, Selector};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn plan(config: &Config, document: &Document) -> Result<KernelGuardPlan, String> {
    let interface = config.strict_interface.as_ref().ok_or(
        "strict policies require strict-interface to protect all unknown and IPv6 device traffic",
    )?;
    let plan = KernelGuardPlan {
        protected: vec![Selector::Interface(interface.clone())],
        local: config
            .strict_local
            .iter()
            .map(|(interface, prefix)| {
                Ok(rpc_platform::strict::LocalDestination {
                    interface: interface.clone(),
                    prefix: rpc_platform::strict::Prefix::parse(prefix)?,
                })
            })
            .collect::<Result<_, String>>()?,
        strict_marks: document
            .guards
            .iter()
            .flat_map(|guard| [guard.mark, rpc_platform::strict::control_mark(guard.mark)])
            .collect(),
        endpoints: document
            .guards
            .iter()
            .flat_map(|guard| {
                [
                    PinnedEndpoint {
                        mark: guard.mark,
                        address: guard.endpoint,
                        verification_required: true,
                    },
                    PinnedEndpoint {
                        mark: rpc_platform::strict::control_mark(guard.mark),
                        address: guard.endpoint,
                        verification_required: false,
                    },
                ]
            })
            .collect(),
        input_ports: [
            &config.dns,
            &config.socks,
            &config.http,
            &config.tproxy,
            &config.tproxy_udp,
        ]
        .into_iter()
        .flatten()
        .map(|value| {
            value
                .parse::<std::net::SocketAddr>()
                .map(|address| address.port())
                .map_err(|_| "strict listeners must have numeric bind addresses".to_owned())
        })
        .collect::<Result<_, _>>()?,
        transparent_input: config.tproxy.is_some() || config.tproxy_udp.is_some(),
    };
    plan.compile()?;
    Ok(plan)
}

pub fn prepare(
    config: &Config,
    outbounds: &mut Outbounds,
    document: Option<&Document>,
) -> Result<(), String> {
    let Some(document) = document else {
        if config.policies.is_some() {
            return Err("compiled strict policy document is unavailable".into());
        }
        return Ok(());
    };
    if document.guards.iter().any(|guard| {
        guard.mark == outbounds.routing_mark
            || rpc_platform::strict::control_mark(guard.mark) == outbounds.routing_mark
    }) {
        return Err("routing-mark collides with reserved strict data/control marks".into());
    }
    if !document.guards.is_empty() && config.strict_dns_server.is_none() {
        return Err(
            "strict policies require strict-dns-server; no DNS fallback is permitted".into(),
        );
    }
    if document.guards.is_empty() {
        if document
            .rules
            .iter()
            .any(|rule| matches!(rule.action, rpc_route::Action::Strict(_)))
        {
            return Err("strict actions require mandatory egress_policies".into());
        }
        return Ok(());
    }
    let guard = Arc::new(rpc_net::egress::EgressGuards::compile(&document.guards)?);
    let kernel = plan(config, document)?;
    let script = kernel.compile()?;
    validate_boot_guard(&script).map_err(|error| format!("strict UNSUPPORTED: {error}"))?;
    kernel
        .install_controlled_linux()
        .map_err(|error| format!("strict FIREWALL ERROR: {error}"))?;
    guard.firewall_state(true, true);
    outbounds.egress = guard;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn unsupported_router_platform(openwrt: bool, ndm_proc: bool, kernel_release: &str) -> bool {
    openwrt || ndm_proc || kernel_release.to_ascii_lowercase().contains("-ndm")
}

fn validate_boot_guard(script: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
        if unsupported_router_platform(
            std::path::Path::new("/etc/openwrt_release").exists(),
            std::path::Path::new("/proc/ndm").exists(),
            &release,
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "router boot/hardware-offload integration is not certified; strict activation refused",
            ));
        }

        let path = "/etc/rpx/strict-guard.nft";
        let metadata = std::fs::metadata(path)?;
        if metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || std::fs::read_to_string(path)? != script
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "root-owned boot guard must exactly match the policy kernel plan",
            ));
        }
        let output = std::process::Command::new("systemctl")
            .args(["is-enabled", "rpx-strict-guard.service"])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "persistent pre-network rpx-strict-guard.service is not enabled",
            ));
        }
        let unit = std::fs::read_to_string("/etc/systemd/system/rpx-strict-guard.service")?;
        if unit != include_str!("../../../dist/systemd/rpx-strict-guard.service") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unrecognized strict boot unit",
            ));
        }
        let networkd = std::process::Command::new("systemctl")
            .args(["is-enabled", "systemd-networkd.service"])
            .output()?;
        if !networkd.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "strict boot activation currently requires systemd-networkd",
            ));
        }
        for property in ["Requires", "After"] {
            let effective = std::process::Command::new("systemctl")
                .args([
                    "show",
                    "systemd-networkd.service",
                    "--value",
                    "--property",
                    property,
                ])
                .output()?;
            if !effective.status.success()
                || !String::from_utf8_lossy(&effective.stdout)
                    .split_whitespace()
                    .any(|dependency| dependency == "rpx-strict-guard.service")
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "networkd must require and start after the strict guard; ordering alone does not fail closed",
                ));
            }
        }
        let competing = std::process::Command::new("systemctl")
            .args(["is-enabled", "NetworkManager.service", "networking.service"])
            .output()?;
        if competing.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unverified parallel network managers prevent strict boot activation",
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = script;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "strict routing requires supported Linux boot and firewall integration",
        ))
    }
}

pub fn validate_reload(outbounds: &Outbounds, document: Option<&Document>) -> Result<(), String> {
    let next = document.map_or(&[][..], |document| document.guards.as_slice());
    let snapshot = outbounds.snapshot();
    if next.len() != snapshot.egress.specs().count()
        || next
            .iter()
            .any(|next| !snapshot.egress.specs().any(|current| current == next))
    {
        return Err("changes to locked-node constraints require protected restart; active firewall is retained".into());
    }
    Ok(())
}

pub fn start_monitor(
    config: Config,
    outbounds: Outbounds,
    document: Option<Document>,
) -> Result<(), String> {
    if outbounds.egress.is_empty() {
        return Ok(());
    }
    let document = document.ok_or("compiled strict policy document is unavailable")?;
    let dns: std::net::SocketAddr = config
        .strict_dns_server
        .as_deref()
        .ok_or("strict-dns-server requires numeric IP:PORT")?
        .parse()
        .map_err(|_| "invalid strict DNS server")?;
    let reaper = outbounds.clone();
    std::thread::Builder::new()
        .name("egress-reaper".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut was_active = std::collections::HashMap::new();
            loop {
                let snapshot = reaper.snapshot();
                for spec in snapshot.egress.specs() {
                    let active = snapshot
                        .egress
                        .status(&spec.node, &snapshot, Instant::now())
                        == rpc_net::egress::GuardStatus::Active;
                    if was_active.insert(spec.node.clone(), active) == Some(true) && !active {
                        rpc_net::stats::close_all();
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
        .map_err(|error| error.to_string())?;
    std::thread::Builder::new()
        .name("egress-monitor".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let mut next = vec![Instant::now(); document.probes.len()];
            let mut failures = vec![0u32; document.probes.len()];
            let mut states = vec![false; document.probes.len()];
            loop {
                for (index, (node, address, path)) in document.probes.iter().enumerate() {
                    let snapshot = outbounds.snapshot();
                    let active = snapshot.egress.status(node, &snapshot, Instant::now())
                        == rpc_net::egress::GuardStatus::Active;
                    if states[index] && !active {
                        rpc_net::stats::close_all();
                    }
                    states[index] = active;
                    if Instant::now() < next[index] {
                        continue;
                    }
                    let observed =
                        rpc_net::egress_probe::verify_public_ip(&snapshot, node, *address, path)
                            .ok();
                    // DNS readiness is measured through the same pinned transport, never via DIRECT.
                    let query = [
                        0x52, 0x50, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p',
                        b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
                    ];
                    let dns_ok = observed.is_some()
                        && rpc_net::egress_probe::probe_dns(&snapshot, node, dns, &query)
                            .is_ok_and(|reply| {
                                reply.len() >= 12
                                    && reply[..2] == query[..2]
                                    && reply[2] & 0x80 != 0
                                    && reply[3] & 0xf == 0
                            });
                    let expected = observed
                        .is_some_and(|ip| document.guards[index].expected_ips.contains(&ip))
                        && dns_ok;
                    let lease = expected.then_some(document.guards[index].ttl);
                    let kernel_ready = rpc_platform::strict::set_mark_verification(
                        document.guards[index].mark,
                        lease,
                    )
                    .is_ok();
                    if !kernel_ready {
                        snapshot.egress.firewall_state(false, true);
                    } else {
                        snapshot.egress.firewall_state(true, true);
                    }
                    snapshot
                        .egress
                        .record_verification(node, observed, dns_ok && kernel_ready);
                    let active = snapshot.egress.status(node, &snapshot, Instant::now())
                        == rpc_net::egress::GuardStatus::Active;
                    if !active {
                        rpc_net::stats::close_all();
                    }
                    states[index] = active;
                    failures[index] = if active {
                        0
                    } else {
                        failures[index].saturating_add(1).min(6)
                    };
                    let ttl = document.guards[index].ttl.as_secs();
                    let wait = if active {
                        (ttl / 3).clamp(1, 300)
                    } else {
                        (1u64 << failures[index]).min(ttl / 2).max(1)
                    };
                    next[index] = Instant::now() + Duration::from_secs(wait);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
        .map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::unsupported_router_platform;

    #[test]
    fn refuses_keenetic_kernel_without_proc_ndm_and_openwrt() {
        assert!(unsupported_router_platform(false, false, "4.9-ndm-5\n"));
        assert!(unsupported_router_platform(false, true, "4.9"));
        assert!(unsupported_router_platform(true, false, "6.6"));
        assert!(!unsupported_router_platform(false, false, "6.6.1"));
    }
}
