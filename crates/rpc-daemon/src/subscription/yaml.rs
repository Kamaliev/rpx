use super::*;

pub(super) fn nodes(group: &str, text: &str) -> Result<Vec<(String, NamedOutbound)>, String> {
    let mut options = serde_saphyr::Options::default();
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    let budget = options.budget.get_or_insert_with(Default::default);
    budget.max_depth = 32;
    budget.max_documents = 1;
    budget.max_events = 100_000;
    budget.max_nodes = 32_000;
    budget.max_aliases = 256;
    budget.max_total_scalar_bytes = 2 * LIMIT;
    let document: Value = serde_saphyr::from_str_with_options(text, options)
        .map_err(|_| "invalid YAML subscription")?;
    let list = document
        .get("proxies")
        .and_then(Value::as_array)
        .ok_or("YAML subscription requires a proxies list")?;
    if list.is_empty() || list.len() > MAX_NODES {
        return Err("YAML subscription must contain 1–256 nodes".into());
    }
    let mut seen = std::collections::HashSet::new();
    list.iter()
        .enumerate()
        .map(|(index, item)| {
            let n = index + 1;
            let name = item["name"]
                .as_str()
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(|| format!("YAML node {n} requires a name"))?;
            if !seen.insert(name) {
                return Err(format!("duplicate YAML node name at item {n}"));
            }
            let node = parse(item).map_err(|reason| format!("YAML node {n}: {reason}"))?;
            Ok((node_name(group, name, name), node))
        })
        .collect()
}

fn parse(node: &Value) -> Result<NamedOutbound, &'static str> {
    let server = required(node, "server")?;
    let server = server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server);
    let port = node["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
        .ok_or("invalid port")?;
    let authority = match server.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        Ok(std::net::IpAddr::V4(ip)) => format!("{ip}:{port}"),
        Err(_)
            if server
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')) =>
        {
            format!("{server}:{port}")
        }
        Err(_) => return Err("invalid server"),
    };
    if node
        .get("udp")
        .is_some_and(|value| value.as_bool() != Some(true))
    {
        return Err("only udp: true is supported when udp is specified");
    }

    let link = match node["type"].as_str() {
        Some("vless") => {
            check_fields(
                node,
                &[
                    "uuid",
                    "flow",
                    "network",
                    "tls",
                    "servername",
                    "client-fingerprint",
                    "reality-opts",
                    "packet-encoding",
                    "skip-cert-verify",
                    "encryption",
                ],
            )?;
            if node["tls"].as_bool() != Some(true)
                || optional(node, "network")?.is_some_and(|v| v != "tcp")
                || optional(node, "encryption")?.is_some_and(|v| v != "none")
                || optional(node, "packet-encoding")?.is_some_and(|v| v != "xudp")
                || node
                    .get("skip-cert-verify")
                    .is_some_and(|value| value.as_bool() != Some(false))
            {
                return Err("unsupported VLESS transport or TLS options");
            }
            let reality = &node["reality-opts"];
            let unknown_reality = reality.as_object().is_none_or(|fields| {
                fields
                    .keys()
                    .any(|key| !matches!(key.as_str(), "public-key" | "short-id"))
            });
            if unknown_reality {
                return Err("expected supported reality-opts");
            }
            let uuid = required(node, "uuid")?;
            if !uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                return Err("invalid uuid");
            }
            format!(
                "vless://{uuid}@{authority}?security=reality&sni={}&pbk={}&sid={}&flow={}&fp={}",
                encode(required(node, "servername")?),
                encode(required(reality, "public-key")?),
                encode(optional(reality, "short-id")?.unwrap_or("")),
                encode(required(node, "flow")?),
                encode(optional(node, "client-fingerprint")?.unwrap_or("chrome")),
            )
        }
        Some("socks5") => {
            check_fields(node, &["username", "password", "tls"])?;
            if node
                .get("tls")
                .is_some_and(|value| value.as_bool() != Some(false))
            {
                return Err("SOCKS5 over TLS is unsupported");
            }
            match (optional(node, "username")?, optional(node, "password")?) {
                (Some(user), Some(password)) => {
                    format!("socks5://{}:{}@{authority}", encode(user), encode(password))
                }
                (None, None) => format!("socks5://{authority}"),
                _ => return Err("SOCKS5 credentials require both username and password"),
            }
        }
        _ => return Err("unsupported node type"),
    };
    parse_node(&link).map_err(|_| "invalid or unsupported node parameters")
}

fn check_fields(node: &Value, extra: &[&str]) -> Result<(), &'static str> {
    let fields = node.as_object().ok_or("expected a node mapping")?;
    if fields.keys().any(|key| {
        !matches!(key.as_str(), "name" | "type" | "server" | "port" | "udp")
            && !extra.contains(&key.as_str())
    }) {
        return Err("unsupported node field");
    }
    Ok(())
}

fn required<'a>(node: &'a Value, key: &'static str) -> Result<&'a str, &'static str> {
    optional(node, key)?
        .filter(|value| !value.is_empty())
        .ok_or(key)
}

fn optional<'a>(node: &'a Value, key: &'static str) -> Result<Option<&'a str>, &'static str> {
    node.get(key)
        .map(|value| value.as_str().ok_or(key))
        .transpose()
}

fn encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").unwrap();
        }
    }
    encoded
}
