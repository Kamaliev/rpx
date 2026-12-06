use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct RuleReferences {
    pub geoip: HashSet<String>,
    pub geosite: HashSet<String>,
    pub rule_sets: HashSet<String>,
}

impl RuleReferences {
    pub fn parse(text: &str) -> Self {
        let mut refs = Self::default();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let mut parts = line.split(',').map(str::trim);
            let Some(kind) = parts.next() else { continue };
            let Some(value) = parts.next() else { continue };
            let target = match kind.to_ascii_uppercase().as_str() {
                "GEOIP" => &mut refs.geoip,
                "GEOSITE" => &mut refs.geosite,
                "RULE-SET" => &mut refs.rule_sets,
                "ASN" => {
                    let upper = value.to_ascii_uppercase();
                    let value = upper.strip_prefix("AS").unwrap_or(value).to_owned();
                    refs.geoip.insert(format!("AS{value}"));
                    continue;
                }
                _ => continue,
            };
            target.insert(value.trim_start_matches('.').to_ascii_lowercase());
        }
        refs
    }
}

#[derive(Clone, Debug)]
pub enum SourceRule {
    Domain(Box<str>),
    DomainSuffix(Box<str>),
    DomainKeyword(Box<str>),
    Cidr(Box<str>),
}

#[derive(Clone, Debug, Default)]
pub struct Sources {
    pub(crate) geoip: HashMap<String, Vec<String>>,
    pub(crate) geosite: HashMap<String, Vec<SourceRule>>,
    pub(crate) rule_sets: HashMap<String, Vec<SourceRule>>,
    pub retained_entries: usize,
}

impl Sources {
    pub fn load(
        geoip_path: Option<&Path>,
        geosite_path: Option<&Path>,
        providers: &[(String, String, String, std::path::PathBuf)],
        refs: &RuleReferences,
    ) -> Result<Self, String> {
        let mut sources = Self::default();
        if let Some(path) = geoip_path.filter(|_| !refs.geoip.is_empty()) {
            let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            sources.geoip =
                load_geoip(&bytes, &refs.geoip).map_err(|e| format!("{}: {e}", path.display()))?;
            for wanted in &refs.geoip {
                if !sources.geoip.contains_key(wanted) {
                    return Err(format!(
                        "{}: GeoIP category {wanted:?} not found",
                        path.display()
                    ));
                }
            }
        }
        if let Some(path) = geosite_path.filter(|_| !refs.geosite.is_empty()) {
            let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            sources.geosite = load_geosite(&bytes, &refs.geosite)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            for wanted in &refs.geosite {
                if !sources.geosite.contains_key(wanted) {
                    return Err(format!(
                        "{}: GeoSite category {wanted:?} not found",
                        path.display()
                    ));
                }
            }
        }
        for (name, behavior, format, path) in providers {
            let key = name.to_ascii_lowercase();
            if !refs.rule_sets.contains(&key) {
                continue;
            }
            let text = fs::read_to_string(path)
                .map_err(|e| format!("provider {name} {}: {e}", path.display()))?;
            sources.rule_sets.insert(
                key,
                parse_provider(&text, behavior, format)
                    .map_err(|e| format!("provider {name} {}: {e}", path.display()))?,
            );
        }
        for name in &refs.rule_sets {
            if !sources.rule_sets.contains_key(name) {
                return Err(format!("rule-set provider {name:?} is not configured"));
            }
        }
        sources.retained_entries = sources.geoip.values().map(Vec::len).sum::<usize>()
            + sources.geosite.values().map(Vec::len).sum::<usize>()
            + sources.rule_sets.values().map(Vec::len).sum::<usize>();
        Ok(sources)
    }
}

fn parse_provider(text: &str, behavior: &str, format: &str) -> Result<Vec<SourceRule>, String> {
    let behavior = behavior.to_ascii_lowercase();
    let format = format.to_ascii_lowercase();
    if !matches!(format.as_str(), "text" | "yaml") {
        return Err(format!("unsupported provider format {format:?}"));
    }
    let mut payload = false;
    let mut rules = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if format == "yaml" {
            if line == "payload:" {
                payload = true;
                continue;
            }
            if !payload {
                continue;
            }
        }
        let value = if let Some(item) = line.strip_prefix("- ") {
            unquote(item.trim())
        } else if format == "text" {
            line.split('#').next().unwrap_or("").trim()
        } else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        match behavior.as_str() {
            "domain" => rules.push(parse_domain_value(value)?),
            "ipcidr" => rules.push(SourceRule::Cidr(value.into())),
            "classical" => {
                let parts: Vec<_> = value.split(',').map(str::trim).collect();
                let rule = match (
                    parts.first().map(|s| s.to_ascii_uppercase()),
                    parts.as_slice(),
                ) {
                    (Some(kind), [_, value]) if kind == "DOMAIN" => SourceRule::Domain(
                        value.trim_start_matches('.').to_ascii_lowercase().into(),
                    ),
                    (Some(kind), [_, value]) if kind == "DOMAIN-SUFFIX" => {
                        SourceRule::DomainSuffix(
                            value.trim_start_matches('.').to_ascii_lowercase().into(),
                        )
                    }
                    (Some(kind), [_, value]) if kind == "DOMAIN-KEYWORD" => {
                        SourceRule::DomainKeyword(value.to_ascii_lowercase().into())
                    }
                    (Some(kind), [_, value]) if kind == "IP-CIDR" || kind == "IP-CIDR6" => {
                        SourceRule::Cidr((*value).into())
                    }
                    _ => return Err(format!("unsupported classical provider entry {value:?}")),
                };
                rules.push(rule);
            }
            _ => return Err(format!("unsupported provider behavior {behavior:?}")),
        }
    }
    Ok(rules)
}

fn unquote(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn parse_domain_value(value: &str) -> Result<SourceRule, String> {
    let lower = value.to_ascii_lowercase();
    if let Some(value) = lower.strip_prefix("+.") {
        Ok(SourceRule::DomainSuffix(value.into()))
    } else if let Some(value) = lower.strip_prefix('.') {
        Ok(SourceRule::DomainSuffix(value.into()))
    } else if let Some(value) = lower.strip_prefix("keyword:") {
        Ok(SourceRule::DomainKeyword(value.into()))
    } else if lower.contains('/') {
        Err(format!("regex domain providers are unsupported: {value:?}"))
    } else {
        Ok(SourceRule::Domain(lower.into()))
    }
}

fn load_geoip(
    data: &[u8],
    wanted: &HashSet<String>,
) -> Result<HashMap<String, Vec<String>>, String> {
    let mut result = HashMap::new();
    for field in fields(data)? {
        if field.number != 1 || field.wire != 2 {
            continue;
        }
        let entry = fields(field.data)?;
        let code = first_string(&entry, 1)?.to_ascii_uppercase();
        let code = code.strip_prefix('.').unwrap_or(&code);
        if !wanted
            .iter()
            .any(|wanted| wanted.eq_ignore_ascii_case(code))
        {
            continue;
        }
        let mut cidrs = Vec::new();
        for field in entry
            .iter()
            .filter(|field| field.number == 2 && field.wire == 2)
        {
            let cidr = fields(field.data)?;
            let ip = first_bytes(&cidr, 1)?;
            let prefix = first_varint(&cidr, 2)?;
            let address = match ip {
                [a, b, c, d] => std::net::Ipv4Addr::new(*a, *b, *c, *d).to_string(),
                bytes if bytes.len() == 16 => std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(bytes).map_err(|_| "invalid IPv6 CIDR")?,
                )
                .to_string(),
                _ => return Err("invalid GeoIP address length".into()),
            };
            cidrs.push(format!("{address}/{prefix}"));
        }
        result.insert(code.to_ascii_lowercase(), cidrs);
    }
    Ok(result)
}

fn load_geosite(
    data: &[u8],
    wanted: &HashSet<String>,
) -> Result<HashMap<String, Vec<SourceRule>>, String> {
    let mut result = HashMap::new();
    for field in fields(data)? {
        if field.number != 1 || field.wire != 2 {
            continue;
        }
        let entry = fields(field.data)?;
        let code = first_string(&entry, 1)?.to_ascii_lowercase();
        if !wanted.contains(&code) {
            continue;
        }
        let mut domains = Vec::new();
        for field in entry
            .iter()
            .filter(|field| field.number == 2 && field.wire == 2)
        {
            let domain = fields(field.data)?;
            let kind = first_varint(&domain, 1).unwrap_or(0);
            let value = first_string(&domain, 2)?.to_ascii_lowercase();
            let rule = match kind {
                0 => SourceRule::DomainKeyword(value.into()),
                2 => SourceRule::DomainSuffix(value.into()),
                3 => SourceRule::Domain(value.into()),
                1 | 4 => {
                    return Err(format!(
                        "unsupported regex/full-match domain in GeoSite {code}"
                    ));
                }
                _ => return Err(format!("unknown domain type {kind} in GeoSite {code}")),
            };
            domains.push(rule);
        }
        result.insert(code, domains);
    }
    Ok(result)
}

#[derive(Clone, Copy)]
struct Field<'a> {
    number: u64,
    wire: u64,
    data: &'a [u8],
}

fn fields(mut data: &[u8]) -> Result<Vec<Field<'_>>, String> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (key, rest) = varint(data)?;
        data = rest;
        let (number, wire) = (key >> 3, key & 7);
        if number == 0 {
            return Err("zero protobuf field".into());
        }
        let (value, rest) = match wire {
            0 => {
                let (_, rest) = varint(data)?;
                (&data[..data.len() - rest.len()], rest)
            }
            1 => take(data, 8)?,
            2 => {
                let (len, rest) = varint(data)?;
                take(rest, len as usize)?
            }
            5 => take(data, 4)?,
            _ => return Err(format!("unsupported protobuf wire type {wire}")),
        };
        out.push(Field {
            number,
            wire,
            data: value,
        });
        data = rest;
    }
    Ok(out)
}

fn varint(mut data: &[u8]) -> Result<(u64, &[u8]), String> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let (byte, rest) = take(data, 1)?;
        data = rest;
        value |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            return Ok((value, data));
        }
    }
    Err("invalid protobuf varint".into())
}

fn take(data: &[u8], len: usize) -> Result<(&[u8], &[u8]), String> {
    data.get(..len)
        .map(|head| (head, &data[len..]))
        .ok_or_else(|| "truncated protobuf".into())
}

fn first_string(fields: &[Field<'_>], number: u64) -> Result<String, String> {
    std::str::from_utf8(first_bytes(fields, number)?)
        .map(str::to_owned)
        .map_err(|_| "invalid protobuf UTF-8".into())
}

fn first_bytes<'a>(fields: &'a [Field<'a>], number: u64) -> Result<&'a [u8], String> {
    fields
        .iter()
        .find(|field| field.number == number && field.wire == 2)
        .map(|field| field.data)
        .ok_or_else(|| format!("missing protobuf field {number}"))
}

fn first_varint(fields: &[Field<'_>], number: u64) -> Result<u64, String> {
    let data = fields
        .iter()
        .find(|field| field.number == number && field.wire == 0)
        .ok_or_else(|| format!("missing protobuf field {number}"))?
        .data;
    varint(data).map(|(value, _)| value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            out.push(byte | if value != 0 { 0x80 } else { 0 });
            if value == 0 {
                return out;
            }
        }
    }

    fn bytes_field(number: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![(number << 3) | 2];
        out.extend(varint(value.len() as u64));
        out.extend(value);
        out
    }

    fn int_field(number: u8, value: u64) -> Vec<u8> {
        let mut out = vec![number << 3];
        out.extend(varint(value));
        out
    }

    #[test]
    fn loads_only_wanted_v2fly_geoip_categories() {
        let cidr = [bytes_field(1, &[203, 0, 113, 0]), int_field(2, 24)].concat();
        let us = [bytes_field(1, b"US"), bytes_field(2, &cidr)].concat();
        let cn = [bytes_field(1, b"CN"), bytes_field(2, &cidr)].concat();
        let list = [bytes_field(1, &us), bytes_field(1, &cn)].concat();
        let wanted = HashSet::from(["us".to_string()]);
        let loaded = load_geoip(&list, &wanted).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded["us"], ["203.0.113.0/24"]);
    }

    #[test]
    fn loads_only_wanted_v2fly_geosite_categories() {
        let domain = [int_field(1, 2), bytes_field(2, b"Example.COM")].concat();
        let category = [bytes_field(1, b"Ads"), bytes_field(2, &domain)].concat();
        let other = [bytes_field(1, b"Other"), bytes_field(2, &domain)].concat();
        let list = [bytes_field(1, &category), bytes_field(1, &other)].concat();
        let wanted = HashSet::from(["ads".to_string()]);
        let loaded = load_geosite(&list, &wanted).unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(matches!(
            &loaded["ads"][0],
            SourceRule::DomainSuffix(value) if &**value == "example.com"
        ));
    }

    #[test]
    fn parses_clash_text_and_yaml_providers() {
        let text = "domain.example\n+.suffix.example\nkeyword:video\n";
        assert_eq!(parse_provider(text, "domain", "text").unwrap().len(), 3);
        let yaml = "payload:\n  - '.one.example'\n  - '+.two.example'\n";
        assert_eq!(parse_provider(yaml, "domain", "yaml").unwrap().len(), 2);
        let classical = "DOMAIN,one.test\nDOMAIN-SUFFIX,two.test\nIP-CIDR,10.0.0.0/8\n";
        assert_eq!(
            parse_provider(classical, "classical", "text")
                .unwrap()
                .len(),
            3
        );
    }
}
