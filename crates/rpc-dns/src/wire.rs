//! Minimal DNS wire handling: first question parsing and synthetic replies.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;

#[derive(Debug, PartialEq, Eq)]
pub struct Question {
    /// Lowercased, no trailing dot.
    pub name: String,
    pub qtype: u16,
    /// Offset just past the question section.
    pub end: usize,
}

/// Parses a standard query with exactly one question. Returns `None` for anything else
/// (responses, other opcodes, compressed or malformed names).
pub fn parse_query(p: &[u8]) -> Option<Question> {
    if p.len() < 17 {
        return None;
    }
    let flags = p[2];
    if flags & !1 != 0 || p[3] & !0x30 != 0 || p[6..10] != [0; 4] {
        return None;
    }
    if u16::from_be_bytes([p[4], p[5]]) != 1 {
        return None;
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = p.get(i + 1..i + 1 + l)?;
        if label.iter().any(|b| !b.is_ascii_graphic() || *b == b'.') {
            return None;
        }
        name.extend(label.iter().map(|b| b.to_ascii_lowercase() as char));
        i += 1 + l;
        if name.len() > 253 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]);
    let qclass = u16::from_be_bytes([*p.get(i + 2)?, *p.get(i + 3)?]);
    if qclass != 1 || qtype == 0 {
        return None;
    }
    Some(Question {
        name,
        qtype,
        end: i + 4,
    })
}

/// NOERROR reply echoing the question; carries one A record when `ip` is given, otherwise it is empty.
pub fn synthetic_reply(req: &[u8], q: &Question, ip: Option<Ipv4Addr>, ttl: u32) -> Vec<u8> {
    let mut r = req[..q.end].to_vec();
    r[2] = 0x80 | (req[2] & 0x01); // QR, opcode 0, RD echoed
    r[3] = 0x80; // RA, NOERROR
    r[6..12].copy_from_slice(&[0, ip.is_some() as u8, 0, 0, 0, 0]);
    if let Some(ip) = ip {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4]);
        r.extend_from_slice(&ip.octets());
    }
    r
}

pub fn servfail(req: &[u8], q: &Question) -> Vec<u8> {
    error_reply(req, q, 2)
}

pub(crate) fn error_reply(req: &[u8], q: &Question, code: u8) -> Vec<u8> {
    let mut r = req[..q.end].to_vec();
    r[2] = 0x80 | (req[2] & 0x01);
    r[3] = 0x80 | code;
    r[6..12].copy_from_slice(&[0; 6]);
    r
}

pub(crate) fn truncated(
    req: &[u8],
    q: &Question,
    response: &[u8],
    request_edns: Option<Edns>,
) -> Vec<u8> {
    let mut r = req[..q.end].to_vec();
    r[2] = response[2] | 2;
    r[3] = response[3] & !0x20; // AD covers data omitted from this response.
    r[6..12].fill(0);
    if request_edns.is_some() {
        let mut records = Records::new(response, q.end);
        let mut extended_code = 0;
        while let Some(Some(record)) = records.next() {
            if record.section == 2 && record.kind == 41 {
                extended_code = response[record.ttl];
                break;
            }
        }
        append_edns(&mut r, request_edns, extended_code);
    }
    r
}

pub(crate) fn response_matches(req: &[u8], q: &Question, r: &[u8]) -> bool {
    r.len() >= 12
        && r[..2] == req[..2]
        && r[2] & 0xf8 == 0x80
        && r[4..6] == [0, 1]
        && r.get(12..q.end - 4)
            .is_some_and(|s| s.eq_ignore_ascii_case(&req[12..q.end - 4]))
        && r.get(q.end - 4..q.end) == Some(&req[q.end - 4..q.end])
}

fn word(p: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes(p.get(i..i + 2)?.try_into().ok()?) as usize)
}

fn name_end(p: &[u8], i: usize) -> Option<usize> {
    walk_name(p, i, |_| {})
}

fn walk_name(p: &[u8], mut i: usize, mut label: impl FnMut(&[u8])) -> Option<usize> {
    let mut encoded_end = None;
    let mut ceiling = p.len();
    let mut expanded = 0;
    let mut pointers = 0;
    loop {
        if i >= ceiling {
            return None;
        }
        let len = *p.get(i)? as usize;
        match len {
            0 => return Some(encoded_end.unwrap_or(i + 1)),
            1..=63 => {
                expanded += len + 1;
                let end = i + len + 1;
                if expanded >= 255 || end >= ceiling {
                    return None;
                }
                label(p.get(i + 1..end)?);
                i = end;
            }
            192..=255 => {
                pointers += 1;
                let offset = word(p, i)? & 0x3fff;
                if pointers > 128 || offset < 12 || offset >= i || i + 2 > ceiling {
                    return None;
                }
                encoded_end.get_or_insert(i + 2);
                ceiling = i;
                i = offset;
            }
            _ => return None,
        }
    }
}

struct Records<'a> {
    packet: &'a [u8],
    offset: usize,
    counts: [usize; 3],
}

struct Record {
    section: usize,
    owner: usize,
    kind: usize,
    class: usize,
    ttl: usize,
    data: usize,
    end: usize,
}

impl<'a> Records<'a> {
    fn new(packet: &'a [u8], offset: usize) -> Self {
        Self {
            packet,
            offset,
            counts: [
                word(packet, 6).unwrap(),
                word(packet, 8).unwrap(),
                word(packet, 10).unwrap(),
            ],
        }
    }

    fn next(&mut self) -> Option<Option<Record>> {
        let Some(section) = self.counts.iter().position(|&n| n != 0) else {
            return (self.offset == self.packet.len()).then_some(None);
        };
        let owner = self.offset;
        let start = name_end(self.packet, owner)?;
        let kind = word(self.packet, start)?;
        let class = word(self.packet, start + 2)?;
        let end = start + 10 + word(self.packet, start + 8)?;
        if end > self.packet.len() {
            return None;
        }
        self.offset = end;
        self.counts[section] -= 1;
        Some(Some(Record {
            section,
            owner,
            kind,
            class,
            ttl: start + 4,
            data: start + 10,
            end,
        }))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Edns {
    pub udp_size: usize,
    pub version: u8,
    pub dnssec_ok: bool,
    pub has_options: bool,
}

fn edns(packet: &[u8], record: &Record) -> Option<Edns> {
    if record.section != 2 || packet[record.owner] != 0 {
        return None;
    }
    let mut offset = record.data;
    while offset < record.end {
        if record.end - offset < 4 {
            return None;
        }
        offset += 4 + word(packet, offset + 2)?;
        if offset > record.end {
            return None;
        }
    }
    Some(Edns {
        udp_size: record.class.clamp(512, 1232),
        version: packet[record.ttl + 1],
        dnssec_ok: packet[record.ttl + 2] & 0x80 != 0,
        has_options: record.data != record.end,
    })
}

pub(crate) fn query_edns(p: &[u8], q: &Question) -> Option<Option<Edns>> {
    let mut records = Records::new(p, q.end);
    let mut result = None;
    while let Some(record) = records.next()? {
        if record.kind != 41 || result.is_some() || p[record.ttl] != 0 {
            return None;
        }
        result = Some(edns(p, &record)?);
    }
    Some(result)
}

pub(crate) fn append_edns(reply: &mut Vec<u8>, request: Option<Edns>, extended_code: u8) {
    if let Some(request) = request {
        reply[10..12].copy_from_slice(&[0, 1]);
        reply.extend_from_slice(&[0, 0, 41]);
        reply.extend_from_slice(&(request.udp_size as u16).to_be_bytes());
        reply.extend_from_slice(&[
            extended_code,
            0,
            if request.dnssec_ok { 0x80 } else { 0 },
            0,
            0,
            0,
        ]);
    }
}

pub(crate) fn complete_response(packet: &[u8], q: &Question, with_edns: bool) -> bool {
    let mut records = Records::new(packet, q.end);
    let mut has_opt = false;
    loop {
        match records.next() {
            Some(None) => return true,
            Some(Some(record)) if record.kind == 41 => {
                if !with_edns || has_opt || edns(packet, &record).is_none() {
                    return false;
                }
                has_opt = true;
            }
            Some(Some(record)) => {
                let len = record.end - record.data;
                let valid = match (record.class, record.kind) {
                    (1, 1) => len == 4,
                    (1, 28) => len == 16,
                    (_, 2 | 5 | 12 | 39) => name_end(packet, record.data) == Some(record.end),
                    (_, 6) => name_end(packet, record.data)
                        .and_then(|offset| name_end(packet, offset))
                        .is_some_and(|offset| offset + 20 == record.end),
                    _ => true,
                };
                if !valid {
                    return false;
                }
            }
            None => return false,
        }
    }
}

/// Computes usable lifetime and the clamped record TTLs. OPT's overloaded TTL is untouched.
pub(crate) fn cache_ttls(packet: &[u8], q: &Question) -> Option<(u32, Vec<(usize, u32)>)> {
    let code = packet[3] & 0x0f;
    if !matches!(code, 0 | 3) || packet[2] & 2 != 0 {
        return None;
    }
    let mut has_answer = false;
    let mut records = Records::new(packet, q.end);
    let mut ttls = Vec::new();
    let mut soa = false;
    while let Some(record) = records.next()? {
        if record.kind == 41 {
            // Extended response codes and EDNS options are transaction-specific.
            if packet[record.ttl..record.ttl + 2] != [0, 0] || record.end != record.data {
                return None;
            }
            continue;
        }
        // Do not rewrite signed messages or cache DNSSEC records with altered lifetimes.
        if matches!(record.kind, 24 | 46 | 250) {
            return None;
        }
        let upstream = u32::from_be_bytes(packet[record.ttl..record.ttl + 4].try_into().ok()?);
        let upstream = if upstream > i32::MAX as u32 {
            0
        } else {
            upstream
        };
        if record.section == 0
            && record.class == 1
            && (record.kind == q.qtype as usize || q.qtype == 255)
        {
            has_answer = true;
        }
        let ttl = if (code == 3 || !has_answer)
            && record.section == 1
            && record.kind == 6
            && record.class == 1
        {
            let names = name_end(packet, name_end(packet, record.data)?)?;
            if names + 20 != record.end {
                return None;
            }
            soa = true;
            let minimum = u32::from_be_bytes(packet[record.end - 4..record.end].try_into().ok()?);
            upstream.min(minimum).min(300)
        } else {
            upstream.min(3600)
        };
        ttls.push((record.ttl, ttl));
    }
    if (code == 3 || !has_answer) && !soa {
        return None;
    }
    Some((ttls.iter().map(|&(_, ttl)| ttl).min()?, ttls))
}

pub(crate) fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut p = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for l in name.split('.') {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&[0, 1]);
    p
}

pub(crate) fn bootstrap_ips(packet: &[u8], q: &Question) -> Option<(Vec<std::net::IpAddr>, u32)> {
    if packet[3] & 15 != 0 {
        return None;
    }
    let name = |offset| {
        let mut bytes = Vec::new();
        walk_name(packet, offset, |label| {
            bytes.push(label.len() as u8);
            bytes.extend(label.iter().map(u8::to_ascii_lowercase));
        })?;
        Some(bytes)
    };
    let mut owner = name(12)?;
    let mut ttl = 300;
    for _ in 0..=8 {
        let mut records = Records::new(packet, q.end);
        let mut alias = None;
        let mut ips = Vec::new();
        while let Some(record) = records.next()? {
            if record.section != 0 {
                break;
            }
            if record.class != 1
                || !matches!(record.kind, 1 | 5 | 28)
                || name(record.owner)? != owner
            {
                continue;
            }
            let data = &packet[record.data..record.end];
            let upstream_ttl =
                u32::from_be_bytes(packet[record.ttl..record.ttl + 4].try_into().ok()?);
            let ip = match record.kind {
                1 if q.qtype == 1 => std::net::IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
                28 if q.qtype == 28 => std::net::IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
                5 => {
                    if alias.replace(name(record.data)?).is_some() {
                        return None;
                    }
                    ttl = ttl.min(if upstream_ttl <= i32::MAX as u32 {
                        upstream_ttl
                    } else {
                        0
                    });
                    continue;
                }
                _ => continue,
            };
            ttl = ttl.min(if upstream_ttl <= i32::MAX as u32 {
                upstream_ttl
            } else {
                0
            });
            if ips.len() < 8 && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        match (alias, ips.is_empty()) {
            (None, false) => return Some((ips, ttl)),
            (Some(target), true) => owner = target,
            _ => return None,
        };
    }
    None
}

pub(crate) fn apply_http_age(packet: &mut [u8], q: &Question, age: u32) -> Option<()> {
    if age == 0 {
        return Some(());
    }
    let mut records = Records::new(packet, q.end);
    let mut ttls = Vec::new();
    let mut has_answer = false;
    while let Some(record) = records.next()? {
        if record.kind == 41 {
            continue;
        }
        if matches!(record.kind, 24 | 250) {
            return None;
        }
        has_answer |= record.section == 0
            && record.class == 1
            && (record.kind == q.qtype as usize || q.qtype == 255);
        let mut ttl = u32::from_be_bytes(packet[record.ttl..record.ttl + 4].try_into().ok()?);
        if ttl > i32::MAX as u32 {
            ttl = 0;
        }
        if record.section == 1
            && record.kind == 6
            && record.class == 1
            && (!has_answer || packet[3] & 15 == 3)
        {
            let minimum = u32::from_be_bytes(packet[record.end - 4..record.end].try_into().ok()?);
            ttl = ttl.min(minimum);
        }
        ttls.push((record.ttl, ttl.saturating_sub(age)));
    }
    for (offset, ttl) in ttls {
        packet[offset..offset + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_lowercases() {
        let p = build_query(7, "WWW.Example.ORG", TYPE_A);
        let q = parse_query(&p).unwrap();
        assert_eq!(
            q,
            Question {
                name: "www.example.org".into(),
                qtype: 1,
                end: p.len()
            }
        );
    }

    #[test]
    fn rejects_responses_compression_and_truncation() {
        let mut p = build_query(1, "a.b", 1);
        p[2] |= 0x80;
        assert!(parse_query(&p).is_none());
        let mut p = build_query(1, "a.b", 1);
        p[12] = 0xC0; // compression pointer in the question
        assert!(parse_query(&p).is_none());
        let p = build_query(1, "a.b", 1);
        assert!(parse_query(&p[..p.len() - 3]).is_none());
    }

    #[test]
    fn synthetic_a_reply_layout() {
        let p = build_query(0x1234, "x.example.org", TYPE_A);
        let q = parse_query(&p).unwrap();
        let r = synthetic_reply(&p, &q, Some(Ipv4Addr::new(198, 18, 0, 9)), 1);
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        assert_eq!(&r[r.len() - 4..], &[198, 18, 0, 9]);
        let empty = synthetic_reply(&p, &q, None, 1);
        assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);
        assert_eq!(empty.len(), q.end);
    }
}
