// S5: minimal DNS front for Fake-IP. std only, no deps.
//   s5 serve <listen_port> <upstream ip:port> <suffix,suffix,...>
//   s5 bench <N>          (memory/lookup cost of the fake-ip table)
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BASE: u32 = 0xC612_0000; // 198.18.0.0/16

struct Slot {
    domain: Box<str>,
}
#[derive(Default)]
struct FakeIp {
    by_name: HashMap<Box<str>, u32>,
    slots: Vec<Slot>,
}
impl FakeIp {
    fn alloc(&mut self, name: &str) -> Ipv4Addr {
        if let Some(i) = self.by_name.get(name) {
            return Ipv4Addr::from(BASE + *i + 1);
        }
        let i = self.slots.len() as u32;
        let d: Box<str> = name.into();
        self.slots.push(Slot { domain: d.clone() });
        self.by_name.insert(d, i);
        Ipv4Addr::from(BASE + i + 1)
    }
    fn lookup(&self, ip: Ipv4Addr) -> Option<&str> {
        let i = u32::from(ip).checked_sub(BASE + 1)? as usize;
        self.slots.get(i).map(|s| &*s.domain)
    }
}

// Returns (lowercased name, qtype, end offset of question) of the first question.
fn parse_q(p: &[u8]) -> Option<(String, u16, usize)> {
    if p.len() < 17 || u16::from_be_bytes([p[4], p[5]]) != 1 {
        return None;
    }
    let (mut i, mut name) = (12, String::new());
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l & 0xC0 != 0 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(p.get(i + 1..i + 1 + l)?).to_lowercase());
        i += 1 + l;
    }
    let qt = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]);
    Some((name, qt, i + 4))
}

fn reply(req: &[u8], qend: usize, ip: Option<Ipv4Addr>) -> Vec<u8> {
    let mut r = req[..qend].to_vec();
    r[2] = 0x81 | (req[2] & 0x01); // QR, RD kept
    r[3] = 0x80; // RA, NOERROR
    r[6..12].copy_from_slice(&[0, ip.is_some() as u8, 0, 0, 0, 0]);
    if let Some(ip) = ip {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]); // TTL 1s
        r.extend_from_slice(&ip.octets());
    }
    r
}

fn serve(port: &str, upstream: &str, suffixes: Vec<String>) {
    let sock = Arc::new(UdpSocket::bind(format!("0.0.0.0:{port}")).unwrap());
    let table = Arc::new(Mutex::new(FakeIp::default()));
    let up: SocketAddr = upstream.parse().unwrap();
    println!("dns on :{port} upstream {up} fake suffixes {suffixes:?}");
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        let pkt = buf[..n].to_vec();
        let (sock, table, suffixes) = (sock.clone(), table.clone(), suffixes.clone());
        std::thread::spawn(move || {
            let t = Instant::now();
            if let Some((name, qt, qend)) = parse_q(&pkt) {
                let fake = suffixes.iter().any(|s| name == *s || name.ends_with(&format!(".{s}")));
                if fake && (qt == 1 || qt == 28) {
                    let ip = (qt == 1).then(|| table.lock().unwrap().alloc(&name));
                    let _ = sock.send_to(&reply(&pkt, qend, ip), from);
                    println!("FAKE {name} qt={qt} -> {ip:?} ({}us)", t.elapsed().as_micros());
                    return;
                }
                let u = UdpSocket::bind("0.0.0.0:0").unwrap();
                u.set_read_timeout(Some(Duration::from_secs(3))).ok();
                let _ = u.send_to(&pkt, up);
                let mut b = [0u8; 4096];
                if let Ok((m, _)) = u.recv_from(&mut b) {
                    let _ = sock.send_to(&b[..m], from);
                }
                println!("PASS {name} qt={qt} ({}us)", t.elapsed().as_micros());
            }
        });
    }
}

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS")).map(|l| l.to_string()))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}

fn bench(n: u32) {
    let r0 = rss_kb();
    let mut t = FakeIp::default();
    let s = Instant::now();
    for i in 0..n {
        t.alloc(&format!("host{i}.some-domain-{}.example.com", i % 977));
    }
    let ins = s.elapsed();
    let s = Instant::now();
    let mut hit = 0;
    for i in 0..n {
        hit += t.lookup(Ipv4Addr::from(BASE + i + 1)).is_some() as u32;
    }
    let lk = s.elapsed();
    let r1 = rss_kb();
    println!(
        "{n} entries: RSS +{} KiB (~{} B/entry), alloc {:?}/op, reverse lookup {:?}/op (hits {hit})",
        r1 - r0,
        (r1 - r0) * 1024 / n as u64,
        ins / n,
        lk / n
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("serve") => serve(&a[2], &a[3], a[4].split(',').map(String::from).collect()),
        Some("bench") => bench(a[2].parse().unwrap()),
        _ => eprintln!("usage: s5 serve <port> <upstream> <suffixes> | s5 bench <N>"),
    }
}
