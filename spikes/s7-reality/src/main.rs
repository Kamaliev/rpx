// S7: SOCKS5 -> VLESS + REALITY + XTLS Vision client (spike).
// Usage: s7 <listen_port> [server.txt] ; env S7_AES=1 to also offer AES-GCM.
mod reality;

use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Instant;

struct Server {
    host: String,
    port: u16,
    uuid: [u8; 16],
    sni: String,
    pbk: [u8; 32],
    sid: [u8; 8],
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn parse_link(l: &str) -> Server {
    let rest = l.trim().strip_prefix("vless://").expect("vless://");
    let (rest, _) = rest.split_once('#').unwrap_or((rest, ""));
    let (cred, rest) = rest.split_once('@').unwrap();
    let (hp, query) = rest.split_once('?').unwrap();
    let (host, port) = hp.rsplit_once(':').unwrap();
    let q = |k: &str| {
        query.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, v)| v.to_string()))
    };
    let uuid: [u8; 16] = hex(&cred.replace('-', "")).try_into().expect("uuid");
    let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(q("pbk").expect("pbk").trim_end_matches('='))
        .unwrap();
    let mut sid = [0u8; 8];
    let s = hex(&q("sid").unwrap_or_default());
    sid[..s.len()].copy_from_slice(&s);
    Server {
        host: host.into(),
        port: port.parse().unwrap(),
        uuid,
        sni: q("sni").expect("sni"),
        pbk: pbk.try_into().expect("pbk len"),
        sid,
    }
}

// ---------- Vision state shared by both directions ----------
#[derive(Default)]
struct Filter {
    is_tls: bool,
    tls12_or_above: bool,
    enable_xtls: bool,
    packets_to_filter: i32,
}

fn sniff(f: &mut Filter, b: &[u8]) {
    if f.packets_to_filter <= 0 {
        return;
    }
    f.packets_to_filter -= 1;
    if b.len() >= 6 {
        if b[..3] == [0x16, 3, 1] && b[5] == 1 {
            f.is_tls = true;
        } else if b[..3] == [0x16, 3, 3] && b[5] == 2 {
            f.is_tls = true;
            f.tls12_or_above = true;
            if b.len() > 44 {
                let sidl = b[43] as usize;
                if let Some(c) = b.get(44 + sidl..46 + sidl) {
                    let cs = u16::from_be_bytes([c[0], c[1]]);
                    if (0x1301..=0x1304).contains(&cs)
                        && b.windows(6).any(|w| w == [0, 0x2b, 0, 2, 3, 4])
                    {
                        f.enable_xtls = true;
                    }
                }
            }
            f.packets_to_filter = 0;
        }
    }
}

fn pad_block(uuid: Option<&[u8; 16]>, cmd: u8, content: &[u8], long: bool) -> Vec<u8> {
    let clen = content.len() as i32;
    let r = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() % 500) as i32;
    let mut plen = if clen < 900 && long { r + 900 - clen } else { r % 256 };
    plen = plen.min(8192 - 21 - clen).max(0);
    let mut v = Vec::with_capacity(21 + content.len() + plen as usize);
    if let Some(u) = uuid {
        v.extend_from_slice(u);
    }
    v.extend_from_slice(&[cmd, (clen >> 8) as u8, clen as u8, (plen >> 8) as u8, plen as u8]);
    v.extend_from_slice(content);
    v.resize(v.len() + plen as usize, 0);
    v
}

enum Down {
    Header,
    Uuid,
    BlockHdr,
    Content(usize, usize, u8), // content left, padding len, cmd
    Padding(usize, u8),
    Raw,
}

struct Unpad {
    st: Down,
    buf: Vec<u8>,
    uuid: [u8; 16],
    direct: bool,
}

impl Unpad {
    // Feeds decrypted outer-TLS plaintext; appends application bytes to `out`.
    fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) {
        self.buf.extend_from_slice(data);
        loop {
            match self.st {
                Down::Header => {
                    if self.buf.len() < 2 {
                        return;
                    }
                    let n = 2 + self.buf[1] as usize;
                    if self.buf.len() < n {
                        return;
                    }
                    self.buf.drain(..n);
                    self.st = Down::Uuid;
                }
                Down::Uuid => {
                    if self.buf.len() < 16 {
                        return;
                    }
                    if self.buf[..16] == self.uuid {
                        self.buf.drain(..16);
                    }
                    self.st = Down::BlockHdr;
                }
                Down::BlockHdr => {
                    if self.buf.len() < 5 {
                        return;
                    }
                    let h: Vec<u8> = self.buf.drain(..5).collect();
                    let c = u16::from_be_bytes([h[1], h[2]]) as usize;
                    let p = u16::from_be_bytes([h[3], h[4]]) as usize;
                    self.st = Down::Content(c, p, h[0]);
                }
                Down::Content(n, p, cmd) => {
                    let k = n.min(self.buf.len());
                    out.extend(self.buf.drain(..k));
                    if k < n {
                        self.st = Down::Content(n - k, p, cmd);
                        return;
                    }
                    self.st = Down::Padding(p, cmd);
                }
                Down::Padding(n, cmd) => {
                    let k = n.min(self.buf.len());
                    self.buf.drain(..k);
                    if k < n {
                        self.st = Down::Padding(n - k, cmd);
                        return;
                    }
                    match cmd {
                        0 => self.st = Down::BlockHdr,
                        2 => {
                            self.direct = true;
                            self.st = Down::Raw;
                        }
                        _ => self.st = Down::Raw,
                    }
                }
                Down::Raw => {
                    out.append(&mut self.buf);
                    return;
                }
            }
        }
    }
}

// ---------- outer REALITY/TLS connection driven record by record ----------
struct Outer {
    tcp: TcpStream,
    conn: ClientConnection,
}

impl Outer {
    fn flush(&mut self) -> std::io::Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.tcp)?;
        }
        Ok(())
    }
    // Reads exactly one TLS record from the socket and feeds it to rustls.
    fn read_record(&mut self) -> std::io::Result<()> {
        let mut h = [0u8; 5];
        self.tcp.read_exact(&mut h)?;
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        let mut rec = vec![0u8; 5 + n];
        rec[..5].copy_from_slice(&h);
        self.tcp.read_exact(&mut rec[5..])?;
        // rustls may take only part of a large record per read_tls call.
        let mut cur = Cursor::new(rec);
        while (cur.position() as usize) < cur.get_ref().len() {
            self.conn.read_tls(&mut cur)?;
            self.conn
                .process_new_packets()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        Ok(())
    }
    fn plaintext(&mut self, out: &mut Vec<u8>) {
        let mut b = [0u8; 16384];
        while let Ok(n) = self.conn.reader().read(&mut b) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&b[..n]);
        }
    }
    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.conn.writer().write_all(data)?;
        self.flush()
    }
}

fn connect_outer(srv: &Server, chacha_only: bool) -> std::io::Result<Outer> {
    let r = reality::build(srv.pbk, srv.sid, chacha_only);
    let mut cfg = ClientConfig::builder_with_provider(r.provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(r.verifier)
        .with_no_client_auth();
    if std::env::var("S7_NOHOOK").is_err() {
        cfg.reality_hook = Some(r.hook);
    }
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = ServerName::try_from(srv.sni.clone()).unwrap();
    let conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
    let tcp = TcpStream::connect((srv.host.as_str(), srv.port))?;
    tcp.set_nodelay(true).ok();
    let mut o = Outer { tcp, conn };
    while o.conn.is_handshaking() {
        o.flush()?;
        if o.conn.is_handshaking() {
            o.read_record()?;
        }
    }
    o.flush()?;
    Ok(o)
}

fn vless_header(uuid: &[u8; 16], host: &str, port: u16) -> Vec<u8> {
    let flow = b"xtls-rprx-vision";
    let mut v = vec![0u8];
    v.extend_from_slice(uuid);
    v.push(flow.len() as u8 + 2);
    v.push(0x0a);
    v.push(flow.len() as u8);
    v.extend_from_slice(flow);
    v.push(1); // TCP
    v.extend_from_slice(&port.to_be_bytes());
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            v.push(1);
            v.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            v.push(2);
            v.push(host.len() as u8);
            v.extend_from_slice(host.as_bytes());
        }
    }
    v
}

fn socks_handshake(c: &mut TcpStream) -> std::io::Result<(String, u16)> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h)?;
    let mut m = vec![0u8; h[1] as usize];
    c.read_exact(&mut m)?;
    c.write_all(&[5, 0])?;
    let mut r = [0u8; 4];
    c.read_exact(&mut r)?;
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            c.read_exact(&mut l)?;
            let mut d = vec![0u8; l[0] as usize];
            c.read_exact(&mut d)?;
            String::from_utf8_lossy(&d).into_owned()
        }
        _ => return Err(std::io::Error::other("unsupported atyp")),
    };
    let mut p = [0u8; 2];
    c.read_exact(&mut p)?;
    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    Ok((host, u16::from_be_bytes(p)))
}

fn poll2(a: i32, b: i32) -> (bool, bool) {
    let mut fds = [
        libc::pollfd { fd: a, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: b, events: libc::POLLIN, revents: 0 },
    ];
    unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
    let m = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
    (fds[0].revents & m != 0, fds[1].revents & m != 0)
}

fn session(mut client: TcpStream, srv: Arc<Server>, chacha_only: bool) -> std::io::Result<()> {
    let (host, port) = socks_handshake(&mut client)?;
    let t0 = Instant::now();
    let mut o = connect_outer(&srv, chacha_only)?;
    let t_hs = t0.elapsed();
    let mut up_filter = Filter { packets_to_filter: 8, ..Default::default() };
    let mut padding = true;
    let mut first = true;
    let mut direct_up = false;
    let mut un = Unpad { st: Down::Header, buf: vec![], uuid: srv.uuid, direct: false };
    let hdr = vless_header(&srv.uuid, &host, port);
    let (mut up_bytes, mut down_bytes) = (0u64, 0u64);
    let mut hdr_pending = Some(hdr);
    let mut buf = vec![0u8; 16384];
    let mut direct_down = false;

    loop {
        let (c_ready, o_ready) = poll2(client.as_raw_fd(), o.tcp.as_raw_fd());
        if c_ready {
            let n = client.read(&mut buf)?;
            if n == 0 {
                break;
            }
            up_bytes += n as u64;
            let chunk = &buf[..n];
            sniff(&mut up_filter, chunk);
            let mut wire = hdr_pending.take().unwrap_or_default();
            if direct_up {
                o.tcp.write_all(chunk)?;
                continue;
            }
            if padding {
                let mut cmd = 0u8;
                let app = chunk.len() >= 6 && chunk[..3] == [0x17, 3, 3];
                if up_filter.is_tls && app {
                    cmd = if up_filter.enable_xtls { 2 } else { 1 };
                    padding = false;
                    direct_up = up_filter.enable_xtls;
                } else if !up_filter.tls12_or_above && up_filter.packets_to_filter <= 1 {
                    cmd = 1;
                    padding = false;
                }
                let u = first.then_some(&srv.uuid);
                wire.extend(pad_block(u, cmd, chunk, first || cmd != 0));
                first = false;
            } else {
                wire.extend_from_slice(chunk);
            }
            o.send(&wire)?;
        }
        if o_ready {
            let mut out = Vec::new();
            if direct_down {
                let n = o.tcp.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            } else {
                if o.read_record().is_err() {
                    break;
                }
                let mut pt = Vec::new();
                o.plaintext(&mut pt);
                o.flush()?;
                if !pt.is_empty() {
                    un.feed(&pt, &mut out);
                    if un.direct {
                        direct_down = true;
                    }
                }
            }
            if !out.is_empty() {
                sniff(&mut up_filter, &out);
                down_bytes += out.len() as u64;
                client.write_all(&out)?;
            }
        }
    }
    println!(
        "{host}:{port} hs={:?} total={:?} up={up_bytes} down={down_bytes} direct_up={direct_up} direct_down={direct_down} xtls={}",
        t_hs, t0.elapsed(), up_filter.enable_xtls
    );
    Ok(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let port = a.get(1).expect("listen port");
    let file = a.get(2).map(String::as_str).unwrap_or("server.txt");
    let link = std::fs::read_to_string(file).expect("server file");
    let srv = Arc::new(parse_link(&link));
    let chacha_only = std::env::var("S7_AES").is_err();
    println!("socks5 on :{port}, server sni={} (chacha_only={chacha_only})", srv.sni);
    let l = TcpListener::bind(format!("0.0.0.0:{port}")).unwrap();
    for c in l.incoming().flatten() {
        let srv = srv.clone();
        std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
            if let Err(e) = session(c, srv, chacha_only) {
                println!("session error: {e}");
            }
        }).unwrap();
    }
}

