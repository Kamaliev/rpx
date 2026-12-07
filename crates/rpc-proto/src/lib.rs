//! VLESS + REALITY + XTLS Vision client outbound (design proven in spike S7).

mod reality;
mod vision;

use base64::Engine;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use std::io::{self, Cursor, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use vision::{Filter, Unpad, pad_block};

/// Monotonic 64-bit counter. 32-bit MIPS has no 64-bit atomics, so it falls back to a mutex.
#[cfg(target_has_atomic = "64")]
#[derive(Default)]
pub struct Counter(std::sync::atomic::AtomicU64);

#[cfg(target_has_atomic = "64")]
impl Counter {
    pub fn add(&self, n: u64) -> u64 {
        self.0.fetch_add(n, std::sync::atomic::Ordering::Relaxed)
    }
    pub fn get(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(not(target_has_atomic = "64"))]
#[derive(Default)]
pub struct Counter(std::sync::Mutex<u64>);

#[cfg(not(target_has_atomic = "64"))]
impl Counter {
    pub fn add(&self, n: u64) -> u64 {
        let mut v = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let old = *v;
        *v += n;
        old
    }
    pub fn get(&self) -> u64 {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

const FLOW: &[u8] = b"xtls-rprx-vision";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Vless {
    host: String,
    port: u16,
    uuid: [u8; 16],
    sni: String,
    fingerprint: String,
    spider_x: Option<String>,
    pbk: [u8; 32],
    sid: [u8; 8],
    name: String,
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

impl std::fmt::Debug for Vless {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vless")
            .field("server", &self.server())
            .field("sni", &self.sni)
            .field("name", &self.name)
            .field("uuid", &"[REDACTED]")
            .field("pbk", &"[REDACTED]")
            .field("sid", &"[REDACTED]")
            .finish()
    }
}

impl Vless {
    /// Parses `vless://UUID@host:port?security=reality&sni=..&pbk=..&sid=..&flow=xtls-rprx-vision#name`.
    pub fn parse_link(link: &str) -> Result<Vless, String> {
        let rest = link
            .trim()
            .strip_prefix("vless://")
            .ok_or("not a vless:// link")?;
        let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
        let (cred, rest) = rest.split_once('@').ok_or("missing @")?;
        let (hp, query) = rest.split_once('?').ok_or("missing query")?;
        let (host, port) = Self::parse_authority(hp)?;
        let query = Self::parse_query(query)?;
        let q = |key: &str| query.get(key).map(String::as_str);
        if q("security") != Some("reality") {
            return Err("only security=reality is supported".into());
        }

        if q("flow") != Some(std::str::from_utf8(FLOW).unwrap()) {
            return Err("only flow=xtls-rprx-vision is supported".into());
        }
        if q("type").is_some_and(|value| value != "tcp") {
            return Err("only type=tcp is supported".into());
        }
        if q("encryption").is_some_and(|value| value != "none") {
            return Err("only encryption=none is supported".into());
        }
        if q("headerType").is_some_and(|value| value != "none") {
            return Err("only headerType=none is supported".into());
        }
        let fingerprint = q("fp").unwrap_or("chrome");
        if fingerprint != "chrome" {
            return Err("only fp=chrome is supported".into());
        }
        let spider_x = q("spx")
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        if spider_x
            .as_deref()
            .is_some_and(|value| !value.starts_with('/') || value.len() > 2048)
        {
            return Err("spx must be an absolute path of at most 2048 bytes".into());
        }
        let uuid = hex(&cred.replace('-', ""))
            .and_then(|v| v.try_into().ok())
            .ok_or("bad uuid")?;
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(q("pbk").ok_or("missing pbk")?.trim_end_matches('='))
            .map_err(|e| format!("bad pbk: {e}"))?
            .try_into()
            .map_err(|_| "pbk must be 32 bytes")?;
        let mut sid = [0u8; 8];
        let s = hex(q("sid").unwrap_or(""))
            .filter(|s| s.len() <= 8)
            .ok_or("bad sid")?;
        sid[..s.len()].copy_from_slice(&s);
        let sni = q("sni").ok_or("missing sni")?.to_string();
        ServerName::try_from(sni.clone()).map_err(|e| format!("bad sni: {e}"))?;
        Ok(Vless {
            host,
            port,
            uuid,
            sni,
            fingerprint: fingerprint.into(),
            spider_x,
            pbk,
            sid,
            name: Self::decode_component(fragment)?,
        })
    }

    pub fn server(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn spider_x(&self) -> Option<&str> {
        self.spider_x.as_deref()
    }

    fn parse_authority(value: &str) -> Result<(String, u16), String> {
        let (host, port) = if let Some(bracketed) = value.strip_prefix('[') {
            let close = bracketed.find(']').ok_or("unterminated IPv6 address")?;
            let tail = &bracketed[close + 1..];
            let port = tail.strip_prefix(':').ok_or("missing port")?;
            (&bracketed[..close], port)
        } else {
            value.rsplit_once(':').ok_or("missing port")?
        };
        if host.is_empty() {
            return Err("missing host".into());
        }
        if host.parse::<std::net::Ipv6Addr>().is_ok()
            || host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        {
            let port = port.parse().map_err(|_| "bad port")?;
            Ok((host.to_string(), port))
        } else {
            Err("bad host".into())
        }
    }

    fn parse_query(value: &str) -> Result<std::collections::HashMap<String, String>, String> {
        const SUPPORTED: &[&str] = &[
            "security",
            "sni",
            "fp",
            "pbk",
            "sid",
            "spx",
            "flow",
            "type",
            "encryption",
            "headerType",
        ];
        let mut values = std::collections::HashMap::new();
        for pair in value.split('&') {
            let (key, value) = pair.split_once('=').ok_or("query parameter needs '='")?;
            if !SUPPORTED.contains(&key) {
                return Err(format!("unsupported vless parameter {key:?}"));
            }
            let key = key.to_string();
            if values
                .insert(key.clone(), Self::decode_component(value)?)
                .is_some()
            {
                return Err(format!("duplicate vless parameter {key:?}"));
            }
        }
        Ok(values)
    }

    fn decode_component(value: &str) -> Result<String, String> {
        let mut output = Vec::with_capacity(value.len());
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                let high = bytes.next().ok_or("truncated percent escape")?;
                let low = bytes.next().ok_or("truncated percent escape")?;
                output.push(
                    (Self::hex_digit(high).ok_or("bad percent escape")? << 4)
                        | Self::hex_digit(low).ok_or("bad percent escape")?,
                );
            } else {
                output.push(if byte == b'+' { b' ' } else { byte });
            }
        }
        String::from_utf8(output).map_err(|_| "parameter is not UTF-8".into())
    }

    fn hex_digit(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        }
    }

    /// Opens the REALITY connection and sends nothing yet; the VLESS request goes out with the first client bytes.
    pub fn connect(&self, host: &str, port: u16) -> io::Result<Conn> {
        self.connect_marked(host, port, 0)
    }

    pub fn connect_marked(&self, host: &str, port: u16, mark: u32) -> io::Result<Conn> {
        self.connect_until(host, port, mark, Instant::now() + CONNECT_TIMEOUT)
    }

    pub fn connect_until(
        &self,
        host: &str,
        port: u16,
        mark: u32,
        deadline: Instant,
    ) -> io::Result<Conn> {
        let r = reality::build(self.pbk, self.sid, true);
        let mut cfg = ClientConfig::builder_with_provider(r.provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(r.verifier)
            .with_no_client_auth();
        cfg.reality_hook = Some(r.hook);
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let name = ServerName::try_from(self.sni.clone()).map_err(io::Error::other)?;
        let _handshake_secret = reality::HandshakeSecret::begin();
        let conn = ClientConnection::new(Arc::new(cfg), name).map_err(io::Error::other)?;
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    "server address does not resolve",
                )
            })?;
        let tcp = rpc_platform::connect_tcp(addr, time_left(deadline)?, mark)?;
        tcp.set_nodelay(true).ok();
        let mut o = Outer { tcp, conn };
        while o.conn.is_handshaking() {
            o.tcp.set_write_timeout(Some(time_left(deadline)?))?;
            o.flush()?;
            if o.conn.is_handshaking() {
                o.read_record_with_deadline(Some(deadline))?;
            }
        }
        o.tcp.set_write_timeout(Some(time_left(deadline)?))?;
        o.flush()?;
        o.tcp.set_read_timeout(None)?;
        o.tcp.set_write_timeout(None)?;
        Ok(Conn {
            meter: None,
            outer: o,
            uuid: self.uuid,
            header: Some(request_header(&self.uuid, host, port, 1, None)),
        })
    }

    pub fn connect_xudp_marked(&self, host: &str, port: u16, mark: u32) -> io::Result<XudpConn> {
        let global_id = rpc_platform::random_bytes::<8>()?;
        let mut conn = self.connect_marked(host, port, mark)?;
        conn.header = Some(request_header(&self.uuid, host, port, 2, Some(global_id)));
        Ok(XudpConn {
            outer: conn.outer,
            header: conn.header.take(),
            response_header_read: false,
            input: Vec::new(),
            output: Vec::new(),
        })
    }
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

fn read_until(
    tcp: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Option<Instant>,
) -> io::Result<()> {
    let Some(deadline) = deadline else {
        return tcp.read_exact(buf);
    };
    while !buf.is_empty() {
        tcp.set_read_timeout(Some(time_left(deadline)?))?;
        match tcp.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn request_header(
    uuid: &[u8; 16],
    host: &str,
    port: u16,
    command: u8,
    global_id: Option<[u8; 8]>,
) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(uuid);
    let with_flow = command == 1;
    let addon_len =
        if with_flow { 2 + FLOW.len() } else { 0 } + global_id.map_or(0, |id| 2 + id.len());
    v.push(addon_len as u8);
    if with_flow {
        v.push(0x0a);
        v.push(FLOW.len() as u8);
        v.extend_from_slice(FLOW);
    }
    if let Some(id) = global_id {
        v.push(0x12);
        v.push(id.len() as u8);
        v.extend_from_slice(&id);
    }
    v.push(command);
    v.extend_from_slice(&port.to_be_bytes());
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            v.push(1);
            v.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            v.push(3);
            v.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            v.push(2);
            v.push(host.len().min(255) as u8);
            v.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
        }
    }
    v
}

/// Outer REALITY/TLS connection driven record by record, so Vision can switch to raw copy mid-stream.
struct Outer {
    tcp: TcpStream,
    conn: ClientConnection,
}

impl Outer {
    fn flush(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.tcp)?;
        }
        Ok(())
    }

    /// Reads exactly one TLS record from the socket and feeds it to rustls.
    fn read_record_with_deadline(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        let mut h = [0u8; 5];
        read_until(&mut self.tcp, &mut h, deadline)?;
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        let mut rec = vec![0u8; 5 + n];
        rec[..5].copy_from_slice(&h);
        read_until(&mut self.tcp, &mut rec[5..], deadline)?;
        let mut cur = Cursor::new(rec);
        while (cur.position() as usize) < cur.get_ref().len() {
            self.conn.read_tls(&mut cur)?;
            self.conn
                .process_new_packets()
                .map_err(|e| io::Error::other(e.to_string()))?;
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

    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(data)?;
        self.flush()
    }
}

/// An established outer connection waiting for the client side.
pub struct Conn {
    outer: Outer,
    uuid: [u8; 16],
    header: Option<Vec<u8>>,
    meter: Option<(Arc<Counter>, Arc<Counter>)>,
}

impl Conn {
    /// Mirrors application byte counts into shared (upload, download) counters while relaying.
    pub fn set_meter(&mut self, up: Arc<Counter>, down: Arc<Counter>) {
        self.meter = Some((up, down));
    }

    /// Relays until either side closes; returns (client->server, server->client) application bytes.
    pub fn relay(self, client: impl Read + Write + AsRawFd) -> io::Result<(u64, u64)> {
        self.relay_stream(client, None, None, None)
    }

    pub fn relay_dns(self, client: std::os::unix::net::UnixStream) -> io::Result<(u64, u64)> {
        let timeout = Duration::from_secs(3);
        self.outer.tcp.set_write_timeout(Some(timeout))?;
        self.relay_stream(client, None, None, Some(timeout))
    }

    /// Uploads one HTTP request then keeps reading the response from the outbound.
    pub fn relay_http(
        self,
        client: TcpStream,
        head: Vec<u8>,
        body_len: u64,
    ) -> io::Result<(u64, u64)> {
        self.relay_stream(client, Some(head), Some(body_len), None)
    }

    fn relay_stream(
        mut self,
        mut client: impl Read + Write + AsRawFd,
        mut head: Option<Vec<u8>>,
        mut remaining: Option<u64>,
        read_timeout: Option<Duration>,
    ) -> io::Result<(u64, u64)> {
        let o = &mut self.outer;
        let uuid = self.uuid;
        let mut filter = Filter::new();
        let mut un = Unpad::new(uuid);
        let (mut padding, mut first, mut direct_up, mut direct_down) = (true, true, false, false);
        let (mut up_bytes, mut down_bytes) = (0u64, 0u64);
        let mut buf = vec![0u8; 16384];
        #[cfg(target_os = "linux")]
        let mut down_pipe: Option<rpc_platform::Pipe> = None;

        loop {
            let (c_ready, o_ready) = if head.is_some() {
                (true, false)
            } else if remaining == Some(0) {
                (false, true)
            } else {
                rpc_platform::poll_readable2(&client, &o.tcp)?
            };
            if c_ready {
                let prefix = head.take();
                let chunk = match prefix.as_deref() {
                    Some(chunk) => chunk,
                    None => {
                        let limit =
                            remaining.map_or(buf.len(), |n| n.min(buf.len() as u64) as usize);
                        let n = client.read(&mut buf[..limit])?;
                        if n == 0 {
                            break;
                        }
                        if let Some(remaining) = &mut remaining {
                            *remaining -= n as u64;
                        }
                        &buf[..n]
                    }
                };
                up_bytes += chunk.len() as u64;
                if let Some((up, _)) = &self.meter {
                    up.add(chunk.len() as u64);
                }
                filter.sniff(chunk);
                if direct_up {
                    o.tcp.write_all(chunk)?;
                    continue;
                }
                let mut wire = self.header.take().unwrap_or_default();
                if padding {
                    let mut cmd = 0u8;
                    let app = vision::complete_application_record(chunk);
                    if filter.is_tls && app {
                        cmd = if filter.enable_xtls { 2 } else { 1 };
                        padding = false;
                        direct_up = filter.enable_xtls;
                    } else if !filter.tls12_or_above && filter.packets_to_filter <= 1 {
                        cmd = 1;
                        padding = false;
                    }
                    wire.extend(pad_block(
                        first.then_some(&uuid),
                        cmd,
                        chunk,
                        first || cmd != 0,
                    ));
                    first = false;
                } else {
                    wire.extend_from_slice(chunk);
                }
                o.send(&wire)?;
            }
            if o_ready {
                #[cfg(target_os = "linux")]
                if let Some(pipe) = &down_pipe {
                    let n = pipe.splice(&o.tcp, &client)?;
                    if n == 0 {
                        break;
                    }
                    down_bytes += n as u64;
                    if let Some((_, down)) = &self.meter {
                        down.add(n as u64);
                    }
                    continue;
                }
                let mut out = Vec::new();
                if direct_down {
                    let n = o.tcp.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..n]);
                } else {
                    if o.read_record_with_deadline(
                        read_timeout.map(|timeout| Instant::now() + timeout),
                    )
                    .is_err()
                    {
                        break;
                    }
                    let mut pt = Vec::new();
                    o.plaintext(&mut pt);
                    o.flush()?;
                    if !pt.is_empty() {
                        un.feed(&pt, &mut out)?;
                        direct_down = un.direct;
                        #[cfg(target_os = "linux")]
                        if direct_down {
                            down_pipe = rpc_platform::Pipe::new().ok();
                        }
                    }
                }

                if !out.is_empty() {
                    filter.sniff(&out);
                    down_bytes += out.len() as u64;
                    if let Some((_, down)) = &self.meter {
                        down.add(out.len() as u64);
                    }
                    client.write_all(&out)?;
                }
            }
        }
        Ok((up_bytes, down_bytes))
    }
}

pub struct XudpConn {
    outer: Outer,
    header: Option<Vec<u8>>,
    response_header_read: bool,
    input: Vec<u8>,
    output: Vec<u8>,
}

impl XudpConn {
    pub fn relay(self, client: std::os::unix::net::UnixStream) -> io::Result<()> {
        self.relay_guarded(client, || Ok(()))
    }

    /// Holds the supplied admission token while each outbound datagram is written.
    pub fn relay_guarded<F, G>(
        mut self,
        mut client: std::os::unix::net::UnixStream,
        mut admit: F,
    ) -> io::Result<()>
    where
        F: FnMut() -> io::Result<G>,
    {
        let mut buf = [0u8; 65_535];
        loop {
            let ready = rpc_platform::poll_readable2(&client, &self.outer.tcp)?;
            if ready.0 {
                match client.read(&mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        self.input.extend_from_slice(&buf[..n]);
                        while self.input.len() >= 2 {
                            let len = u16::from_be_bytes([self.input[0], self.input[1]]) as usize;
                            if len == 0 {
                                self.input.drain(..2);
                                continue;
                            }
                            if self.input.len() < len + 2 {
                                break;
                            }
                            let packet = self.input[2..2 + len].to_vec();
                            self.input.drain(..len + 2);
                            let mut wire = self.header.take().unwrap_or_default();
                            wire.extend_from_slice(&(len as u16).to_be_bytes());
                            wire.extend_from_slice(&packet);
                            let _admission = admit()?;
                            self.outer.send(&wire)?;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if ready.1 {
                match self.outer.read_record_with_deadline(None) {
                    Ok(()) => {
                        self.outer.plaintext(&mut self.output);
                        self.outer.flush()?;
                        self.consume_response(&mut client)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }

    fn consume_response(&mut self, client: &mut std::os::unix::net::UnixStream) -> io::Result<()> {
        if !self.response_header_read {
            let Some(skip) = response_header_len(&self.output)? else {
                return Ok(());
            };
            self.output.drain(..skip);
            self.response_header_read = true;
        }
        while self.output.len() >= 2 {
            let Some(packet) = take_xudp_frame(&mut self.output)? else {
                return Ok(());
            };
            client.write_all(&(packet.len() as u16).to_be_bytes())?;
            client.write_all(&packet)?;
        }
        Ok(())
    }
}

fn response_header_len(data: &[u8]) -> io::Result<Option<usize>> {
    let Some((&version, rest)) = data.split_first() else {
        return Ok(None);
    };
    if version != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad VLESS response version",
        ));
    }
    let Some(&addons) = rest.first() else {
        return Ok(None);
    };
    let size = 2 + usize::from(addons);
    Ok((data.len() >= size).then_some(size))
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_response(data: &[u8]) {
    let mut unpad = Unpad::new([0; 16]);
    let mut out = Vec::new();
    for chunk in data.chunks(7) {
        if unpad.feed(chunk, &mut out).is_err() {
            break;
        }
    }
    std::hint::black_box(out);
}

fn take_xudp_frame(buffer: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if buffer.len() < 2 {
        return Ok(None);
    }
    let len = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty XUDP packet",
        ));
    }
    if buffer.len() < len + 2 {
        return Ok(None);
    }
    Ok(Some(buffer.drain(..len + 2).skip(2).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "vless://11111111-2222-3333-4444-555555555555@example.org:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&flow=xtls-rprx-vision#n";

    #[test]
    fn parses_reality_link() {
        let v = Vless::parse_link(LINK).unwrap();
        assert_eq!(v.server(), "example.org:443");
        assert_eq!(v.sni, "www.example.com");
        assert_eq!(v.sid, [0xab, 0x12, 0, 0, 0, 0, 0, 0]);
        assert_eq!(v.uuid[0], 0x11);
        assert_eq!(v.fingerprint, "chrome");
        assert_eq!(v.name, "n");
        assert!(!format!("{v:?}").contains("11111111"));
    }

    #[test]
    fn parses_all_documented_vless_parameters() {
        let link = format!(
            "{}&type=tcp&encryption=none&headerType=none&fp=chrome&spx=%2Fspider%20path",
            LINK.replace("#n", "")
        );
        let link = format!("{link}#edge%20node");
        let v = Vless::parse_link(&link).unwrap();
        assert_eq!(v.fingerprint, "chrome");
        assert_eq!(v.spider_x.as_deref(), Some("/spider path"));
        assert_eq!(v.name, "edge node");
    }

    #[test]
    fn parses_bracketed_ipv6_authority() {
        let link = LINK.replace("example.org:443", "[2001:db8::1]:8443");
        let v = Vless::parse_link(&link).unwrap();
        assert_eq!(v.server(), "[2001:db8::1]:8443");
        assert_eq!(v.port, 8443);
    }

    #[test]
    fn parses_standard_xray_share_link_with_header_type() {
        let link = "vless://9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f@203.0.113.10:443?flow=xtls-rprx-vision&type=tcp&headerType=none&security=reality&fp=chrome&sni=www.example.com&pbk=z48o4H9RLb8DxX_GWmHfKJ8s09i51Rx0Y1seBmgHKGg#test-node";
        let v = Vless::parse_link(link).unwrap();
        assert_eq!(v.name(), "test-node");
        assert_eq!(v.fingerprint(), "chrome");
        assert_eq!(v.spider_x(), None);
    }

    #[test]
    fn rejects_unsupported_or_broken_links() {
        assert!(Vless::parse_link("http://x").is_err());
        assert!(Vless::parse_link(&LINK.replace("security=reality", "security=tls")).is_err());
        assert!(Vless::parse_link(&LINK.replace("sid=ab12", "sid=zz")).is_err());
        assert!(Vless::parse_link(&LINK.replace("pbk=A", "pbk=")).is_err());
        for unsupported in [
            "fp=firefox",
            "type=ws",
            "encryption=auto",
            "headerType=http",
            "security=tls",
            "flow=none",
            "mode=gun",
        ] {
            let pair = if unsupported.contains('=') {
                format!("&{unsupported}")
            } else {
                unsupported.into()
            };
            let link = LINK.replace("#n", &format!("{pair}#n"));
            assert!(
                Vless::parse_link(&link).is_err(),
                "{unsupported} was accepted"
            );
        }
        let duplicate = LINK.replace("#n", "&sni=other.example#n");
        assert!(Vless::parse_link(&duplicate).is_err());
        assert!(Vless::parse_link(&LINK.replace("#n", "&spx=%ZZ#n")).is_err());
    }

    #[test]
    fn request_header_matches_xray_for_domain_ipv4_and_ipv6() {
        // Generated with Xray-core v26.6.27 (45cf2898ab12), encoding.EncodeRequestHeader:
        // VLESS 0, TCP, UUID 09090909-0909-0909-0909-090909090909, Vision flow, port 443.
        for (host, expected) in [
            (
                "a.b",
                "0009090909090909090909090909090909120a1078746c732d727072782d766973696f6e0101bb0203612e62",
            ),
            (
                "1.2.3.4",
                "0009090909090909090909090909090909120a1078746c732d727072782d766973696f6e0101bb0101020304",
            ),
            (
                "2001:db8::1",
                "0009090909090909090909090909090909120a1078746c732d727072782d766973696f6e0101bb0320010db8000000000000000000000001",
            ),
        ] {
            let actual: String = request_header(&[9; 16], host, 443, 1, None)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(actual, expected, "{host}");
        }
    }

    #[test]
    fn xudp_request_has_udp_command_and_global_id_seed() {
        let header = request_header(&[9; 16], "1.1.1.1", 53, 2, Some([0x5a; 8]));
        assert_eq!(header[17], 10);
        assert_eq!(header[18 + 10], 2);
        assert!(
            header
                .windows(10)
                .any(|window| window == [0x12, 8, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a])
        );
    }

    #[test]
    fn xudp_frames_reassemble_after_stream_fragmentation() {
        let mut buffer = vec![0, 5, b'h'];
        assert!(take_xudp_frame(&mut buffer).unwrap().is_none());
        buffer.extend_from_slice(b"ello");
        assert_eq!(take_xudp_frame(&mut buffer).unwrap().unwrap(), b"hello");
        buffer.extend_from_slice(&[0, 0]);
        assert!(take_xudp_frame(&mut buffer).is_err());
    }

    #[test]
    fn response_header_waits_for_addons_and_rejects_an_unknown_version() {
        assert_eq!(response_header_len(&[]).unwrap(), None);
        assert_eq!(response_header_len(&[0]).unwrap(), None);
        assert_eq!(response_header_len(&[0, 2, 1]).unwrap(), None);
        assert_eq!(response_header_len(&[0, 2, 1, 2, 3]).unwrap(), Some(4));
        assert_eq!(
            response_header_len(&[1]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut unpad = Unpad::new([0; 16]);
        let mut out = Vec::new();
        assert!(unpad.feed(&[1, 0], &mut out).is_err());
        assert!(out.is_empty());
    }
}
