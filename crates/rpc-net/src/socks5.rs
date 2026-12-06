//! SOCKS5 requests with optional RFC 1929 authentication.

use crate::inbound::{Credentials, Handshake};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Ip(a) => write!(f, "{a}"),
            Target::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

pub(crate) fn authority(value: &str, default_port: Option<u16>) -> Option<Target> {
    let port = |p: &str| {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u16>().ok().filter(|&p| p != 0)
    };
    if let Some(bracketed) = value.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']')?;
        let ip = host.parse::<Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() {
            default_port?
        } else {
            port(suffix.strip_prefix(':')?)?
        };
        return Some(Target::Ip((ip, port).into()));
    }
    let (host, port) = match value.split_once(':') {
        Some((host, value)) => (host, port(value)?),
        None => (value, default_port?),
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Target::Ip((ip, port).into()));
    }
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some(Target::Domain(host.to_owned(), port))
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Performs the SOCKS5 greeting and reads the CONNECT request.
/// The caller must answer with `reply_ok` or `reply_err`.
pub fn accept(s: &mut TcpStream) -> io::Result<Target> {
    match accept_request(s, None, false)? {
        Request::Connect(target) => Ok(target),
        Request::UdpAssociate(_) => unreachable!("UDP disabled for CONNECT-only callers"),
    }
}

pub(crate) enum Request {
    Connect(Target),
    UdpAssociate(Target),
}

pub(crate) fn accept_request(
    s: &mut TcpStream,
    auth: Option<&Credentials>,
    udp_enabled: bool,
) -> io::Result<Request> {
    let mut s = Handshake::new(s);
    let mut head = [0u8; 2];
    s.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(bad("not socks5"));
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..head[1] as usize];
    s.read_exact(methods)?;
    let method = if auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        s.write_all(&[5, 0xff])?;
        return Err(bad("no acceptable auth method"));
    }
    s.write_all(&[5, method])?;
    if let Some(auth) = auth {
        authenticate(&mut s, auth)?;
    }

    let mut req = [0u8; 4];
    s.read_exact(&mut req)?;
    if req[0] != 5 || req[2] != 0 {
        return Err(bad("bad request header"));
    }
    if req[1] != 1 && (req[1] != 3 || !udp_enabled) {
        write_error(&mut s, 7)?;
        return Err(bad("unsupported SOCKS5 command"));
    }
    if !matches!(req[3], 1 | 3 | 4) {
        write_error(&mut s, 8)?;
        return Err(bad("unsupported address type"));
    }
    let target = read_target(&mut s, req[3])?;
    s.finish()?;
    Ok(if req[1] == 1 {
        Request::Connect(target)
    } else {
        Request::UdpAssociate(target)
    })
}

pub(crate) fn read_target(s: &mut impl Read, atyp: u8) -> io::Result<Target> {
    match atyp {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a)?;
            let port = read_port(s)?;
            Ok(Target::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(a)),
                port,
            )))
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len)?;
            if len[0] == 0 {
                return Err(bad("empty domain"));
            }
            let mut name = vec![0u8; len[0] as usize];
            s.read_exact(&mut name)?;
            let port = read_port(s)?;
            let name = String::from_utf8(name).map_err(|_| bad("domain is not utf-8"))?;
            Ok(Target::Domain(name, port))
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a)?;
            let port = read_port(s)?;
            Ok(Target::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(a)),
                port,
            )))
        }
        _ => Err(bad("unsupported address type")),
    }
}

fn authenticate(s: &mut Handshake<'_>, auth: &Credentials) -> io::Result<()> {
    let mut head = [0; 2];
    let mut user = [0; 255];
    let mut password = [0; 255];
    s.read_exact(&mut head)?;
    let user = &mut user[..head[1] as usize];
    s.read_exact(user)?;
    let mut len = [0];
    s.read_exact(&mut len)?;
    let password = &mut password[..len[0] as usize];
    s.read_exact(password)?;
    let ok = head[0] == 1 && auth.matches(user, password);
    s.write_all(&[1, u8::from(!ok)])?;
    if !ok {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn read_port(s: &mut impl Read) -> io::Result<u16> {
    let mut p = [0u8; 2];
    s.read_exact(&mut p)?;
    Ok(u16::from_be_bytes(p))
}

pub fn reply_ok(s: &mut TcpStream, bound: SocketAddr) -> io::Result<()> {
    reply_bound(s, &Target::Ip(bound))
}

pub(crate) fn reply_bound(s: &mut TcpStream, bound: &Target) -> io::Result<()> {
    let mut r = vec![5, 0, 0];
    write_target(&mut r, bound)?;
    s.write_all(&r)
}

pub(crate) fn write_target(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    let port = match target {
        Target::Ip(SocketAddr::V4(a)) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
            a.port()
        }
        Target::Ip(SocketAddr::V6(a)) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
            a.port()
        }
        Target::Domain(host, port) => {
            let len = u8::try_from(host.len())
                .ok()
                .filter(|&n| n != 0)
                .ok_or_else(|| bad("invalid domain length"))?;
            out.extend_from_slice(&[3, len]);
            out.extend_from_slice(host.as_bytes());
            *port
        }
    };
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// RFC 1928 reply codes: 1 general failure, 4 host unreachable, 5 refused, 7 command not supported, 8 address type not supported.
pub fn reply_err(s: &mut TcpStream, code: u8) -> io::Result<()> {
    write_error(s, code)
}

fn write_error(s: &mut impl Write, code: u8) -> io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

pub fn error_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::PermissionDenied => 2,
        io::ErrorKind::ConnectionRefused => 5,
        io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NotFound => 4,
        _ => 1,
    }
}

/// DIRECT outbound: connect to the target using the system resolver for domains.
pub fn connect_direct(t: &Target) -> io::Result<TcpStream> {
    connect_direct_marked(t, 0)
}

pub(crate) fn connect_direct_marked(t: &Target, mark: u32) -> io::Result<TcpStream> {
    const TIMEOUT: Duration = Duration::from_secs(10);
    match t {
        Target::Ip(a) => rpc_platform::connect_tcp(*a, TIMEOUT, mark),
        Target::Domain(d, p) => {
            let mut last = io::Error::new(io::ErrorKind::NotFound, "no addresses");
            for a in (d.as_str(), *p).to_socket_addrs()? {
                match rpc_platform::connect_tcp(a, TIMEOUT, mark) {
                    Ok(s) => return Ok(s),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }
}

pub(crate) fn connect_direct_until(
    t: &Target,
    mark: u32,
    deadline: Instant,
) -> io::Result<TcpStream> {
    let connect = |addr| {
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        rpc_platform::connect_tcp(addr, timeout, mark)
    };
    match t {
        Target::Ip(addr) => connect(*addr),
        Target::Domain(host, port) => {
            let mut last = io::ErrorKind::HostUnreachable.into();
            for addr in (host.as_str(), *port).to_socket_addrs()? {
                match connect(addr) {
                    Ok(stream) => return Ok(stream),
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(e),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }
}
