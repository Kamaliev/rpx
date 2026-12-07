use crate::serve::{NamedOutbound, Outbounds};
use crate::socks5::Target;
use rpc_dns::encrypted::Stream;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub fn pinned_stream(
    outbounds: &Outbounds,
    node: &str,
    address: SocketAddr,
    timeout: Duration,
    verify_guard: bool,
) -> io::Result<Stream> {
    let snapshot = outbounds.snapshot();
    let (name, mark) = if verify_guard {
        snapshot
            .egress
            .authorize(node, &snapshot, Some(address.ip()))?
    } else {
        let (name, mark) = snapshot.egress.unverified_node(node, &snapshot)?;
        (name.to_owned(), mark)
    };
    let deadline = Instant::now() + timeout;
    match snapshot
        .named
        .get(&name)
        .ok_or(io::ErrorKind::PermissionDenied)?
    {
        NamedOutbound::Socks5(proxy) => proxy
            .connect_until(&Target::Ip(address), mark, deadline)
            .map(|(stream, _)| Stream::Tcp(stream)),
        NamedOutbound::Vless(proxy) => {
            let connection =
                proxy.connect_until(&address.ip().to_string(), address.port(), mark, deadline)?;
            let (local, relay) = std::os::unix::net::UnixStream::pair()?;
            std::thread::Builder::new()
                .name("strict-control".into())
                .stack_size(128 * 1024)
                .spawn(move || {
                    let _ = connection.relay_dns(relay);
                })?;
            Ok(Stream::Unix(local))
        }
    }
}

fn with_stream<T>(
    stream: Stream,
    timeout: Duration,
    callback: impl FnOnce(&mut dyn ControlIo) -> io::Result<T>,
) -> io::Result<T> {
    match stream {
        Stream::Tcp(mut stream) => {
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            callback(&mut stream)
        }
        Stream::Unix(mut stream) => {
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            callback(&mut stream)
        }
    }
}
trait ControlIo: Read + Write {}
impl<T: Read + Write> ControlIo for T {}

pub fn verify_public_ip(
    outbounds: &Outbounds,
    node: &str,
    address: SocketAddr,
    path: &str,
) -> io::Result<std::net::IpAddr> {
    if path.len() > 1024
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let timeout = Duration::from_secs(3);
    let started = Instant::now();
    let stream = pinned_stream(outbounds, node, address, timeout, false)?;
    with_stream(stream, timeout, |stream| {
        write!(
            stream,
            "GET {path} HTTP/1.0\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        )?;
        stream.flush()?;
        let mut reply = Vec::with_capacity(1024);
        let mut buffer = [0; 512];
        loop {
            if started.elapsed() > timeout || reply.len() >= 8192 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let count = stream.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            reply.extend_from_slice(&buffer[..count]);
        }
        let text = std::str::from_utf8(&reply).map_err(|_| io::ErrorKind::InvalidData)?;
        let (headers, body) = text
            .split_once("\r\n\r\n")
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut fields = headers.lines().next().unwrap_or("").split_whitespace();
        if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")) || fields.next() != Some("200") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        body.trim()
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData.into())
    })
}

pub fn resolve_ipv4(
    outbounds: &Outbounds,
    node: &str,
    domain: &str,
    port: u16,
) -> io::Result<SocketAddr> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty()
        || domain.len() > 253
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let server = outbounds
        .strict_dns_server
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let id = u16::from_ne_bytes(rpc_platform::random_bytes::<2>()?);
    let query = rpc_dns::wire::build_query(id, domain, 1);
    let question = rpc_dns::wire::parse_query(&query).ok_or(io::ErrorKind::InvalidData)?;
    let reply = protected_dns(outbounds, node, server, &query)?;
    let (addresses, _) =
        rpc_dns::wire::bootstrap_ips(&reply, &question).ok_or(io::ErrorKind::HostUnreachable)?;
    addresses
        .into_iter()
        .find(|ip| ip.is_ipv4() && !ip.is_unspecified() && !ip.is_multicast())
        .map(|ip| SocketAddr::new(ip, port))
        .ok_or_else(|| io::ErrorKind::HostUnreachable.into())
}

pub fn protected_dns(
    outbounds: &Outbounds,
    node: &str,
    server: SocketAddr,
    packet: &[u8],
) -> io::Result<Vec<u8>> {
    dns_exchange(outbounds, node, server, packet, true)
}

pub fn probe_dns(
    outbounds: &Outbounds,
    node: &str,
    server: SocketAddr,
    packet: &[u8],
) -> io::Result<Vec<u8>> {
    dns_exchange(outbounds, node, server, packet, false)
}

fn dns_exchange(
    outbounds: &Outbounds,
    node: &str,
    server: SocketAddr,
    packet: &[u8],
    authorize: bool,
) -> io::Result<Vec<u8>> {
    if packet.len() > 4096 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let question = rpc_dns::wire::parse_query(packet).ok_or(io::ErrorKind::InvalidInput)?;
    let timeout = Duration::from_secs(3);
    let stream = pinned_stream(outbounds, node, server, timeout, authorize)?;
    with_stream(stream, timeout, |stream| {
        stream.write_all(&(packet.len() as u16).to_be_bytes())?;
        stream.write_all(packet)?;
        stream.flush()?;
        let mut size = [0; 2];
        stream.read_exact(&mut size)?;
        let size = u16::from_be_bytes(size) as usize;
        if !(12..=4096).contains(&size) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut reply = vec![0; size];
        stream.read_exact(&mut reply)?;
        if !rpc_dns::wire::response_matches(packet, &question, &reply)
            || !rpc_dns::wire::complete_response(&reply, &question, false)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(reply)
    })
}
