//! Bounded inspection of the first TLS ClientHello or HTTP/1 request.

use crate::copy_pool::{self, BUFFER_BYTES};
use crate::socks5::{Target, authority};
use std::io;
use std::net::{IpAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) enum Inspection {
    Pending,
    Unknown,
    Found {
        source: &'static str,
        domain: String,
    },
}

pub(crate) fn inspect(data: &[u8]) -> Inspection {
    let data = &data[..data.len().min(BUFFER_BYTES)];
    let result = match data.first() {
        None => Inspection::Pending,
        Some(22) => tls(data),
        Some(b) if b.is_ascii_alphabetic() => http(data),
        _ => Inspection::Unknown,
    };
    if matches!(result, Inspection::Pending) && data.len() == BUFFER_BYTES {
        Inspection::Unknown
    } else {
        result
    }
}

fn tls(mut data: &[u8]) -> Inspection {
    let mut joined: Option<Vec<u8>> = None;
    loop {
        let Some(header) = data.get(..5) else {
            return Inspection::Pending;
        };
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != 22 || header[1] != 3 || header[2] > 3 || len == 0 || len > BUFFER_BYTES - 5
        {
            return Inspection::Unknown;
        }
        let Some((record, rest)) = data[5..].split_at_checked(len) else {
            return Inspection::Pending;
        };
        let handshake = match &mut joined {
            Some(buf) => {
                buf.extend_from_slice(record);
                buf.as_slice()
            }
            None => record,
        };
        if handshake[0] != 1 {
            return Inspection::Unknown;
        }
        if let Some(header) = handshake.get(..4) {
            let len = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
            if len > BUFFER_BYTES - 9 {
                return Inspection::Unknown;
            }
            if let Some(body) = handshake.get(4..4 + len) {
                return found("sni", client_hello_sni(body));
            }
        }
        if rest.is_empty() {
            return Inspection::Pending;
        }
        if joined.is_none() {
            joined = Some(record.to_vec());
        }
        data = rest;
    }
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = data.split_at_checked(n)?;
    *data = rest;
    Some(head)
}

fn u16_be(data: &mut &[u8]) -> Option<usize> {
    Some(u16::from_be_bytes(take(data, 2)?.try_into().ok()?) as usize)
}

fn client_hello_sni(mut hello: &[u8]) -> Option<&str> {
    let legacy_version = take(&mut hello, 2)?;
    if legacy_version[0] != 3 || legacy_version[1] > 3 {
        return None;
    }
    take(&mut hello, 32)?;
    let session_len = take(&mut hello, 1)?[0] as usize;
    if session_len > 32 {
        return None;
    }
    take(&mut hello, session_len)?;
    let ciphers_len = u16_be(&mut hello)?;
    if ciphers_len == 0 || ciphers_len % 2 != 0 {
        return None;
    }
    take(&mut hello, ciphers_len)?;
    let compression_len = take(&mut hello, 1)?[0] as usize;
    if compression_len == 0 {
        return None;
    }
    take(&mut hello, compression_len)?;
    if u16_be(&mut hello)? != hello.len() {
        return None;
    }
    let mut name = None;
    while !hello.is_empty() {
        let kind = u16_be(&mut hello)?;
        let len = u16_be(&mut hello)?;
        let mut extension = take(&mut hello, len)?;
        if kind == 0 {
            if name.is_some()
                || u16_be(&mut extension)? != extension.len()
                || take(&mut extension, 1)?[0] != 0
            {
                return None;
            }
            let len = u16_be(&mut extension)?;
            if len != extension.len() {
                return None;
            }
            name = Some(std::str::from_utf8(extension).ok()?);
        }
    }
    name
}

fn http(data: &[u8]) -> Inspection {
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut slots);
    match request.parse(data) {
        Ok(httparse::Status::Partial) => return Inspection::Pending,
        Ok(httparse::Status::Complete(n)) => {
            if data[..n]
                .iter()
                .enumerate()
                .any(|(i, b)| *b == b'\n' && (i == 0 || data[i - 1] != b'\r'))
            {
                return Inspection::Unknown;
            }
        }
        Err(_) => return Inspection::Unknown,
    }
    if !request.path.is_some_and(|p| p.starts_with('/') || p == "*") {
        return Inspection::Unknown;
    }
    let mut hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let Some(value) = hosts.next().and_then(|h| std::str::from_utf8(h.value).ok()) else {
        return Inspection::Unknown;
    };
    if hosts.next().is_some() {
        return Inspection::Unknown;
    }
    match authority(value, Some(80)) {
        Some(Target::Domain(host, _)) => found("host", Some(&host)),
        _ => Inspection::Unknown,
    }
}

fn found(source: &'static str, host: Option<&str>) -> Inspection {
    let Some(host) = host else {
        return Inspection::Unknown;
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    let valid = host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if valid {
        Inspection::Found {
            source,
            domain: host.to_ascii_lowercase(),
        }
    } else {
        Inspection::Unknown
    }
}

pub(crate) fn peek(stream: &TcpStream, timeout: Duration) -> io::Result<Inspection> {
    if timeout.is_zero() {
        return Ok(Inspection::Unknown);
    }
    let original = stream.read_timeout()?;
    let deadline = Instant::now() + timeout;
    let result = peek_inner(stream, deadline);
    stream.set_read_timeout(original)?;
    result
}

fn peek_inner(stream: &TcpStream, deadline: Instant) -> io::Result<Inspection> {
    // Idle sockets wait for the first byte before borrowing a buffer.
    if timed_peek(stream, deadline, &mut [0])? == 0 {
        return Ok(Inspection::Unknown);
    }
    match copy_pool::borrow() {
        Some(mut buffer) => read_prefix(stream, deadline, buffer.as_mut()),
        None => read_prefix(stream, deadline, &mut [0; BUFFER_BYTES]),
    }
}

fn read_prefix(stream: &TcpStream, deadline: Instant, buf: &mut [u8]) -> io::Result<Inspection> {
    let mut previous = 0;
    loop {
        let n = timed_peek(stream, deadline, buf)?;
        if n == 0 {
            return Ok(Inspection::Unknown);
        }
        if n != previous {
            match inspect(&buf[..n]) {
                Inspection::Pending => previous = n,
                result => return Ok(result),
            }
        }
        // MSG_PEEK leaves a partial header readable. Yield until more input can arrive.
        thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(2)),
        );
    }
}

fn timed_peek(stream: &TcpStream, deadline: Instant, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(0);
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.peek(buf) {
            Ok(_) if Instant::now() >= deadline => return Ok(0),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(0);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_in_tls_12_and_13() {
        for packet in [
            include_bytes!("../../../fuzz/seeds/sniff/TLSv1_2").as_slice(),
            include_bytes!("../../../fuzz/seeds/sniff/TLSv1_3").as_slice(),
        ] {
            for n in 0..packet.len() {
                assert!(matches!(inspect(&packet[..n]), Inspection::Pending));
            }
            assert!(
                matches!(inspect(packet), Inspection::Found { source: "sni", domain } if domain == "fuzz.example")
            );
        }
    }

    #[test]
    fn http_requires_one_valid_domain_host_header() {
        assert!(matches!(
            inspect(b"GET / HTTP/1.1\r\nHost: WWW.Example.test.:8080\r\n\r\nnext"),
            Inspection::Found { source: "host", domain } if domain == "www.example.test"
        ));
        for data in [
            b"GET / HTTP/1.1\r\nHost: good.test\r\nHost: other.test\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
            b"GET / HTTP/1.1\nHost: good.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: -invalid.test\r\n\r\n",
        ] {
            assert!(matches!(inspect(data), Inspection::Unknown));
        }
    }
}
