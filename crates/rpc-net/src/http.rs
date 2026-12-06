//! HTTP/1.x forward proxy. CONNECT tunnels bytes; plain HTTP forwards one request.

use crate::inbound::{Credentials, Handshake};
use crate::socks5::{Target, authority};
use crate::{Mode, pump};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;

const HEADER_LIMIT: usize = 16 * 1024;
const HEADER_COUNT: usize = 64;

pub(crate) struct Request {
    pub target: Target,
    pub plain: Option<Plain>,
}

pub(crate) struct Plain {
    pub head: Vec<u8>,
    pub body_len: u64,
}

pub(crate) const BAD_REQUEST: &str = "400 Bad Request";
const AUTH_REQUIRED: &str = "407 Proxy Authentication Required";
const TIMEOUT: &str = "408 Request Timeout";
const UNSUPPORTED_BODY: &str = "501 Not Implemented";
const TOO_LARGE: &str = "431 Request Header Fields Too Large";

pub(crate) fn accept(
    stream: &mut TcpStream,
    auth: Option<&Credentials>,
) -> Result<Request, &'static str> {
    let mut handshake = Handshake::new(stream);
    let head = read_head(&mut handshake)?;
    handshake.finish().map_err(|_| BAD_REQUEST)?;
    parse(&head, auth)
}

fn read_head(stream: &mut Handshake<'_>) -> Result<Vec<u8>, &'static str> {
    let io_status = |err: io::Error| match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => TIMEOUT,
        _ => BAD_REQUEST,
    };
    let mut head = Vec::new();
    let mut buf = [0; 2048];
    while head.len() < HEADER_LIMIT {
        let start = head.len();
        let available = (HEADER_LIMIT - start).min(buf.len());
        let n = match stream.peek(&mut buf[..available]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result.map_err(io_status)?,
        };
        if n == 0 {
            return Err(BAD_REQUEST);
        }
        head.extend_from_slice(&buf[..n]);
        let end = head[start.saturating_sub(3)..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|offset| start.saturating_sub(3) + offset + 4);
        // Consume headers only. Early TLS data or a request body may already be queued.
        let consume = end.unwrap_or(head.len()) - start;
        stream.read_exact(&mut buf[..consume]).map_err(io_status)?;
        if let Some(end) = end {
            head.truncate(end);
            return Ok(head);
        }
    }
    Err(TOO_LARGE)
}

fn parse(head: &[u8], auth: Option<&Credentials>) -> Result<Request, &'static str> {
    // httparse accepts bare LF, which different HTTP peers can interpret differently.
    if head
        .iter()
        .enumerate()
        .any(|(i, b)| *b == b'\n' && (i == 0 || head[i - 1] != b'\r'))
    {
        return Err(BAD_REQUEST);
    }
    let mut slots = [httparse::EMPTY_HEADER; HEADER_COUNT];
    let mut req = httparse::Request::new(&mut slots);
    match req.parse(head) {
        Ok(httparse::Status::Complete(n)) if n == head.len() => {}
        Err(httparse::Error::TooManyHeaders) => return Err(TOO_LARGE),
        _ => return Err(BAD_REQUEST),
    }
    let method = req.method.ok_or(BAD_REQUEST)?;
    let uri = req.path.ok_or(BAD_REQUEST)?;
    if uri
        .bytes()
        .any(|b| !b.is_ascii_graphic() || matches!(b, b'#' | b'\\'))
    {
        return Err(BAD_REQUEST);
    }
    let mut authorization = None;
    let mut body_len = None;
    let mut transfer_encoding = false;
    let mut hop = Vec::new();
    for header in req.headers.iter() {
        let eq = |name| header.name.eq_ignore_ascii_case(name);
        if eq("proxy-authorization") {
            if authorization.replace(header.value).is_some() {
                return Err(BAD_REQUEST);
            }
        } else if eq("content-length") {
            let len = header.value;
            if len.is_empty() || !len.iter().all(u8::is_ascii_digit) || body_len.is_some() {
                return Err(BAD_REQUEST);
            }
            body_len = Some(
                std::str::from_utf8(len)
                    .map_err(|_| BAD_REQUEST)?
                    .parse::<u64>()
                    .map_err(|_| BAD_REQUEST)?,
            );
        } else if eq("transfer-encoding") {
            transfer_encoding = true;
        } else if eq("connection") {
            let value = std::str::from_utf8(header.value).map_err(|_| BAD_REQUEST)?;
            hop.extend(value.split(',').map(str::trim).filter(|s| !s.is_empty()));
        }
    }
    if let Some(auth) = auth
        && !authorization.is_some_and(|value| authenticate(value, auth))
    {
        return Err(AUTH_REQUIRED);
    }
    if transfer_encoding {
        return Err(if body_len.is_some() || method == "CONNECT" {
            BAD_REQUEST
        } else {
            UNSUPPORTED_BODY
        });
    }
    if method == "CONNECT" {
        if body_len.unwrap_or(0) != 0 {
            return Err(BAD_REQUEST);
        }
        return Ok(Request {
            target: authority(uri, None).ok_or(BAD_REQUEST)?,
            plain: None,
        });
    }
    let uri = uri
        .get(7..)
        .filter(|_| uri.as_bytes()[..7].eq_ignore_ascii_case(b"http://"))
        .ok_or(BAD_REQUEST)?;
    let (host, rest) = uri.split_at(uri.find(['/', '?']).unwrap_or(uri.len()));
    let target = authority(host, Some(80)).ok_or(BAD_REQUEST)?;
    let path_prefix = match rest.as_bytes().first() {
        None if method == "OPTIONS" => "*",
        None | Some(b'?') => "/",
        _ => "",
    };
    let mut forwarded = Vec::with_capacity(head.len());
    write!(
        forwarded,
        "{method} {path_prefix}{rest} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
    )
    .unwrap();
    if let Some(n) = body_len {
        write!(forwarded, "Content-Length: {n}\r\n").unwrap();
    }
    for header in req.headers.iter() {
        let omitted = [
            "host",
            "content-length",
            "connection",
            "proxy-connection",
            "proxy-authorization",
            "proxy-authenticate",
            "keep-alive",
            "te",
            "trailer",
            "upgrade",
        ];
        if omitted
            .iter()
            .chain(hop.iter())
            .any(|name| header.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        write!(forwarded, "{}: ", header.name).unwrap();
        forwarded.extend_from_slice(header.value);
        forwarded.extend_from_slice(b"\r\n");
    }
    forwarded.extend_from_slice(b"\r\n");
    Ok(Request {
        target,
        plain: Some(Plain {
            head: forwarded,
            body_len: body_len.unwrap_or(0),
        }),
    })
}

fn authenticate(value: &[u8], auth: &Credentials) -> bool {
    let Some(value) = std::str::from_utf8(value).ok() else {
        return false;
    };
    let Some((scheme, token)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return false;
    }
    let mut decoded = [0; 513];
    let Ok(n) = STANDARD.decode_slice(token.trim(), &mut decoded) else {
        return false;
    };
    let data = &decoded[..n];
    let Some(colon) = data.iter().position(|&b| b == b':') else {
        return false;
    };
    auth.matches(&data[..colon], &data[colon + 1..])
}

pub(crate) fn fail(stream: &mut TcpStream, status: &str) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n"
    )?;
    if status == AUTH_REQUIRED {
        stream.write_all(b"Proxy-Authenticate: Basic realm=\"rpx\", charset=\"UTF-8\"\r\n")?;
    }
    stream.write_all(b"\r\n")
}

pub(crate) fn relay_plain(
    client: TcpStream,
    mut up: TcpStream,
    mode: Mode,
    plain: Plain,
) -> io::Result<(u64, u64)> {
    up.write_all(&plain.head)?;
    let head_len = plain.head.len() as u64;
    let response_client = client.try_clone()?;
    let cancel_upload = if plain.body_len == 0 {
        None
    } else {
        Some(up.try_clone()?)
    };
    let upload = if plain.body_len == 0 {
        None
    } else {
        let mut c = client.try_clone()?;
        let mut u = up.try_clone()?;
        Some(
            thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn(move || {
                    let out = crate::copy_pool::copy(&mut c, &mut u, plain.body_len);
                    if !matches!(out, Ok(n) if n == plain.body_len) {
                        let _ = u.shutdown(Shutdown::Write);
                    }
                    out
                })?,
        )
    };
    let down = pump(up, response_client, mode, None, None);
    let _ = client.shutdown(Shutdown::Read);
    if let Some(up) = cancel_upload {
        let _ = up.shutdown(Shutdown::Write);
    }
    let body_bytes = match upload {
        Some(h) => h
            .join()
            .map_err(|_| io::Error::other("HTTP upload panicked"))??,
        None => 0,
    };
    Ok((head_len + body_bytes, down?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_origin_request_and_removes_proxy_and_connection_fields() {
        let auth = Credentials::parse("one:two\n").unwrap();
        let request = parse(
            b"POST http://news.test:8080?x=1 HTTP/1.1\r\nHost: misleading.test\r\nConnection: x-local\r\nX-Local: a\r\nProxy-Authorization: Basic b25lOnR3bw==\r\nContent-Length: 4\r\nX-End-To-End: z\r\n\r\n",
            Some(&auth),
        ).unwrap();
        assert_eq!(request.target, Target::Domain("news.test".into(), 8080));
        let plain = request.plain.unwrap();
        assert_eq!(plain.body_len, 4);
        assert_eq!(plain.head, b"POST /?x=1 HTTP/1.1\r\nHost: news.test:8080\r\nConnection: close\r\nContent-Length: 4\r\nX-End-To-End: z\r\n\r\n");
    }

    #[test]
    fn checks_auth_authority_and_body_framing() {
        let auth = Credentials::parse("one:two").unwrap();
        assert_eq!(
            parse(b"CONNECT host.test:443 HTTP/1.1\r\n\r\n", Some(&auth)).err(),
            Some(AUTH_REQUIRED)
        );
        assert_eq!(
            parse(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n", None)
                .unwrap()
                .target,
            Target::Ip("[::1]:443".parse().unwrap())
        );
        for req in [
            "CONNECT user@host.test:443 HTTP/1.1\r\n\r\n",
            "CONNECT host.test:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
            "POST http://host.test/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            "POST http://host.test/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            "GET http://host.test/ HTTP/1.1\nHost: host.test\r\n\r\n",
        ] {
            assert_eq!(parse(req.as_bytes(), None).err(), Some(BAD_REQUEST));
        }
    }
}
