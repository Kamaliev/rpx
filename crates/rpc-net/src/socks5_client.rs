//! SOCKS5 TCP outbound with remote domain resolution and optional RFC 1929 authentication.

use crate::inbound::{Credentials, Handshake};
use crate::socks5::{Target, authority, connect_direct_until, read_target, write_target};
use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(target_os = "linux")]
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Socks5Client {
    server: Target,
    auth: Option<std::sync::Arc<Credentials>>,
}

impl Socks5Client {
    pub fn parse_link(link: &str) -> Result<Self, &'static str> {
        let endpoint = link
            .trim()
            .strip_prefix("socks5://")
            .or_else(|| link.trim().strip_prefix("socks5h://"))
            .ok_or("expected socks5:// or socks5h://")?;
        let (auth, endpoint) = match endpoint.rsplit_once('@') {
            Some((userinfo, endpoint)) => {
                let (user, password) = userinfo
                    .split_once(':')
                    .ok_or("expected SOCKS5 username:password")?;
                let user = decode(user)?;
                let password = decode(password)?;
                (
                    Some(std::sync::Arc::new(Credentials::new(&user, &password)?)),
                    endpoint,
                )
            }
            None => (None, endpoint),
        };
        let server = authority(endpoint, None).ok_or("invalid SOCKS5 server address")?;
        Ok(Self { server, auth })
    }

    pub fn server(&self) -> &Target {
        &self.server
    }

    pub(crate) fn connect(&self, target: &Target, mark: u32) -> io::Result<(TcpStream, Target)> {
        self.connect_until(target, mark, Instant::now() + Duration::from_secs(15))
    }

    pub(crate) fn connect_until(
        &self,
        target: &Target,
        mark: u32,
        deadline: Instant,
    ) -> io::Result<(TcpStream, Target)> {
        self.request(1, target, mark, deadline)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn associate_udp(&self, mark: u32) -> io::Result<(TcpStream, UdpSocket)> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let (control, bound) =
            self.request(3, &Target::Ip(([0, 0, 0, 0], 0).into()), mark, deadline)?;
        let relay = match bound {
            Target::Ip(mut addr) => {
                if addr.ip().is_unspecified() {
                    addr.set_ip(control.peer_addr()?.ip());
                }
                addr
            }
            Target::Domain(host, port) => (host.as_str(), port)
                .to_socket_addrs()?
                .next()
                .ok_or(io::ErrorKind::HostUnreachable)?,
        };
        if relay.port() == 0 || relay.ip().is_unspecified() || relay.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 UDP relay address",
            ));
        }
        let socket = rpc_platform::udp_outbound(relay, mark)?;
        socket.connect(relay)?;
        socket.set_nonblocking(true)?;
        Ok((control, socket))
    }

    fn request(
        &self,
        command: u8,
        target: &Target,
        mark: u32,
        deadline: Instant,
    ) -> io::Result<(TcpStream, Target)> {
        let mut req = vec![5, command, 0];
        write_target(&mut req, target)?;
        let mut stream = connect_direct_until(
            &self.server,
            mark,
            deadline.min(Instant::now() + Duration::from_secs(10)),
        )?;
        let mut s = Handshake::until(
            &mut stream,
            deadline.min(Instant::now() + Duration::from_secs(5)),
        );
        let method = if self.auth.is_some() { 2 } else { 0 };
        s.write_all(&[5, 1, method])?;
        let mut choice = [0; 2];
        s.read_exact(&mut choice)?;
        if choice != [5, method] {
            return Err(io::Error::other(
                "SOCKS5 upstream rejected the authentication method",
            ));
        }
        if let Some(auth) = &self.auth {
            let (user, password) = auth.parts();
            let mut auth_request = Vec::with_capacity(user.len() + password.len() + 3);
            auth_request.extend_from_slice(&[1, user.len() as u8]);
            auth_request.extend_from_slice(user);
            auth_request.push(password.len() as u8);
            auth_request.extend_from_slice(password);
            s.write_all(&auth_request)?;
            s.read_exact(&mut choice)?;
            if choice != [1, 0] {
                return Err(io::Error::other("SOCKS5 upstream authentication failed"));
            }
        }
        s.write_all(&req)?;
        let mut reply = [0; 4];
        s.read_exact(&mut reply)?;
        if reply[0] != 5 || reply[2] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 upstream reply",
            ));
        }
        if reply[1] != 0 {
            let kind = match reply[1] {
                2 => io::ErrorKind::PermissionDenied,
                3 => io::ErrorKind::NetworkUnreachable,
                4 => io::ErrorKind::HostUnreachable,
                5 => io::ErrorKind::ConnectionRefused,
                6 => io::ErrorKind::TimedOut,
                7 | 8 => io::ErrorKind::Unsupported,
                _ => io::ErrorKind::Other,
            };
            return Err(io::Error::new(
                kind,
                format!(
                    "SOCKS5 upstream command {command} failed (reply {})",
                    reply[1]
                ),
            ));
        }
        let bound = read_target(&mut s, reply[3])?;
        s.finish()?;
        Ok((stream, bound))
    }
}

fn decode(value: &str) -> Result<String, &'static str> {
    let mut bytes = value.bytes();
    let mut decoded = Vec::new();
    let hex = |b: Option<u8>| {
        b.and_then(|b| (b as char).to_digit(16))
            .ok_or("invalid SOCKS5 credential escape")
    };
    while let Some(b) = bytes.next() {
        let b = match b {
            b'%' => (hex(bytes.next())? * 16 + hex(bytes.next())?) as u8,
            b'@' | b'/' | b'?' | b'#' => {
                return Err("escape reserved characters in SOCKS5 credentials");
            }
            _ => b,
        };
        decoded.push(b);
    }
    String::from_utf8(decoded).map_err(|_| "SOCKS5 credentials must be UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_with_credentials_without_exposing_them_in_endpoint() {
        let client = Socks5Client::parse_link("socks5://user:%40secret@[::1]:1080").unwrap();
        assert_eq!(client.server().to_string(), "[::1]:1080");
        assert!(client.auth.unwrap().matches(b"user", b"@secret"));
        assert!(Socks5Client::parse_link("socks5://user:%ZZ@host.test:1080").is_err());
        assert!(Socks5Client::parse_link("socks5://host.test:0").is_err());
    }
}
