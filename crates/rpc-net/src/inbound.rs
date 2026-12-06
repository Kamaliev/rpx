use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

#[derive(Debug)]
pub struct Credentials {
    user: Secret<Vec<u8>>,
    password: Secret<Vec<u8>>,
}

impl Credentials {
    /// Reads one username:password pair. A final LF or CRLF is optional.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let text = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        let (user, password) = text.split_once(':').ok_or("expected username:password")?;
        Self::new(user, password)
    }

    pub(crate) fn new(user: &str, password: &str) -> Result<Self, &'static str> {
        if [user, password]
            .iter()
            .any(|s| s.is_empty() || s.len() > 255 || s.chars().any(char::is_control))
        {
            return Err(
                "username and password must each be 1–255 bytes without control characters",
            );
        }
        Ok(Self {
            user: Secret::new(user.as_bytes().to_vec()),
            password: Secret::new(password.as_bytes().to_vec()),
        })
    }

    pub(crate) fn matches(&self, user: &[u8], password: &[u8]) -> bool {
        bool::from(self.user.expose().ct_eq(user) & self.password.expose().ct_eq(password))
    }

    pub(crate) fn parts(&self) -> (&[u8], &[u8]) {
        (self.user.expose(), self.password.expose())
    }
}

/// One deadline for the entire handshake, including partial reads and writes.
pub(crate) struct Handshake<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl<'a> Handshake<'a> {
    pub fn new(stream: &'a mut TcpStream) -> Self {
        Self::until(stream, Instant::now() + Duration::from_secs(5))
    }

    pub fn until(stream: &'a mut TcpStream, deadline: Instant) -> Self {
        Self { stream, deadline }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }

    pub fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.peek(buf)
    }

    pub fn finish(self) -> io::Result<()> {
        self.stream.set_read_timeout(None)?;
        self.stream.set_write_timeout(None)
    }
}

impl Read for Handshake<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for Handshake<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
use crate::security::Secret;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_debug_does_not_expose_user_or_password() {
        let credentials = Credentials::parse("alice:top-secret").unwrap();
        let debug = format!("{credentials:?}");
        assert_eq!(
            debug,
            "Credentials { user: [REDACTED], password: [REDACTED] }"
        );
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("top-secret"));
    }
}
