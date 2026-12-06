//! Strict TLS DNS upstreams with bounded persistent connections.

use crate::{server, wire};
use bytes::Bytes;
use http::{Request, Uri, header};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{
    self, ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};

const CONNECTIONS: usize = 2;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_MESSAGE: usize = u16::MAX as usize;
const CONTENT_TYPE: &str = "application/dns-message";

pub enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

pub type Dial = Arc<dyn Fn(SocketAddr, Instant) -> io::Result<Stream> + Send + Sync>;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

type Tls = tokio_rustls::client::TlsStream<Box<dyn Io>>;

#[derive(Clone, Debug)]
pub struct Endpoint {
    host: String,
    port: u16,
    doh: Option<Uri>,
}

impl Endpoint {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let uri: Uri = value.parse().map_err(|_| "invalid DNS upstream URI")?;
        let authority = uri.authority().ok_or("DNS upstream needs a host")?;
        if authority.as_str().contains('@') {
            return Err("DNS upstream URI cannot contain credentials");
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        ServerName::try_from(host.clone()).map_err(|_| "invalid DNS upstream TLS name")?;
        let raw_port = if let Some(ipv6) = authority.as_str().strip_prefix('[') {
            let (_, suffix) = ipv6.split_once(']').ok_or("invalid DNS upstream address")?;
            if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .ok_or("invalid DNS upstream port")?,
                )
            }
        } else {
            authority.as_str().split_once(':').map(|(_, port)| port)
        };
        let explicit_port = raw_port
            .map(|s| {
                s.parse::<u16>()
                    .ok()
                    .filter(|n| *n != 0)
                    .ok_or("invalid DNS upstream port")
            })
            .transpose()?;
        let (default_port, doh) = match uri.scheme_str() {
            Some("tls") if uri.path_and_query().is_none_or(|p| p.as_str() == "/") => (853, None),
            Some("https") => {
                let uri = if value
                    .split_once("://")
                    .is_some_and(|(_, rest)| !rest.contains(['/', '?']))
                {
                    Uri::builder()
                        .scheme("https")
                        .authority(authority.clone())
                        .path_and_query("/dns-query")
                        .build()
                        .map_err(|_| "invalid DoH URI")?
                } else {
                    uri
                };
                (443, Some(uri))
            }
            _ => return Err("DNS upstream must be tls://host[:port] or https://host[:port]/path"),
        };
        let port = explicit_port.unwrap_or(default_port);
        Ok(Self { host, port, doh })
    }

    pub fn ip(&self) -> Option<SocketAddr> {
        self.host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }
}

enum Session {
    Dot(Box<Tls>),
    Doh(h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>),
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Self::Doh(_, driver) = self {
            driver.abort();
        }
    }
}

#[derive(Default)]
struct IdlePool {
    sessions: Mutex<Vec<(Instant, Session)>>,
    changed: Notify,
}

impl IdlePool {
    fn take(&self) -> Option<Session> {
        let mut sessions = self.sessions.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|(expires, _)| *expires > now);
        sessions.pop().map(|(_, session)| session)
    }

    fn put(&self, session: Session) {
        self.sessions
            .lock()
            .unwrap()
            .push((Instant::now() + IDLE_TIMEOUT, session));
        self.changed.notify_one();
    }

    async fn sweep(&self) {
        loop {
            let next = {
                let mut sessions = self.sessions.lock().unwrap();
                let now = Instant::now();
                sessions.retain(|(expires, _)| *expires > now);
                sessions.iter().map(|(expires, _)| *expires).min()
            };
            if let Some(next) = next {
                // A notification can move the deadline. The permit survives a notification
                // that arrives between releasing the lock and starting to wait.
                let _ = tokio::time::timeout_at(next.into(), self.changed.notified()).await;
            } else {
                self.changed.notified().await;
            }
        }
    }
}

pub struct EncryptedUpstream {
    runtime: Runtime,
    slots: Semaphore,
    pool: Arc<IdlePool>,
    endpoint: Endpoint,
    tls: TlsConnector,
    bootstrap: Option<SocketAddr>,
    resolved: Mutex<Option<(Instant, Vec<SocketAddr>)>>,
    dial: Dial,
    mark: u32,
}

impl EncryptedUpstream {
    pub fn new(
        endpoint: Endpoint,
        bootstrap: Option<SocketAddr>,
        ca_file: Option<&Path>,
        dial: Dial,
        mark: u32,
    ) -> io::Result<Self> {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = ca_file {
            let certs = CertificateDer::pem_file_iter(path).map_err(io::Error::other)?;
            let mut count = 0;
            for cert in certs {
                roots
                    .add(cert.map_err(io::Error::other)?)
                    .map_err(io::Error::other)?;
                count += 1;
            }
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DNS CA file contains no certificate",
                ));
            }
        }
        // The router's mipsel target uses the ring backend.
        #[allow(deprecated)]
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        if endpoint.doh.is_some() {
            config.alpn_protocols = vec![b"h2".to_vec()];
        }
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_io()
            .enable_time()
            .build()?;
        let pool = Arc::new(IdlePool::default());
        let idle = pool.clone();
        runtime.spawn(async move { idle.sweep().await });
        Ok(Self {
            runtime,
            slots: Semaphore::new(CONNECTIONS),
            pool,
            endpoint,
            tls: TlsConnector::from(Arc::new(config)),
            bootstrap,
            resolved: Mutex::new(None),
            dial,
            mark,
        })
    }

    pub(crate) fn exchange(
        &self,
        req: &[u8],
        q: &wire::Question,
        timeout: Duration,
    ) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let _slot = self
            .runtime
            .block_on(async {
                tokio::time::timeout_at(deadline.into(), self.slots.acquire()).await
            })
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        // One retry on a stale pooled socket. Never retry by changing route or transport.
        if let Some(mut session) = self.pool.take()
            && let Ok(response) = self.query(&mut session, req, q, deadline)
        {
            self.pool.put(session);
            return Ok(response);
        }
        let mut session = self.connect(deadline)?;
        let response = self.query(&mut session, req, q, deadline)?;
        self.pool.put(session);
        Ok(response)
    }

    fn query(
        &self,
        session: &mut Session,
        req: &[u8],
        q: &wire::Question,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let (mut response, age) = self
            .runtime
            .block_on(async {
                tokio::time::timeout_at(deadline.into(), async {
                    match session {
                        Session::Dot(stream) => {
                            dot_query(stream, req).await.map(|response| (response, 0))
                        }
                        Session::Doh(sender, _) => {
                            doh_query(sender, self.endpoint.doh.as_ref().unwrap(), req).await
                        }
                    }
                })
                .await
            })
            .map_err(io::Error::other)??;
        if self.endpoint.doh.is_some() && response.get(..2) == Some(&[0, 0]) {
            response[..2].copy_from_slice(&req[..2]);
        }
        if !wire::response_matches(req, q, &response)
            || response[2] & 2 != 0
            || !wire::complete_response(&response, q, req.len() > q.end)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid encrypted DNS reply",
            ));
        }
        wire::apply_http_age(&mut response, q, age)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DoH TTLs"))?;
        Ok(response)
    }

    fn connect(&self, deadline: Instant) -> io::Result<Session> {
        let addresses = self.addresses(deadline)?;
        let mut last = io::ErrorKind::HostUnreachable.into();
        for address in addresses {
            let stream = match (self.dial)(address, deadline) {
                Ok(stream) => stream,
                Err(err) => {
                    last = err;
                    continue;
                }
            };
            let name =
                ServerName::try_from(self.endpoint.host.clone()).map_err(io::Error::other)?;
            let result = self.runtime.block_on(async {
                tokio::time::timeout_at(deadline.into(), async {
                    let stream: Box<dyn Io> = match stream {
                        Stream::Tcp(stream) => {
                            stream.set_nonblocking(true)?;
                            Box::new(tokio::net::TcpStream::from_std(stream)?)
                        }
                        Stream::Unix(stream) => {
                            stream.set_nonblocking(true)?;
                            Box::new(tokio::net::UnixStream::from_std(stream)?)
                        }
                    };
                    let tls = self.tls.connect(name, stream).await?;
                    if self.endpoint.doh.is_none() {
                        return Ok(Session::Dot(Box::new(tls)));
                    }
                    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                        return Err(io::Error::other("DoH upstream did not negotiate HTTP/2"));
                    }
                    let (sender, connection) = h2::client::Builder::new()
                        .enable_push(false)
                        .max_header_list_size(16 * 1024)
                        .handshake::<_, Bytes>(tls)
                        .await
                        .map_err(io::Error::other)?;
                    let driver = tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    Ok(Session::Doh(sender, driver))
                })
                .await
                .map_err(io::Error::other)?
            });
            match result {
                Ok(session) => return Ok(session),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn addresses(&self, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        if let Some(address) = self.endpoint.ip() {
            return Ok(vec![address]);
        }
        if let Some((expires, addresses)) = &*self.resolved.lock().unwrap()
            && *expires > Instant::now()
        {
            return Ok(addresses.clone());
        }
        let server = self.bootstrap.ok_or_else(|| {
            io::Error::other("DNS upstream hostname requires a bootstrap resolver")
        })?;
        let mut addresses = Vec::new();
        let mut ttl = 300;
        for qtype in [1, 28] {
            let deadline = deadline.min(Instant::now() + Duration::from_millis(350));
            let mut id = [0; 2];
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider()
                .secure_random
                .fill(&mut id)
                .map_err(|_| io::Error::other("bootstrap DNS random source unavailable"))?;
            let req = wire::build_query(u16::from_be_bytes(id), &self.endpoint.host, qtype);
            let q = wire::parse_query(&req)
                .ok_or_else(|| io::Error::other("invalid bootstrap hostname"))?;
            if let Some(response) =
                server::forward_plain(server, &req, &q, self.mark, false, deadline)
                && let Some((ips, lifetime)) = wire::bootstrap_ips(&response, &q)
            {
                ttl = ttl.min(lifetime);
                addresses.extend(
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, self.endpoint.port)),
                );
            }
        }
        if addresses.is_empty() {
            return Err(io::ErrorKind::HostUnreachable.into());
        }
        *self.resolved.lock().unwrap() = Some((
            Instant::now() + Duration::from_secs(ttl.into()),
            addresses.clone(),
        ));
        Ok(addresses)
    }
}

async fn dot_query(tls: &mut Tls, req: &[u8]) -> io::Result<Vec<u8>> {
    tls.write_u16(u16::try_from(req.len()).map_err(|_| io::ErrorKind::InvalidInput)?)
        .await?;
    tls.write_all(req).await?;
    tls.flush().await?;
    let mut reply = vec![0; tls.read_u16().await? as usize];
    tls.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn doh_query(
    sender: &mut h2::client::SendRequest<Bytes>,
    uri: &Uri,
    req: &[u8],
) -> io::Result<(Vec<u8>, u32)> {
    let request = Request::post(uri.clone())
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .header(header::ACCEPT, CONTENT_TYPE)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_LENGTH, req.len())
        .body(())
        .map_err(io::Error::other)?;
    let mut ready = sender.clone().ready().await.map_err(io::Error::other)?;
    let (response, mut body) = ready
        .send_request(request, false)
        .map_err(io::Error::other)?;
    let mut query = req.to_vec();
    query[..2].fill(0);
    body.send_data(Bytes::from(query), true)
        .map_err(io::Error::other)?;
    let response = response.await.map_err(io::Error::other)?;
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !response.status().is_success()
        || !content_type.is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(CONTENT_TYPE)
        })
    {
        return Err(io::Error::other("invalid DoH status or content type"));
    }
    let age = response
        .headers()
        .get(header::AGE)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .map(|age| age.min(u32::MAX as u64) as u32)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DoH Age"))
        })
        .transpose()?
        .unwrap_or(0);
    let mut body = response.into_body();
    let mut reply = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        if reply.len() + chunk.len() > MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized DoH reply",
            ));
        }
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(io::Error::other)?;
        reply.extend_from_slice(&chunk);
    }
    if reply.get(..2) != Some(&[0, 0]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH reply ID mismatch",
        ));
    }
    Ok((reply, age))
}
