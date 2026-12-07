//! OS-specific code. All `unsafe` in the workspace lives here.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

pub mod strict;

#[cfg(target_os = "linux")]
pub fn try_lock_inherited_fd(fd: std::os::fd::RawFd) -> io::Result<bool> {
    // The calling shell keeps its copy of this open file description. The
    // lock therefore outlives this helper and is released when the shell closes it.
    loop {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::WouldBlock => return Ok(false),
            io::ErrorKind::Interrupted => continue,
            _ => return Err(error),
        }
    }
}

pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    #[cfg(target_os = "linux")]
    {
        let mut bytes = [0; N];
        let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), N, 0) };
        if n == N as isize {
            Ok(bytes)
        } else if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "short getrandom",
            ))
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut bytes = [0; N];
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(bytes)
    }
}

pub fn neighbor_devices() -> io::Result<std::collections::HashMap<std::net::IpAddr, String>> {
    let output = std::process::Command::new("ip")
        .args(["-o", "neigh", "show"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ip neigh show exited with {}",
            output.status
        )));
    }
    parse_neighbor_devices(&String::from_utf8_lossy(&output.stdout))
}

fn parse_neighbor_devices(
    output: &str,
) -> io::Result<std::collections::HashMap<std::net::IpAddr, String>> {
    let mut devices = std::collections::HashMap::new();
    for line in output.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(ip) = fields.first().and_then(|value| value.parse().ok()) else {
            continue;
        };
        let Some(position) = fields.iter().position(|value| *value == "lladdr") else {
            continue;
        };
        let Some(mac) = fields.get(position + 1) else {
            continue;
        };
        let state = fields.last().copied().unwrap_or("");
        if !matches!(state, "FAILED" | "INCOMPLETE" | "NOARP") {
            devices.insert(ip, mac.to_ascii_lowercase());
        }
    }
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::parse_neighbor_devices;

    #[test]
    fn parses_arp_and_ndp_entries_and_skips_failed_neighbors() {
        let devices = parse_neighbor_devices(
            "192.0.2.2 dev br0 lladdr AA:BB:CC:DD:EE:FF REACHABLE\n\
             2001:db8::2 dev br0 lladdr 00:11:22:33:44:55 STALE\n\
             192.0.2.3 dev br0 FAILED\n",
        )
        .unwrap();
        assert_eq!(
            devices[&"192.0.2.2".parse::<std::net::IpAddr>().unwrap()],
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(
            devices[&"2001:db8::2".parse::<std::net::IpAddr>().unwrap()],
            "00:11:22:33:44:55"
        );
        assert_eq!(devices.len(), 2);
    }
}

pub fn mark_socket(socket: &impl std::os::fd::AsFd, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return socket2::SockRef::from(socket).set_mark(mark);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_MARK requires Linux",
        ))
    }
}

pub fn connect_tcp(addr: SocketAddr, timeout: Duration, mark: u32) -> io::Result<TcpStream> {
    if mark == 0 {
        return TcpStream::connect_timeout(&addr, timeout);
    }
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        None,
    )?;
    mark_socket(&sock, mark)?;
    sock.connect_timeout(&addr.into(), timeout)?;
    Ok(sock.into())
}

pub fn bind_udp(addr: SocketAddr, mark: u32) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(addr)?;
    mark_socket(&sock, mark)?;
    Ok(sock)
}

/// Binds both DNS transports to the chosen LAN device before receiving any traffic.
pub fn dns_listeners(
    addr: SocketAddr,
    device: Option<&str>,
    mark: u32,
) -> io::Result<(UdpSocket, std::net::TcpListener)> {
    use socket2::{Domain, Socket, Type};
    if device.is_none() && !addr.ip().to_canonical().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-loopback DNS requires dns-interface",
        ));
    }

    let bind = |ty, addr: SocketAddr| -> io::Result<Socket> {
        let socket = Socket::new(Domain::for_address(addr), ty, None)?;
        if let Some(device) = device {
            #[cfg(target_os = "linux")]
            socket.bind_device(Some(device.as_bytes()))?;
            #[cfg(not(target_os = "linux"))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("DNS interface {device:?} requires Linux"),
            ));
        }
        mark_socket(&socket, mark)?;
        if ty == Type::STREAM {
            socket.set_reuse_address(true)?;
        }
        socket.bind(&addr.into())?;
        Ok(socket)
    };
    let udp: UdpSocket = bind(Type::DGRAM, addr)?.into();
    let tcp = bind(Type::STREAM, udp.local_addr()?)?;
    tcp.listen(32)?;
    Ok((udp, tcp.into()))
}

pub fn proxy_listener(
    address: impl std::net::ToSocketAddrs,
    interface: Option<&str>,
) -> io::Result<TcpListener> {
    #[cfg(not(target_os = "linux"))]
    if interface.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface-bound proxy listeners require Linux",
        ));
    }
    let mut failure = io::ErrorKind::AddrNotAvailable.into();
    for address in address.to_socket_addrs()? {
        match admin_listener(address, interface) {
            Ok(listener) => return Ok(listener),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

pub fn admin_listener(address: SocketAddr, interface: Option<&str>) -> io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
        socket.set_reuse_address(true)?;
        if let Some(interface) = interface {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
        socket.bind(&address.into())?;
        socket.listen(64)?;
        Ok(socket.into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = interface;
        TcpListener::bind(address)
    }
}

pub fn udp_outbound(dst: SocketAddr, mark: u32) -> io::Result<UdpSocket> {
    let ip = if dst.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    bind_udp(SocketAddr::new(ip, 0), mark)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpIntercept {
    Tproxy,
    Redirect,
}

impl TcpIntercept {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tproxy => "tproxy",
            Self::Redirect => "redirect",
        }
    }

    pub fn destination(self, stream: &TcpStream) -> io::Result<SocketAddr> {
        match self {
            Self::Tproxy => original_dst(stream),
            #[cfg(target_os = "linux")]
            Self::Redirect => linux::redirect_destination(stream),
            #[cfg(not(target_os = "linux"))]
            Self::Redirect => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

#[cfg(target_os = "linux")]
pub mod udp;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::fd::AsRawFd;

    pub fn set_ip_transparent(fd: &impl AsRawFd, addr: SocketAddr) -> io::Result<()> {
        let (level, option) = if addr.is_ipv4() {
            (libc::SOL_IP, libc::IP_TRANSPARENT)
        } else {
            (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
        };
        set_socket_flag(fd, level, option)
    }

    pub fn set_socket_flag(
        fd: &impl AsRawFd,
        level: libc::c_int,
        option: libc::c_int,
    ) -> io::Result<()> {
        let one: libc::c_int = 1;
        let r = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                level,
                option,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as u32,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn redirect_destination(stream: &TcpStream) -> io::Result<SocketAddr> {
        let local = original_dst(stream)?;
        let (level, option) = if local.is_ipv4() {
            (libc::SOL_IP, libc::SO_ORIGINAL_DST)
        } else {
            (libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST)
        };
        // SAFETY: socket2 supplies zeroed address storage and its capacity. getsockopt
        // initializes the address and updates the length within that capacity.
        let (_, addr) = unsafe {
            socket2::SockAddr::try_init(|addr, len| {
                if libc::getsockopt(stream.as_raw_fd(), level, option, addr.cast(), len) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
        }?;
        let dst = addr
            .as_socket()
            .map(canonical_addr)
            .ok_or(io::ErrorKind::InvalidData)?;
        if dst == local {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "connection was not redirected",
            ));
        }
        Ok(dst)
    }

    /// Moves up to `len` bytes from `from` to `to` through a pipe; returns bytes moved (0 = EOF).
    pub struct Pipe([libc::c_int; 2]);

    impl Pipe {
        pub fn new() -> io::Result<Self> {
            let mut p = [0; 2];
            if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Pipe(p))
        }

        pub fn splice(&self, from: &impl AsRawFd, to: &impl AsRawFd) -> io::Result<usize> {
            // A relay cannot predict if the sender will write again before reading a reply.
            let flags = libc::SPLICE_F_MOVE;
            let n = loop {
                let n = unsafe {
                    libc::splice(
                        from.as_raw_fd(),
                        std::ptr::null_mut(),
                        self.0[1],
                        std::ptr::null_mut(),
                        64 * 1024,
                        flags,
                    )
                };
                if n >= 0 {
                    break n as usize;
                }
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            };
            let mut left = n;
            while left > 0 {
                let w = unsafe {
                    libc::splice(
                        self.0[0],
                        std::ptr::null_mut(),
                        to.as_raw_fd(),
                        std::ptr::null_mut(),
                        left,
                        flags,
                    )
                };
                if w < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e);
                }
                if w == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                left -= w as usize;
            }
            Ok(n)
        }
    }

    impl Drop for Pipe {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0[0]);
                libc::close(self.0[1]);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::Pipe;

/// Listener for TPROXY-redirected TCP. `IP_TRANSPARENT` is Linux-only.
#[cfg(target_os = "linux")]
pub fn tproxy_listener(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    tproxy_listener_on(addr, None)
}

#[cfg(target_os = "linux")]
fn tproxy_listener_on(
    addr: SocketAddr,
    interface: Option<&str>,
) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Socket, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    linux::set_ip_transparent(&sock, addr)?;
    sock.set_reuse_address(true)?;
    if let Some(interface) = interface {
        sock.bind_device(Some(interface.as_bytes()))?;
    }
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    Ok(sock.into())
}

/// Opens the selected TCP listener. Only missing transparent socket support allows fallback.
#[cfg(target_os = "linux")]
pub fn intercept_listener(
    addr: SocketAddr,
    prefer_redirect: bool,
) -> io::Result<(std::net::TcpListener, TcpIntercept)> {
    intercept_listener_on(addr, prefer_redirect, None)
}

#[cfg(target_os = "linux")]
pub fn intercept_listener_on(
    addr: SocketAddr,
    prefer_redirect: bool,
    interface: Option<&str>,
) -> io::Result<(std::net::TcpListener, TcpIntercept)> {
    if !prefer_redirect {
        match tproxy_listener_on(addr, interface) {
            Ok(listener) => return Ok((listener, TcpIntercept::Tproxy)),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
                ) =>
            {
                eprintln!("warning: transparent TCP socket unavailable ({e}), using REDIRECT");
            }
            Err(e) => return Err(e),
        }
    }
    proxy_listener(addr, interface).map(|listener| (listener, TcpIntercept::Redirect))
}

#[cfg(not(target_os = "linux"))]
pub fn intercept_listener(
    _: SocketAddr,
    _: bool,
) -> io::Result<(std::net::TcpListener, TcpIntercept)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "transparent interception is Linux-only",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn intercept_listener_on(
    addr: SocketAddr,
    prefer_redirect: bool,
    _: Option<&str>,
) -> io::Result<(TcpListener, TcpIntercept)> {
    intercept_listener(addr, prefer_redirect)
}

/// Raises the soft open-file limit to the hard limit (the default 1024 caps a splice relay near 110
/// connections) and returns the resulting soft limit.
pub fn raise_nofile_limit() -> io::Result<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for the duration of both calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(io::Error::last_os_error());
        }
        // Capped so a hard limit of "unlimited" does not make every fd table huge.
        limit.rlim_cur = limit.rlim_max.min(65_536);
        if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // rlim_t is u32 on 32-bit glibc targets.
    #[allow(clippy::unnecessary_cast)]
    Ok(limit.rlim_cur as u64)
}

/// Closes a TCP connection with an abortive close (RST).
pub fn reset_tcp(s: TcpStream) -> io::Result<()> {
    socket2::SockRef::from(&s).set_linger(Some(std::time::Duration::ZERO))
}

/// With TPROXY the accepted socket's local address is the original destination.
pub fn original_dst(s: &TcpStream) -> io::Result<SocketAddr> {
    s.local_addr().map(canonical_addr)
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    // A dual-stack socket reports IPv4 traffic as an IPv4-mapped IPv6 address.
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::from((ip, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

static RELOAD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static STATS_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static ROLLBACK_REQUESTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

extern "C" fn on_sighup(_: libc::c_int) {
    RELOAD.store(true, std::sync::atomic::Ordering::Relaxed);
}

extern "C" fn on_sigusr1(_: libc::c_int) {
    STATS_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
}

extern "C" fn on_sigusr2(_: libc::c_int) {
    ROLLBACK_REQUESTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Installs a SIGHUP handler that only sets a flag; poll it with [`take_reload`].
pub fn install_sighup() -> io::Result<()> {
    install_signal(libc::SIGHUP, on_sighup)
}

pub fn install_sigusr1() -> io::Result<()> {
    install_signal(libc::SIGUSR1, on_sigusr1)
}

pub fn install_sigusr2() -> io::Result<()> {
    install_signal(libc::SIGUSR2, on_sigusr2)
}

pub fn request_rollback(pid: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR2) } == 0 {
            return Ok(());
        }
        Err(io::Error::last_os_error())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn install_signal(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) -> io::Result<()> {
    let prev = unsafe { libc::signal(sig, handler as libc::sighandler_t) };
    if prev == libc::SIG_ERR {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Requests the same rollback a SIGUSR2 triggers.
pub fn request_local_rollback() {
    ROLLBACK_REQUESTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Requests the same reload a SIGHUP triggers, for in-process callers such as the admin API.
pub fn request_reload() {
    RELOAD.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// True once per received SIGHUP.
pub fn take_reload() -> bool {
    RELOAD.swap(false, std::sync::atomic::Ordering::Relaxed)
}

pub fn take_stats_request() -> bool {
    STATS_REQUESTED.swap(false, std::sync::atomic::Ordering::Relaxed)
}

pub fn take_rollbacks() -> usize {
    ROLLBACK_REQUESTED.swap(0, std::sync::atomic::Ordering::Relaxed)
}

/// Blocks until one of two sockets is readable (or hung up / errored); returns (a_ready, b_ready).
pub fn poll_readable2(
    a: &impl std::os::fd::AsRawFd,
    b: &impl std::os::fd::AsRawFd,
) -> io::Result<(bool, bool)> {
    let mut fds = [
        libc::pollfd {
            fd: a.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: b.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } >= 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    let m = libc::POLLIN | libc::POLLHUP | libc::POLLERR;
    Ok((fds[0].revents & m != 0, fds[1].revents & m != 0))
}
