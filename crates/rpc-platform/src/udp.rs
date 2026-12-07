//! Linux transparent UDP sockets and their readiness.

use super::{canonical_addr, linux};
use socket2::{Domain, SockAddr, Socket, Type};
use std::io;
use std::mem::{size_of, size_of_val};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

/// One queued message is one datagram. The listener end can drop whole packets on backpressure.
pub fn worker_pair() -> io::Result<(UnixStream, UnixStream)> {
    let (listener, worker) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None)?;
    listener.set_nonblocking(true)?;
    Ok((
        UnixStream::from(OwnedFd::from(listener)),
        UnixStream::from(OwnedFd::from(worker)),
    ))
}

pub fn listener(addr: SocketAddr) -> io::Result<UdpSocket> {
    listener_on(addr, None)
}

pub fn listener_on(addr: SocketAddr, interface: Option<&str>) -> io::Result<UdpSocket> {
    let sock = transparent(addr)?;
    if let Some(interface) = interface {
        sock.bind_device(Some(interface.as_bytes()))?;
    }
    if addr.is_ipv6() {
        linux::set_socket_flag(&sock, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
    }
    // On a dual-stack socket IPv4 packets use the IPv4 ancillary message.
    linux::set_socket_flag(&sock, libc::SOL_IP, libc::IP_RECVORIGDSTADDR)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

pub fn reply_socket(addr: SocketAddr, routing_mark: u32) -> io::Result<UdpSocket> {
    let sock = transparent(addr)?;
    super::mark_socket(&sock, routing_mark)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

fn transparent(addr: SocketAddr) -> io::Result<Socket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    linux::set_ip_transparent(&sock, addr)?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Receives the payload, client address, and original destination. Missing or truncated
/// ancillary data causes the whole datagram to be discarded by the caller.
pub fn recv_original(
    sock: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    // recvmsg requires aligned storage for cmsghdr and its payload.
    let mut control = [0 as libc::c_long; 128 / size_of::<libc::c_long>()];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: socket2 supplies zeroed address storage. All recvmsg pointers refer to writable
    // storage for the advertised lengths and are used only during this call.
    let ((n, header), client) = unsafe {
        SockAddr::try_init(|name, name_len| {
            let mut header: libc::msghdr = std::mem::zeroed();
            header.msg_name = name.cast();
            header.msg_namelen = *name_len;
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen = size_of_val(&control) as _;
            let n = libc::recvmsg(sock.as_raw_fd(), &mut header, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            *name_len = header.msg_namelen;
            Ok((n as usize, header))
        })
    }?;
    if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated UDP datagram",
        ));
    }
    let client = client.as_socket().ok_or(io::ErrorKind::InvalidData)?;
    // SAFETY: recvmsg populated control; it remains live and the iterator checks payload sizes.
    let dst = unsafe { original_destination(&header) }.ok_or(io::ErrorKind::InvalidData)?;
    Ok((n, canonical_addr(client), canonical_addr(dst)))
}

unsafe fn original_destination(header: &libc::msghdr) -> Option<SocketAddr> {
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(header);
        while let Some(msg) = c.as_ref() {
            match (msg.cmsg_level, msg.cmsg_type) {
                (libc::SOL_IP, libc::IP_ORIGDSTADDR)
                    if msg.cmsg_len >= libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as _) as _ =>
                {
                    let a = libc::CMSG_DATA(c)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned();
                    let ip = Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes());
                    return Some((ip, u16::from_be(a.sin_port)).into());
                }
                (libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR)
                    if msg.cmsg_len
                        >= libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as _) as _ =>
                {
                    let a = libc::CMSG_DATA(c)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned();
                    let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                    return Some(
                        SocketAddrV6::new(ip, u16::from_be(a.sin6_port), 0, a.sin6_scope_id).into(),
                    );
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(header, c);
        }
        None
    }
}

#[derive(Default)]
pub struct Poller(Vec<libc::pollfd>);

impl Poller {
    pub fn wait<'a>(
        &mut self,
        fds: impl IntoIterator<Item = BorrowedFd<'a>>,
        timeout_ms: i32,
    ) -> io::Result<()> {
        self.0.clear();
        self.0.extend(fds.into_iter().map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }));
        // SAFETY: self.0 contains initialized pollfd entries and lives through the call.
        let ready = unsafe { libc::poll(self.0.as_mut_ptr(), self.0.len() as _, timeout_ms) };
        if ready < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn ready(&self, index: usize) -> bool {
        self.0[index].revents != 0
    }
}
