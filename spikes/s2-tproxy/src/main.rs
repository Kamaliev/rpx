use socket2::{Domain, Socket, Type};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::thread;

const IP_TRANSPARENT: libc::c_int = 19;
const IP_RECVORIGDSTADDR: libc::c_int = 20;

fn setopt(fd: i32, opt: libc::c_int) -> i32 {
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(fd, libc::SOL_IP, opt, &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32)
    }
}

fn sockaddr_v4(a: &libc::sockaddr_in) -> SocketAddr {
    let ip = std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
    SocketAddr::new(ip.into(), u16::from_be(a.sin_port))
}

// Reply must come from the original destination, so bind a transparent socket to it.
fn reply(orig: SocketAddr, client: SocketAddr, data: &[u8]) {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    setopt(s.as_raw_fd(), IP_TRANSPARENT);
    s.set_reuse_address(true).unwrap();
    if let Err(e) = s.bind(&orig.into()) {
        println!("udp reply bind {orig} failed: {e}");
        return;
    }
    match s.send_to(data, &client.into()) {
        Ok(n) => println!("udp reply {n} bytes from {orig} to {client}"),
        Err(e) => println!("udp reply send failed: {e}"),
    }
}

fn udp_loop() {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    let fd = sock.as_raw_fd();
    println!("udp IP_TRANSPARENT -> {}", setopt(fd, IP_TRANSPARENT));
    println!("udp IP_RECVORIGDSTADDR -> {}", setopt(fd, IP_RECVORIGDSTADDR));
    sock.set_reuse_address(true).unwrap();
    let addr: SocketAddr = "0.0.0.0:12346".parse().unwrap();
    sock.bind(&addr.into()).unwrap();
    println!("udp listening on {addr}");
    loop {
        let mut buf = [0u8; 2048];
        let mut cbuf = [0u8; 64];
        let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut _, iov_len: buf.len() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut src as *mut _ as *mut _;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as u32;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut _;
        msg.msg_controllen = cbuf.len() as _;
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 { continue; }
        let mut orig = None;
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_IP && (*c).cmsg_type == IP_RECVORIGDSTADDR {
                    let a = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::sockaddr_in);
                    orig = Some(sockaddr_v4(&a));
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        let client = sockaddr_v4(&src);
        println!("udp pkt client={client} original_dst={orig:?} len={n}");
        if let Some(o) = orig {
            reply(o, client, format!("udp tproxy ok, original_dst={o}\n").as_bytes());
        }
    }
}

fn handle(mut s: TcpStream) {
    // With TPROXY the accepted socket's local address is the original destination.
    let peer = s.peer_addr().ok();
    let dst = s.local_addr().ok();
    println!("conn peer={peer:?} original_dst={dst:?}");
    let mut buf = [0u8; 4096];
    let n = s.read(&mut buf).unwrap_or(0);
    let _ = s.write_all(format!("tproxy ok, original_dst={dst:?}, got {n} bytes\n").as_bytes());
}

fn main() {
    thread::spawn(udp_loop);
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let one: libc::c_int = 1;
    // SOL_IP=0, IP_TRANSPARENT=19
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_IP,
            19,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as u32,
        )
    };
    println!("setsockopt IP_TRANSPARENT -> {r} (errno {})", std::io::Error::last_os_error());
    sock.set_reuse_address(true).unwrap();
    let addr: SocketAddr = "0.0.0.0:12345".parse().unwrap();
    sock.bind(&addr.into()).unwrap();
    sock.listen(128).unwrap();
    println!("listening on {addr}");
    let l: std::net::TcpListener = sock.into();
    for c in l.incoming().flatten() {
        thread::spawn(move || handle(c));
    }
}
