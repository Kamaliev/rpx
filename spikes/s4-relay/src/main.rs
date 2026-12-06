// S4: blocking TCP relay, thread per direction. Modes: copy | splice.
// Usage: s4 <copy|splice> <listen_port> <upstream_host:port>
// Prints bytes, wall time and process CPU (user+sys) per finished connection.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::Instant;

fn cpu_ms() -> (u64, u64) {
    let mut t: libc::tms = unsafe { std::mem::zeroed() };
    unsafe { libc::times(&mut t) };
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    (t.tms_utime as u64 * 1000 / hz, t.tms_stime as u64 * 1000 / hz)
}

fn copy_dir(mut a: TcpStream, mut b: TcpStream, total: Arc<AtomicU32>) {
    let mut buf = vec![0u8; 32 * 1024];
    while let Ok(n) = a.read(&mut buf) {
        if n == 0 || b.write_all(&buf[..n]).is_err() {
            break;
        }
        total.fetch_add(n as u32, Ordering::Relaxed);
    }
    let _ = b.shutdown(std::net::Shutdown::Write);
}

fn splice_dir(a: TcpStream, b: TcpStream, total: Arc<AtomicU32>) {
    let mut p = [0i32; 2];
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        return;
    }
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_MORE;
    loop {
        let n = unsafe {
            libc::splice(a.as_raw_fd(), std::ptr::null_mut(), p[1], std::ptr::null_mut(), 64 * 1024, flags)
        };
        if n <= 0 {
            break;
        }
        let mut left = n;
        while left > 0 {
            let w = unsafe {
                libc::splice(p[0], std::ptr::null_mut(), b.as_raw_fd(), std::ptr::null_mut(), left as usize, flags)
            };
            if w <= 0 {
                left = -1;
                break;
            }
            left -= w;
        }
        if left < 0 {
            break;
        }
        total.fetch_add(n as u32, Ordering::Relaxed);
    }
    unsafe {
        libc::close(p[0]);
        libc::close(p[1]);
    }
    let _ = b.shutdown(std::net::Shutdown::Write);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args[1].clone();
    let l = TcpListener::bind(format!("0.0.0.0:{}", args[2])).unwrap();
    let up = args[3].clone();
    println!("mode={mode} listening {} -> {up}", args[2]);
    for c in l.incoming().flatten() {
        let up = up.clone();
        let mode = mode.clone();
        thread::spawn(move || {
            let Ok(s) = TcpStream::connect(&up) else { return };
            let (c0u, c0s) = cpu_ms();
            let t = Instant::now();
            let total = Arc::new(AtomicU32::new(0));
            let (c2, s2) = (c.try_clone().unwrap(), s.try_clone().unwrap());
            let (t1, t2) = (total.clone(), total.clone());
            let f = if mode == "splice" { splice_dir } else { copy_dir };
            let h1 = thread::spawn(move || f(c, s, t1));
            let h2 = thread::spawn(move || f(s2, c2, t2));
            let _ = (h1.join(), h2.join());
            let (c1u, c1s) = cpu_ms();
            let secs = t.elapsed().as_secs_f64();
            let bytes = total.load(Ordering::Relaxed) as f64;
            println!(
                "{mode}: {:.1} MB in {:.2}s = {:.1} Mbit/s, cpu user={}ms sys={}ms (process-wide)",
                bytes / 1e6, secs, bytes * 8.0 / secs / 1e6, c1u - c0u, c1s - c0s
            );
        });
    }
}
