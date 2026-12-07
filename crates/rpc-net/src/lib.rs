//! Blocking TCP relay with one reusable worker per direction.

use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::Duration;

/// How long the still-open direction may stay silent after the other one finished.
/// Without it a peer that never answers our FIN pins two threads, two sockets and a pipe forever.
pub const HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);

mod copy_pool;
pub mod egress;
pub mod egress_probe;
mod http;
pub mod inbound;
pub mod node;
pub mod security;
pub mod selector;
pub mod serve;
mod sniff;
pub mod socks5;
pub mod socks5_client;
pub mod stats;
mod workers;
pub use copy_pool::{
    DEFAULT_BYTES as DEFAULT_BUFFER_POOL_BYTES, configure_copy_pool, copy_pool_stats,
};
#[cfg(feature = "fuzzing")]
pub fn fuzz_sniff(data: &[u8]) {
    std::hint::black_box(sniff::inspect(data));
}
#[cfg(target_os = "linux")]
pub mod udp;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Copy,
    /// Linux only; falls back to `Copy` elsewhere.
    Splice,
}

#[derive(Clone, Copy)]
enum Direction {
    Up,
    Down,
}

#[derive(Clone)]
struct Counter(Arc<stats::Meter>, Direction);

impl Counter {
    fn add(&self, bytes: u64) {
        match self.1 {
            Direction::Up => self.0.add_up(bytes),
            Direction::Down => self.0.add_down(bytes),
        }
    }
}

struct Counting<'a>(&'a mut TcpStream, Option<&'a Counter>);

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.0.write(buf)?;
        if let Some(counter) = self.1 {
            counter.add(n as u64);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn copy_dir(
    from: &mut TcpStream,
    to: &mut TcpStream,
    counter: Option<&Counter>,
) -> io::Result<u64> {
    copy_pool::copy(from, &mut Counting(to, counter), u64::MAX)
}

#[cfg(target_os = "linux")]
fn splice_dir(
    from: &mut TcpStream,
    to: &mut TcpStream,
    counter: Option<&Counter>,
) -> io::Result<u64> {
    let pipe = rpc_platform::Pipe::new()?;
    let mut total = 0u64;
    loop {
        match pipe.splice(from, to)? {
            0 => return Ok(total),
            n => {
                total += n as u64;
                if let Some(counter) = counter {
                    counter.add(n as u64);
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn splice_dir(
    from: &mut TcpStream,
    to: &mut TcpStream,
    counter: Option<&Counter>,
) -> io::Result<u64> {
    copy_dir(from, to, counter)
}

/// Lets the direction that finished first bound how long the other one may keep going.
struct Finish {
    /// (directions finished, half-close deadline fired)
    state: Mutex<(u8, bool)>,
    changed: Condvar,
    half_close: Duration,
}

impl Finish {
    fn new(half_close: Duration) -> Self {
        Self {
            state: Mutex::new((0, false)),
            changed: Condvar::new(),
            half_close,
        }
    }

    /// Marks one direction done. The first clean finisher waits for the other one and
    /// returns `false` when the deadline fired, meaning the caller must force it to stop.
    fn finished(&self, clean: bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0 += 1;
        self.changed.notify_all();
        if state.0 >= 2 || !clean {
            return true;
        }
        let (mut state, wait) = self
            .changed
            .wait_timeout_while(state, self.half_close, |s| s.0 < 2)
            .unwrap_or_else(|e| e.into_inner());
        if wait.timed_out() {
            state.1 = true;
            return false;
        }
        true
    }

    fn timed_out(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).1
    }
}

fn pump(
    mut from: TcpStream,
    mut to: TcpStream,
    mode: Mode,
    counter: Option<Counter>,
    finish: Option<&Finish>,
) -> io::Result<u64> {
    let r = match mode {
        Mode::Copy => copy_dir(&mut from, &mut to, counter.as_ref()),
        Mode::Splice => splice_dir(&mut from, &mut to, counter.as_ref()),
    };
    // Half-close on EOF so the peer sees FIN; on error tear down both sides to unblock the other direction.
    let _ = to.shutdown(if r.is_ok() {
        Shutdown::Write
    } else {
        Shutdown::Both
    });
    if r.is_err() {
        let _ = from.shutdown(Shutdown::Both);
    }
    let Some(finish) = finish else { return r };
    if !finish.finished(r.is_ok()) {
        // `to` is the source of the opposite direction; shutting it down wakes its blocked read.
        let _ = to.shutdown(Shutdown::Both);
        let _ = from.shutdown(Shutdown::Both);
    } else if finish.timed_out() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "half-closed peer stayed silent",
        ));
    }
    r
}

/// Relays until both directions finish. Returns (a→b bytes, b→a bytes).
pub fn relay(a: TcpStream, b: TcpStream, mode: Mode) -> io::Result<(u64, u64)> {
    relay_inner(a, b, mode, None, HALF_CLOSE_TIMEOUT)
}

/// Like [`relay`], but updates `meter` while data moves (a→b is upload).
pub fn relay_metered(
    a: TcpStream,
    b: TcpStream,
    mode: Mode,
    meter: Arc<stats::Meter>,
) -> io::Result<(u64, u64)> {
    relay_inner(a, b, mode, Some(meter), HALF_CLOSE_TIMEOUT)
}

fn relay_inner(
    a: TcpStream,
    b: TcpStream,
    mode: Mode,
    meter: Option<Arc<stats::Meter>>,
    half_close: Duration,
) -> io::Result<(u64, u64)> {
    // Keep relay and connection workers separate so an idle relay thread can serve any connection.
    static RELAY_WORKERS: OnceLock<workers::Workers> = OnceLock::new();
    let (a2, b2) = (a.try_clone()?, b.try_clone()?);
    let finish = Arc::new(Finish::new(half_close));
    let up_finish = finish.clone();
    let up_counter = meter.clone().map(|meter| Counter(meter, Direction::Up));
    let down_counter = meter.map(|meter| Counter(meter, Direction::Down));
    let (result, up) = mpsc::sync_channel(1);
    RELAY_WORKERS
        .get_or_init(|| workers::Workers::new(64 * 1024))
        .spawn(move || {
            let _ = result.send(pump(a, b, mode, up_counter, Some(&up_finish)));
        })?;
    let down = pump(b2, a2, mode, down_counter, Some(&finish));
    let up = up
        .recv()
        .map_err(|_| io::Error::other("relay worker exited without a result"))?;
    Ok((up?, down?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (c, l.accept().unwrap().0)
    }

    fn roundtrip(mode: Mode, reverse: bool) {
        // client <-> [a_srv | relay | b_cli] <-> server
        let (client, a_srv) = pair();
        let (b_cli, server) = pair();
        let h = thread::spawn(move || {
            let (a, b) = if reverse {
                (b_cli, a_srv)
            } else {
                (a_srv, b_cli)
            };
            relay(a, b, mode).unwrap()
        });

        let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let expect = payload.clone();
        let echo = thread::spawn(move || {
            let (mut r, mut w) = (server.try_clone().unwrap(), server);
            let mut got = Vec::new();
            r.read_to_end(&mut got).unwrap();
            w.write_all(&got).unwrap();
            w.shutdown(Shutdown::Write).unwrap();
            got
        });

        let mut w = client.try_clone().unwrap();
        let writer = thread::spawn(move || {
            w.write_all(&payload).unwrap();
            w.shutdown(Shutdown::Write).unwrap();
        });
        let mut back = Vec::new();
        let mut r = client;
        r.read_to_end(&mut back).unwrap();
        writer.join().unwrap();
        assert_eq!(echo.join().unwrap(), expect);
        assert_eq!(back, expect);
        assert_eq!(
            h.join().unwrap(),
            (expect.len() as u64, expect.len() as u64)
        );
    }

    fn reset_unblocks_relay(mode: Mode) {
        let (a, a_relay) = pair();
        let (b_relay, mut b) = pair();
        let (done, result) = mpsc::channel();
        thread::spawn(move || done.send(relay(a_relay, b_relay, mode)).ok());
        rpc_platform::reset_tcp(a).unwrap();
        let error = result
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(b.read(&mut [0]).unwrap(), 0);
    }

    fn silent_half_closed_peer_releases_relay(mode: Mode) {
        // Client hangs up, the server ACKs our FIN but never sends its own (soak on KN-1011).
        let (client, a_relay) = pair();
        let (b_relay, server) = pair();
        let (done, result) = mpsc::channel();
        thread::spawn(move || {
            let r = relay_inner(a_relay, b_relay, mode, None, Duration::from_millis(200));
            done.send(r).ok()
        });
        drop(client);
        let error = result
            .recv_timeout(Duration::from_secs(3))
            .expect("relay stayed blocked on the silent peer")
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(server);
    }

    #[test]
    fn metered_relay_counts_both_directions() {
        for mode in [Mode::Copy, Mode::Splice] {
            let (mut client, a_srv) = pair();
            let (b_cli, mut server) = pair();
            let meter = Arc::new(stats::Meter::default());
            let relay_meter = meter.clone();
            let done = thread::spawn(move || relay_metered(a_srv, b_cli, mode, relay_meter));
            client.write_all(b"hello").unwrap();
            let mut buf = [0; 5];
            server.read_exact(&mut buf).unwrap();
            server.write_all(b"worlds!").unwrap();
            let mut buf = [0; 7];
            client.read_exact(&mut buf).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            server.shutdown(Shutdown::Write).unwrap();
            assert_eq!(done.join().unwrap().unwrap(), (5, 7));
            assert_eq!((meter.up(), meter.down()), (5, 7));
        }
    }

    #[test]
    fn copy_and_splice_share_the_relay_contract() {
        for mode in [Mode::Copy, Mode::Splice] {
            roundtrip(mode, false);
            roundtrip(mode, true);
            reset_unblocks_relay(mode);
            silent_half_closed_peer_releases_relay(mode);
        }
    }
}
