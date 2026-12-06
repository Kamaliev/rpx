use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Mutex, OnceLock};

pub(super) const BUFFER_BYTES: usize = 16 * 1024;
const FALLBACK_BYTES: usize = 2 * 1024;
pub const DEFAULT_BYTES: usize = 256 * 1024;
static POOL: OnceLock<CopyPool> = OnceLock::new();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub capacity_bytes: usize,
    pub allocated: usize,
    pub available: usize,
    pub leased: usize,
    pub reused: u64,
    pub returned: u64,
    pub fallback_reads: u64,
}

#[derive(Default)]
struct State {
    free: Vec<Box<[u8]>>,
    allocated: usize,
    reused: u64,
    returned: u64,
    fallback_reads: u64,
}

struct CopyPool {
    capacity: usize,
    state: Mutex<State>,
}

impl CopyPool {
    fn new(bytes: usize) -> Self {
        Self {
            capacity: bytes / BUFFER_BYTES,
            state: Mutex::new(State::default()),
        }
    }

    fn borrow(&self) -> Option<Lease<'_>> {
        let mut state = self.state.lock().unwrap();
        let buffer = if let Some(buffer) = state.free.pop() {
            state.reused += 1;
            buffer
        } else if state.allocated < self.capacity {
            state.allocated += 1;
            drop(state);
            vec![0; BUFFER_BYTES].into_boxed_slice()
        } else {
            state.fallback_reads += 1;
            return None;
        };
        Some(Lease {
            pool: self,
            buffer: Some(buffer),
        })
    }

    fn stats(&self) -> PoolStats {
        let state = self.state.lock().unwrap();
        PoolStats {
            capacity_bytes: self.capacity * BUFFER_BYTES,
            allocated: state.allocated,
            available: state.free.len(),
            leased: state.allocated - state.free.len(),
            reused: state.reused,
            returned: state.returned,
            fallback_reads: state.fallback_reads,
        }
    }
}

pub(super) struct Lease<'a> {
    pool: &'a CopyPool,
    buffer: Option<Box<[u8]>>,
}

impl Lease<'_> {
    pub(super) fn as_mut(&mut self) -> &mut [u8] {
        self.buffer.as_deref_mut().unwrap()
    }
}

pub(super) fn borrow() -> Option<Lease<'static>> {
    pool().borrow()
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock().unwrap();
        state.free.push(self.buffer.take().unwrap());
        state.returned += 1;
    }
}

pub fn configure_copy_pool(bytes: usize) -> io::Result<()> {
    POOL.set(CopyPool::new(bytes))
        .map_err(|_| io::Error::other("copy buffer pool already initialized"))
}

pub fn copy_pool_stats() -> PoolStats {
    pool().stats()
}

fn pool() -> &'static CopyPool {
    POOL.get_or_init(|| CopyPool::new(DEFAULT_BYTES))
}

pub(super) fn copy(from: &mut TcpStream, to: &mut impl Write, limit: u64) -> io::Result<u64> {
    copy_with_pool(from, to, limit, pool())
}

fn copy_with_pool(
    from: &mut TcpStream,
    to: &mut impl Write,
    limit: u64,
    pool: &CopyPool,
) -> io::Result<u64> {
    let mut total = 0;
    let mut fallback = [0; FALLBACK_BYTES];
    while total < limit {
        // The socket has one reader. Wait for data or EOF without holding a pooled buffer.
        match from.peek(&mut [0]) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        let mut lease = pool.borrow();
        // Busy writers may hold leases. Use a small stack buffer so those writers cannot
        // prevent another direction from making progress while the heap pool is full.
        let buf = lease.as_mut().map_or(&mut fallback[..], Lease::as_mut);
        let len = (limit - total).min(buf.len() as u64) as usize;
        let n = match from.read(&mut buf[..len]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpListener};
    use std::time::Duration;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        (
            TcpStream::connect(l.local_addr().unwrap()).unwrap(),
            l.accept().unwrap().0,
        )
    }

    #[test]
    fn idle_reader_holds_no_buffer() {
        let pool = CopyPool::new(BUFFER_BYTES);
        let (_sender, mut reader) = pair();
        reader
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let e = copy_with_pool(&mut reader, &mut io::sink(), u64::MAX, &pool).unwrap_err();
        assert!(matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert_eq!(pool.stats().allocated, 0);
    }

    #[test]
    fn reused_buffer_is_returned_even_when_write_fails() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let pool = CopyPool::new(BUFFER_BYTES);
        drop(pool.borrow().unwrap());
        let (mut sender, mut reader) = pair();
        sender.write_all(b"test").unwrap();
        let err = copy_with_pool(&mut reader, &mut Broken, 4, &pool).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            pool.stats(),
            PoolStats {
                capacity_bytes: BUFFER_BYTES,
                allocated: 1,
                available: 1,
                leased: 0,
                reused: 1,
                returned: 2,
                fallback_reads: 0,
            }
        );
    }

    #[test]
    fn full_pool_still_forwards_and_never_allocates_past_capacity() {
        let pool = CopyPool::new(BUFFER_BYTES);
        let lease = pool.borrow().unwrap();
        let (mut sender, mut reader) = pair();
        sender.write_all(b"fallback").unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        let mut data = Vec::new();
        assert_eq!(
            copy_with_pool(&mut reader, &mut data, u64::MAX, &pool).unwrap(),
            8
        );
        assert_eq!(data, b"fallback");
        assert_eq!(pool.stats().allocated, 1);
        assert_eq!(pool.stats().leased, 1);
        assert!(pool.stats().fallback_reads > 0);
        drop(lease);
        assert_eq!(pool.stats().available, 1);
    }
}
