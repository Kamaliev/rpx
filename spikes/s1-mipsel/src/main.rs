use std::sync::atomic::{AtomicU32, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

static COUNT: AtomicU32 = AtomicU32::new(0);

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(256 * 1024)
        .enable_io()
        .build()
        .unwrap();
    rt.block_on(async {
        let l = TcpListener::bind("0.0.0.0:18080").await.unwrap();
        println!("echo on :18080, usize={} bits", usize::BITS);
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 16384];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                    COUNT.fetch_add(n as u32, Ordering::Relaxed);
                }
            });
        }
    });
}
