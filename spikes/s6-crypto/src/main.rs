use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Digest, Sha256};
use std::time::Instant;

fn mbps(bytes: usize, secs: f64) -> f64 {
    bytes as f64 * 8.0 / secs / 1e6
}

fn bench_aead<A: AeadInPlace + KeyInit>(name: &str) {
    let c = A::new(&Default::default());
    let nonce = Default::default();
    let mut buf = vec![0u8; 16384];
    let t = Instant::now();
    let mut total = 0;
    while t.elapsed().as_secs_f64() < 3.0 {
        buf.truncate(16384);
        let tag = c.encrypt_in_place_detached(&nonce, b"", &mut buf).unwrap();
        std::hint::black_box(&tag);
        total += buf.len();
    }
    println!("{name}: {:.1} Mbit/s", mbps(total, t.elapsed().as_secs_f64()));
}

fn main() {
    bench_aead::<Aes128Gcm>("AES-128-GCM (soft)");
    bench_aead::<Aes256Gcm>("AES-256-GCM (soft)");
    bench_aead::<ChaCha20Poly1305>("ChaCha20-Poly1305");

    let buf = vec![0u8; 16384];
    let t = Instant::now();
    let mut total = 0;
    while t.elapsed().as_secs_f64() < 2.0 {
        std::hint::black_box(Sha256::digest(&buf));
        total += buf.len();
    }
    println!("SHA-256: {:.1} Mbit/s", mbps(total, t.elapsed().as_secs_f64()));

    let mut k = [9u8; 32];
    let t = Instant::now();
    let mut n = 0;
    while t.elapsed().as_secs_f64() < 3.0 {
        k = x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES);
        n += 1;
    }
    println!(
        "X25519: {:.2} ms/op ({n} ops)",
        t.elapsed().as_secs_f64() * 1000.0 / n as f64
    );
}
