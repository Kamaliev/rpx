//! E1-6 crypto throughput on the target device: `ring` vs RustCrypto, 16 KiB records.
//! Build for the router with `scripts/build-mipsel.sh -p rpc-ops --example cryptobench`.
use std::time::{Duration, Instant};

const RECORD: usize = 16 * 1024;
const WINDOW: Duration = Duration::from_secs(3);

fn run(name: &str, mut seal: impl FnMut(&mut [u8])) {
    let mut buf = vec![0x5a; RECORD];
    let start = Instant::now();
    let mut bytes = 0u64;
    while start.elapsed() < WINDOW {
        seal(&mut buf);
        bytes += RECORD as u64;
    }
    let mbps = bytes as f64 / start.elapsed().as_secs_f64() / 1_000_000.0;
    println!("{name:<28} {mbps:8.2} MB/s");
}

fn ring_case(name: &str, algorithm: &'static ring::aead::Algorithm) {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(algorithm, &vec![7; algorithm.key_len()]).unwrap());
    run(name, |buf| {
        let nonce = Nonce::assume_unique_for_key([0; 12]);
        let _tag = key
            .seal_in_place_separate_tag(nonce, Aad::empty(), buf)
            .unwrap();
    });
}

fn main() {
    ring_case("ring AES-128-GCM", &ring::aead::AES_128_GCM);
    ring_case("ring AES-256-GCM", &ring::aead::AES_256_GCM);
    ring_case("ring ChaCha20-Poly1305", &ring::aead::CHACHA20_POLY1305);

    {
        use aes_gcm::aead::{AeadInPlace, KeyInit};
        let aes128 = aes_gcm::Aes128Gcm::new(&[7; 16].into());
        run("RustCrypto AES-128-GCM", |buf| {
            aes128
                .encrypt_in_place_detached(&[0; 12].into(), b"", buf)
                .unwrap();
        });
        let aes256 = aes_gcm::Aes256Gcm::new(&[7; 32].into());
        run("RustCrypto AES-256-GCM", |buf| {
            aes256
                .encrypt_in_place_detached(&[0; 12].into(), b"", buf)
                .unwrap();
        });
    }
    {
        use chacha20poly1305::aead::{AeadInOut, KeyInit};
        let cipher = chacha20poly1305::ChaCha20Poly1305::new(&[7; 32].into());
        run("RustCrypto ChaCha20-Poly1305", |buf| {
            cipher
                .encrypt_inout_detached(&[0; 12].into(), b"", buf.into())
                .unwrap();
        });
    }
}
