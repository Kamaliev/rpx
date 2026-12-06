//! Release signing helper for `rpx update` (E8-5).
//! `cargo run -p rpc-ops --example sign -- KEY_PKCS8_FILE BINARY SIGNATURE_OUT` creates the key file
//! (mode 0600) if it does not exist, writes the detached signature and prints the public key in hex.
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::os::unix::fs::OpenOptionsExt;
use std::{env, fs, io::Write, path::Path};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let [key_path, binary, out] = args.as_slice() else {
        eprintln!("usage: sign KEY_PKCS8_FILE BINARY SIGNATURE_OUT");
        std::process::exit(2);
    };
    if !Path::new(key_path).exists() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(key_path)
            .expect("create key file");
        file.write_all(pkcs8.as_ref()).expect("write key");
    }
    let pair =
        Ed25519KeyPair::from_pkcs8(&fs::read(key_path).expect("read key")).expect("parse key");
    let signature = pair.sign(&fs::read(binary).expect("read binary"));
    fs::write(out, signature.as_ref()).expect("write signature");
    let hex: String = pair
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("{hex}");
}
