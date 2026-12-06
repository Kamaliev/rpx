//! `rpx backup|restore|update` command line front-ends for `rpc-ops`.

use super::{die, usage};
use rpc_ops::backup::{self, File};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

fn password(path: &str) -> String {
    let text = fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
    text.trim_end_matches(['\n', '\r']).to_owned()
}

pub fn backup(args: &[String]) {
    let out = &args[0];
    let mut pass = None;
    let mut files = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--password-file" if i + 1 < args.len() => {
                pass = Some(password(&args[i + 1]));
                i += 2;
            }
            "--secret" if i + 1 < args.len() => {
                files.push((args[i + 1].clone(), true));
                i += 2;
            }
            path if !path.starts_with("--") => {
                files.push((path.to_owned(), false));
                i += 1;
            }
            _ => usage(),
        }
    }
    if files.is_empty() {
        usage();
    }
    let files: Vec<File> = files
        .into_iter()
        .map(|(path, secret)| {
            let name = Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_else(|| die(format!("{path}: bad file name")))
                .to_owned();
            let data = fs::read(&path).unwrap_or_else(|e| die(format!("{path}: {e}")));
            File { name, data, secret }
        })
        .collect();
    for (i, f) in files.iter().enumerate() {
        if files[..i].iter().any(|g| g.name == f.name) {
            die(format!(
                "{}: listed twice (a secret file must not also be listed as plain)",
                f.name
            ));
        }
    }
    let blob = backup::create(&files, pass.as_deref()).unwrap_or_else(|e| die(e));
    write_private(Path::new(out), &blob).unwrap_or_else(|e| die(format!("{out}: {e}")));
    println!("backup of {} files written to {out}", files.len());
}

pub fn restore(args: &[String]) {
    let (blob_path, dir) = (&args[0], PathBuf::from(&args[1]));
    let pass = match args.get(2).map(String::as_str) {
        Some("--password-file") if args.len() == 4 => Some(password(&args[3])),
        None => None,
        _ => usage(),
    };
    let blob = fs::read(blob_path).unwrap_or_else(|e| die(format!("{blob_path}: {e}")));
    let files = backup::restore(&blob, pass.as_deref()).unwrap_or_else(|e| die(e));
    fs::create_dir_all(&dir).unwrap_or_else(|e| die(format!("{}: {e}", dir.display())));
    for f in &files {
        let path = dir.join(&f.name);
        write_private(&path, &f.data).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
    }
    println!("restored {} files into {}", files.len(), dir.display());
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

pub fn update(args: &[String]) {
    let target = Path::new(&args[0]);
    let binary = fs::read(&args[1]).unwrap_or_else(|e| die(format!("{}: {e}", args[1])));
    let signature = fs::read(&args[2]).unwrap_or_else(|e| die(format!("{}: {e}", args[2])));
    let key = decode_key(&args[3]).unwrap_or_else(|| die("public key must be 64 hex characters"));
    let health = &args[4];
    let result = rpc_ops::update::apply(&key, target, &binary, &signature, || {
        std::process::Command::new("sh")
            .arg("-c")
            .arg(health)
            .status()
            .is_ok_and(|s| s.success())
    });
    match result {
        Ok(()) => println!("updated {}", target.display()),
        Err(e) => die(e),
    }
}

pub(crate) fn decode_key(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}
