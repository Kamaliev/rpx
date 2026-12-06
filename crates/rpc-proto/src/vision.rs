//! XTLS Vision framing: uplink padding/sniffing and downlink unpadding.

use std::io;

pub fn complete_application_record(bytes: &[u8]) -> bool {
    let [0x17, 3, 3, hi, lo, payload @ ..] = bytes else {
        return false;
    };
    let size = usize::from(u16::from_be_bytes([*hi, *lo]));
    size != 0 && size <= payload.len()
}

/// Vision state of the uplink: tracks whether the inner stream is TLS 1.3 so padding can stop and
/// the connection can switch to direct copy.
#[derive(Default)]
pub struct Filter {
    pub is_tls: bool,
    pub tls12_or_above: bool,
    pub enable_xtls: bool,
    pub packets_to_filter: i32,
}

impl Filter {
    pub fn new() -> Filter {
        Filter {
            packets_to_filter: 8,
            ..Default::default()
        }
    }

    pub fn sniff(&mut self, b: &[u8]) {
        if self.packets_to_filter <= 0 {
            return;
        }
        self.packets_to_filter -= 1;
        if b.len() < 6 {
            return;
        }
        if b[..3] == [0x16, 3, 1] && b[5] == 1 {
            self.is_tls = true;
        } else if b[..3] == [0x16, 3, 3] && b[5] == 2 {
            self.is_tls = true;
            self.tls12_or_above = true;
            if b.len() > 44 {
                let sidl = b[43] as usize;
                if let Some(c) = b.get(44 + sidl..46 + sidl) {
                    let cs = u16::from_be_bytes([c[0], c[1]]);
                    if (0x1301..=0x1304).contains(&cs)
                        && b.windows(6).any(|w| w == [0, 0x2b, 0, 2, 3, 4])
                    {
                        self.enable_xtls = true;
                    }
                }
            }
            self.packets_to_filter = 0;
        }
    }
}

pub fn pad_block(uuid: Option<&[u8; 16]>, cmd: u8, content: &[u8], long: bool) -> Vec<u8> {
    let clen = content.len() as i32;
    let r = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos()
        % 500) as i32;
    let mut plen = if clen < 900 && long {
        r + 900 - clen
    } else {
        r % 256
    };
    plen = plen.min(8192 - 21 - clen).max(0);
    let mut v = Vec::with_capacity(21 + content.len() + plen as usize);
    if let Some(u) = uuid {
        v.extend_from_slice(u);
    }
    v.extend_from_slice(&[
        cmd,
        (clen >> 8) as u8,
        clen as u8,
        (plen >> 8) as u8,
        plen as u8,
    ]);
    v.extend_from_slice(content);
    v.resize(v.len() + plen as usize, 0);
    v
}

enum Down {
    Header,
    Uuid,
    BlockHdr,
    Content(usize, usize, u8), // content left, padding len, cmd
    Padding(usize, u8),
    Raw,
}

/// Downlink parser: strips the VLESS response header and Vision blocks.
pub struct Unpad {
    st: Down,
    buf: Vec<u8>,
    uuid: [u8; 16],
    /// Set once the server announced direct copy; the rest of the stream is raw TCP bytes.
    pub direct: bool,
}

impl Unpad {
    pub fn new(uuid: [u8; 16]) -> Unpad {
        Unpad {
            st: Down::Header,
            buf: Vec::new(),
            uuid,
            direct: false,
        }
    }

    /// Feeds decrypted outer-TLS plaintext; appends application bytes to `out`.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.buf.extend_from_slice(data);
        loop {
            match self.st {
                Down::Header => {
                    let Some(n) = super::response_header_len(&self.buf)? else {
                        return Ok(());
                    };
                    self.buf.drain(..n);
                    self.st = Down::Uuid;
                }
                Down::Uuid => {
                    if self.buf.len() < 16 {
                        return Ok(());
                    }
                    if self.buf[..16] == self.uuid {
                        self.buf.drain(..16);
                    }
                    self.st = Down::BlockHdr;
                }
                Down::BlockHdr => {
                    if self.buf.len() < 5 {
                        return Ok(());
                    }
                    let h: Vec<u8> = self.buf.drain(..5).collect();
                    if h[0] > 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "bad Vision command",
                        ));
                    }
                    let c = u16::from_be_bytes([h[1], h[2]]) as usize;
                    let p = u16::from_be_bytes([h[3], h[4]]) as usize;
                    self.st = Down::Content(c, p, h[0]);
                }
                Down::Content(n, p, cmd) => {
                    let k = n.min(self.buf.len());
                    out.extend(self.buf.drain(..k));
                    if k < n {
                        self.st = Down::Content(n - k, p, cmd);
                        return Ok(());
                    }
                    self.st = Down::Padding(p, cmd);
                }
                Down::Padding(n, cmd) => {
                    let k = n.min(self.buf.len());
                    self.buf.drain(..k);
                    if k < n {
                        self.st = Down::Padding(n - k, cmd);
                        return Ok(());
                    }
                    match cmd {
                        0 => self.st = Down::BlockHdr,
                        2 => {
                            self.direct = true;
                            self.st = Down::Raw;
                        }
                        _ => self.st = Down::Raw,
                    }
                }
                Down::Raw => {
                    out.append(&mut self.buf);
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_data_must_contain_a_complete_record() {
        let mut record = vec![0x17, 3, 3, 0, 3, 1, 2];
        assert!(!complete_application_record(&record));
        record.push(3);
        assert!(complete_application_record(&record));
        record[0] = 0x16;
        assert!(!complete_application_record(&record));
    }

    #[test]
    fn unknown_vision_command_cannot_release_payload() {
        let uuid = [7u8; 16];
        let mut wire = vec![0, 0];
        wire.extend(pad_block(Some(&uuid), 3, b"data", false));
        let mut u = Unpad::new(uuid);
        let mut out = Vec::new();
        assert!(u.feed(&wire, &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn unpad_strips_header_uuid_and_padding_across_chunks() {
        let uuid = [7u8; 16];
        let mut wire = vec![0, 0]; // response header: version, no addons
        wire.extend(pad_block(Some(&uuid), 0, b"hello", true));
        wire.extend(pad_block(None, 1, b" world", false));
        let mut u = Unpad::new(uuid);
        let mut out = Vec::new();
        for chunk in wire.chunks(7) {
            u.feed(chunk, &mut out).unwrap();
        }
        assert_eq!(out, b"hello world");
        assert!(!u.direct);
    }

    #[test]
    fn cmd_direct_switches_to_raw() {
        let uuid = [1u8; 16];
        let mut wire = vec![0, 0];
        wire.extend(pad_block(Some(&uuid), 2, b"x", false));
        wire.extend_from_slice(b"raw-tail");
        let mut u = Unpad::new(uuid);
        let mut out = Vec::new();
        u.feed(&wire, &mut out).unwrap();
        assert_eq!(out, b"xraw-tail");
        assert!(u.direct);
    }
}
