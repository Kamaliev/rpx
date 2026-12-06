// REALITY client pieces: custom X25519 group (to learn our ephemeral secret),
// session_id hook, and the HMAC-based certificate verifier.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::client::RealityHook;
use rustls::{DigitallySignedStruct, Error, NamedGroup, SignatureScheme};
use sha2::{Sha256, Sha512};
use std::io::Read;
use std::sync::{Arc, Mutex};

pub type Slot = Arc<Mutex<Option<[u8; 32]>>>;

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}

#[derive(Debug)]
struct Group {
    slot: Slot,
}
struct Active {
    secret: [u8; 32],
    public: [u8; 32],
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret = random32();
        let public = x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        *self.slot.lock().unwrap() = Some(secret);
        Ok(Box::new(Active { secret, public }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}
impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let p: [u8; 32] = peer.try_into().map_err(|_| Error::General("bad x25519 key".into()))?;
        Ok(SharedSecret::from(&x25519_dalek::x25519(self.secret, p)[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

pub struct Reality {
    pub provider: Arc<CryptoProvider>,
    pub hook: RealityHook,
    pub verifier: Arc<RealityVerifier>,
}

pub fn build(pbk: [u8; 32], short_id: [u8; 8], chacha_only: bool) -> Reality {
    let slot: Slot = Arc::new(Mutex::new(None));
    let auth: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let mut p = rustls::crypto::ring::default_provider();
    let group: &'static Group = Box::leak(Box::new(Group { slot: slot.clone() }));
    if std::env::var("S7_STDKX").is_err() {
        p.kx_groups = vec![group];
    }
    if chacha_only {
        p.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    } else {
        p.cipher_suites.retain(|s| s.version() == &rustls::version::TLS13);
    }
    let algs = p.signature_verification_algorithms;
    let auth2 = auth.clone();
    let hook = RealityHook(Arc::new(move |enc: &[u8]| {
        let secret = slot.lock().unwrap().expect("kx secret");
        let shared = x25519_dalek::x25519(secret, pbk);
        let random = &enc[6..38];
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&random[..20]), &shared).expand(b"REALITY", &mut key).unwrap();
        *auth2.lock().unwrap() = Some(key);
        let mut plain = [0u8; 16];
        plain[..3].copy_from_slice(&[25, 8, 3]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        plain[4..8].copy_from_slice(&now.to_be_bytes());
        plain[8..].copy_from_slice(&short_id);
        let c = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = c
            .encrypt(Nonce::from_slice(&random[20..32]), Payload { msg: &plain, aad: enc })
            .unwrap();
        ct.try_into().unwrap()
    }));
    Reality {
        provider: Arc::new(p),
        hook,
        verifier: Arc::new(RealityVerifier { auth, algs }),
    }
}

#[derive(Debug)]
pub struct RealityVerifier {
    auth: Arc<Mutex<Option<[u8; 32]>>>,
    algs: WebPkiSupportedAlgorithms,
}

// Minimal DER scan: Ed25519 SPKI is 06 03 2b 65 70 | 03 21 00 <32 bytes>; signature = last 64 bytes.
fn ed25519_parts(der: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    let marker = [0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let i = der.windows(marker.len()).position(|w| w == marker)? + marker.len();
    let pk: [u8; 32] = der.get(i..i + 32)?.try_into().ok()?;
    let sig: [u8; 64] = der.get(der.len().checked_sub(64)?..)?.try_into().ok()?;
    Some((pk, sig))
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if std::env::var("S7_NOHOOK").is_ok() {
            return Ok(ServerCertVerified::assertion());
        }
        let key = self.auth.lock().unwrap().ok_or(Error::General("no auth key".into()))?;
        let (pk, sig) = ed25519_parts(end_entity.as_ref())
            .ok_or(Error::General("REALITY: not an ed25519 cert (server fell back to real site)".into()))?;
        let mut m = <Hmac<Sha512> as Mac>::new_from_slice(&key).unwrap();
        m.update(&pk);
        if m.finalize().into_bytes().as_slice() == sig {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("REALITY: HMAC mismatch (wrong public key?)".into()))
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
