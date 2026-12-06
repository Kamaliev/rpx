// REALITY client pieces: custom X25519 group (to learn our ephemeral secret),
// session_id hook, and the HMAC-based certificate verifier.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey};
use rustls::client::RealityHook;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, NamedGroup, SignatureScheme};
use sha2::{Sha256, Sha512};
use std::cell::Cell;
use std::sync::{Arc, Mutex};

thread_local! {
    // rustls starts key exchange and encodes the ClientHello synchronously on the same thread.
    static CLIENT_HELLO_SECRET: Cell<Option<[u8; 32]>> = const { Cell::new(None) };
}

pub(crate) struct HandshakeSecret;

impl HandshakeSecret {
    pub(crate) fn begin() -> Self {
        CLIENT_HELLO_SECRET.set(None);
        Self
    }
}

impl Drop for HandshakeSecret {
    fn drop(&mut self) {
        CLIENT_HELLO_SECRET.set(None);
    }
}

#[derive(Debug)]
struct Group;
static GROUP: Group = Group;
#[derive(Debug)]
struct HybridGroup;
static HYBRID_GROUP: HybridGroup = HybridGroup;

const MLKEM_PUBLIC_BYTES: usize = 1184;
const MLKEM_CIPHERTEXT_BYTES: usize = 1088;

struct Active {
    secret: [u8; 32],
    public: [u8; 32],
}

impl Active {
    fn new() -> Result<Self, Error> {
        let secret =
            rpc_platform::random_bytes().map_err(|error| Error::General(error.to_string()))?;
        let public = x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        CLIENT_HELLO_SECRET.set(Some(secret));
        Ok(Self { secret, public })
    }

    fn shared(&self, peer: &[u8]) -> Result<[u8; 32], Error> {
        let p: [u8; 32] = peer
            .try_into()
            .map_err(|_| Error::General("bad x25519 key".into()))?;
        let shared = x25519_dalek::x25519(self.secret, p);
        if shared == [0; 32] {
            return Err(Error::General("invalid x25519 shared secret".into()));
        }
        Ok(shared)
    }
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(Active::new()?))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}
impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&self.shared(peer)?[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct ActiveHybrid {
    classical: Active,
    kem: DecapsulationKey,
    public: [u8; MLKEM_PUBLIC_BYTES + 32],
}

impl SupportedKxGroup for HybridGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let seed: [u8; 64] =
            rpc_platform::random_bytes().map_err(|error| Error::General(error.to_string()))?;
        let kem = DecapsulationKey::from_seed(seed.into());
        let classical = Active::new()?;
        let mut public = [0; MLKEM_PUBLIC_BYTES + 32];
        public[..MLKEM_PUBLIC_BYTES].copy_from_slice(kem.encapsulation_key().to_bytes().as_slice());
        public[MLKEM_PUBLIC_BYTES..].copy_from_slice(&classical.public);
        Ok(Box::new(ActiveHybrid {
            classical,
            kem,
            public,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, x25519) = peer
            .split_at_checked(MLKEM_CIPHERTEXT_BYTES)
            .ok_or_else(|| Error::General("truncated hybrid key share".into()))?;
        let x25519 = self.classical.shared(x25519)?;
        let ciphertext = Ciphertext::try_from(ciphertext)
            .map_err(|_| Error::General("bad ML-KEM ciphertext length".into()))?;
        let secret = self.kem.decapsulate(&ciphertext);
        let mut joined = [0; 64];
        joined[..32].copy_from_slice(&secret);
        joined[32..].copy_from_slice(&x25519);
        Ok(SharedSecret::from(&joined[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.classical.public))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&self.classical.shared(peer)?[..]))
    }
}

pub struct Reality {
    pub provider: Arc<CryptoProvider>,
    pub hook: RealityHook,
    pub verifier: Arc<RealityVerifier>,
}

pub fn build(pbk: [u8; 32], short_id: [u8; 8], chacha_only: bool) -> Reality {
    let auth: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    #[allow(deprecated)] // Keep ring for record encryption with a portable hybrid key exchange.
    let mut p = rustls::crypto::ring::default_provider();
    p.kx_groups = vec![&HYBRID_GROUP, &GROUP];
    if chacha_only {
        p.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
    } else {
        p.cipher_suites
            .retain(|s| s.version() == &rustls::version::TLS13);
    }
    let algs = p.signature_verification_algorithms;
    let auth2 = auth.clone();
    let hook = RealityHook(Arc::new(move |enc: &[u8]| {
        let secret = CLIENT_HELLO_SECRET.get().expect("kx secret");
        let shared = x25519_dalek::x25519(secret, pbk);
        let random = &enc[6..38];
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&random[..20]), &shared)
            .expand(b"REALITY", &mut key)
            .unwrap();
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
            .encrypt(
                Nonce::from_slice(&random[20..32]),
                Payload {
                    msg: &plain,
                    aad: enc,
                },
            )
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
        let key = self
            .auth
            .lock()
            .unwrap()
            .ok_or(Error::General("no auth key".into()))?;
        let (pk, sig) = ed25519_parts(end_entity.as_ref()).ok_or(Error::General(
            "REALITY: not an ed25519 cert (server fell back to real site)".into(),
        ))?;
        let mut m = <Hmac<Sha512> as Mac>::new_from_slice(&key).unwrap();
        m.update(&pk);
        if m.finalize().into_bytes().as_slice() == sig {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General(
                "REALITY: HMAC mismatch (wrong public key?)".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
