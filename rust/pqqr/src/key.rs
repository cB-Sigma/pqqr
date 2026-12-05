//! ML-DSA-44 signing keys, in the key files pqqr's Go command writes: PKCS#8
//! PEM holding the 32-byte seed, with the key's name in a "Name" header.

use crate::merkle::Hash;
use crate::note::{cosigned_message, Verifier};
use crate::{Error, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes, Signer as _};

/// PKCS#8 PrivateKeyInfo for ML-DSA-44 (id-ml-dsa-44, 2.16.840.1.101.3.4.3.17)
/// with the seed form of the private key, up to the seed's 32 bytes.
const PKCS8_PREFIX: [u8; 22] = [
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x04, 0x22, 0x80, 0x20,
];

/// A named ML-DSA-44 signing key: a log's key (named for its origin), or a
/// witness's.
#[derive(Clone)]
pub struct Key {
    seed: [u8; 32],
    sk: ml_dsa_44::PrivateKey,
    v: Verifier,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({})", self.v.name)
    }
}

impl Key {
    /// Makes a new key named name.
    pub fn generate(name: &str) -> Result<Key> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| Error::Io(format!("random: {e}")))?;
        Key::from_seed(name, seed)
    }

    fn from_seed(name: &str, seed: [u8; 32]) -> Result<Key> {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
        let v = Verifier::new(name, &pk.into_bytes())?;
        Ok(Key { seed, sk, v })
    }

    /// The key's name.
    pub fn name(&self) -> &str {
        &self.v.name
    }

    /// The verifier for the key's signatures.
    pub fn verifier(&self) -> &Verifier {
        &self.v
    }

    /// The verifier key (vkey) string, for verifiers to trust.
    pub fn vkey(&self) -> String {
        self.v.vkey()
    }

    /// The key as a PEM key file. Keep it secret.
    pub fn to_pem(&self) -> String {
        let mut der = PKCS8_PREFIX.to_vec();
        der.extend_from_slice(&self.seed);
        let b = B64.encode(der);
        let mut out = format!("-----BEGIN PRIVATE KEY-----\nName: {}\n\n", self.v.name);
        for line in b.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out + "-----END PRIVATE KEY-----\n"
    }

    /// Reads a PEM key file, as to_pem or the pqqr command writes them.
    pub fn from_pem(pem: &str) -> Result<Key> {
        let bad = |m: &str| Error::Invalid(format!("key file: {m}"));
        let body = pem
            .trim_start()
            .strip_prefix("-----BEGIN PRIVATE KEY-----")
            .and_then(|r| r.split_once("-----END PRIVATE KEY-----"))
            .ok_or_else(|| bad("not a PEM private key"))?
            .0;
        let mut name = None;
        let mut b64 = String::new();
        let mut lines = body.lines().map(str::trim).skip_while(|l| l.is_empty()).peekable();
        if lines.peek().is_some_and(|l| l.contains(':')) {
            for l in lines.by_ref() {
                if l.is_empty() {
                    break;
                }
                if let Some((k, v)) = l.split_once(':') {
                    if k.trim() == "Name" {
                        name = Some(v.trim().to_string());
                    }
                }
            }
        }
        for l in lines {
            b64.push_str(l);
        }
        let der = B64.decode(b64).map_err(|_| bad("bad base64"))?;
        if der.len() != PKCS8_PREFIX.len() + 32 || der[..PKCS8_PREFIX.len()] != PKCS8_PREFIX {
            return Err(bad("not an ML-DSA-44 key in seed form"));
        }
        let name = name.ok_or_else(|| bad("no Name header"))?;
        Key::from_seed(&name, der[PKCS8_PREFIX.len()..].try_into().unwrap())
    }

    /// A cosignature: an 8-byte time and the ML-DSA-44 signature.
    pub(crate) fn cosign(&self, t: u64, origin: &str, start: u64, end: u64, h: &Hash) -> Result<Vec<u8>> {
        let m = cosigned_message(&self.v.name, t, origin, start, end, h).ok_or_else(|| Error::Invalid("cannot sign this".into()))?;
        let sig = self.sk.try_sign(&m, &[]).map_err(|e| Error::Invalid(format!("signing: {e}")))?;
        let mut out = t.to_be_bytes().to_vec();
        out.extend_from_slice(&sig);
        Ok(out)
    }

    /// A signature line for a signed note.
    pub(crate) fn note_line(&self, sig: &[u8]) -> String {
        let mut b = self.v.hash.to_be_bytes().to_vec();
        b.extend_from_slice(sig);
        format!("\u{2014} {} {}\n", self.v.name, B64.encode(b))
    }
}
