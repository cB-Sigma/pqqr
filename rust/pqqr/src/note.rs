//! ML-DSA-44 cosignatures (c2sp.org/tlog-cosignature) in signed notes
//! (c2sp.org/signed-note), on checkpoints and subtrees.

use crate::merkle::{sha256, valid_subtree, Hash};
use crate::{Error, Result};
use base64::alphabet::STANDARD;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD as B64};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Verifier as _};

pub(crate) const ALG_MLDSA44: u8 = 0x06;
pub(crate) const SIG_SIZE: usize = 8 + ml_dsa_44::SIG_LEN;
pub(crate) const SUBTREE_HEADER: &str = "github.com/cb-sigma/pqqr/subtree/v1\n";
const SIG_PREFIX: &str = "\u{2014} ";

/// Lenient base64 for signature lines, as golang.org/x/mod/sumdb/note reads
/// them: padding required, trailing bits allowed.
const B64_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

/// A key name, per c2sp.org/signed-note: non-empty, at most 255 bytes, no
/// spaces, no '+', no control characters.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && format!("{name}\n") != SUBTREE_HEADER
        && !name.chars().any(|c| c == '+' || c.is_whitespace() || c.is_control())
}

/// Checks one party's ML-DSA-44 cosignatures: a verifier key.
#[derive(Clone)]
pub struct Verifier {
    pub(crate) name: String,
    pub(crate) key: ml_dsa_44::PublicKey,
    pub(crate) key_bytes: Vec<u8>,
    pub(crate) hash: u32,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Verifier({}+{:08x})", self.name, self.hash)
    }
}

impl Verifier {
    pub(crate) fn new(name: &str, key_bytes: &[u8]) -> Result<Verifier> {
        if !valid_name(name) {
            return Err(Error::Invalid(format!("{name:?} is not a valid key name")));
        }
        let arr: [u8; ml_dsa_44::PK_LEN] = key_bytes
            .try_into()
            .map_err(|_| Error::Invalid("verifier key: not an ML-DSA-44 public key".into()))?;
        let key = ml_dsa_44::PublicKey::try_from_bytes(arr).map_err(|e| Error::Invalid(format!("verifier key: {e}")))?;
        let h = sha256(&[name.as_bytes(), &[b'\n', ALG_MLDSA44], key_bytes]);
        Ok(Verifier {
            name: name.into(),
            key,
            key_bytes: key_bytes.to_vec(),
            hash: u32::from_be_bytes([h[0], h[1], h[2], h[3]]),
        })
    }

    /// Parses a verifier key (vkey), NAME+HASH+BASE64, of type 0x06.
    pub fn parse(vkey: &str) -> Result<Verifier> {
        let bad = || Error::Invalid("malformed verifier key".into());
        let mut parts = vkey.trim().splitn(3, '+');
        let (name, hash16, key64) = (
            parts.next().ok_or_else(bad)?,
            parts.next().ok_or_else(bad)?,
            parts.next().ok_or_else(bad)?,
        );
        if hash16.len() != 8 || !hash16.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let hash = u32::from_str_radix(hash16, 16).map_err(|_| bad())?;
        let key = B64.decode(key64).map_err(|_| bad())?;
        match key.first() {
            None => return Err(bad()),
            Some(&ALG_MLDSA44) => {}
            Some(t) => return Err(Error::Invalid(format!("verifier key of type {t:#x}, want ML-DSA-44 (0x06)"))),
        }
        let v = Verifier::new(name, &key[1..])?;
        if v.hash != hash {
            return Err(Error::Invalid("verifier key hash does not match its key".into()));
        }
        Ok(v)
    }

    /// The key's name: a log's origin, or a witness's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key hash in signature lines.
    pub fn key_hash(&self) -> u32 {
        self.hash
    }

    /// The verifier key (vkey) string.
    pub fn vkey(&self) -> String {
        let mut k = vec![ALG_MLDSA44];
        k.extend_from_slice(&self.key_bytes);
        format!("{}+{:08x}+{}", self.name, self.hash, B64.encode(k))
    }

    /// Checks a cosignature on a note's text: a checkpoint, or a subtree note.
    pub(crate) fn verify_note(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIG_SIZE {
            return false;
        }
        let t = u64::from_be_bytes(sig[..8].try_into().unwrap());
        let (origin, start, end, h) = if msg.starts_with(SUBTREE_HEADER.as_bytes()) && msg.iter().filter(|&&b| b == b'\n').count() == 4 {
            match parse_subtree_text(msg) {
                Ok(s) if t == 0 => (s.origin, s.start, s.end, s.hash),
                _ => return false,
            }
        } else {
            match crate::log::Checkpoint::parse(msg) {
                Ok(c) => (c.origin, 0, c.size, c.hash),
                Err(_) => return false,
            }
        };
        let Some(m) = cosigned_message(&self.name, t, &origin, start, end, &h) else {
            return false;
        };
        let s: [u8; ml_dsa_44::SIG_LEN] = sig[8..].try_into().unwrap();
        self.key.verify(&m, &s, &[])
    }
}

/// The CosignedSubtree structure of c2sp.org/tlog-cosignature.
pub(crate) fn cosigned_message(name: &str, t: u64, origin: &str, start: u64, end: u64, h: &Hash) -> Option<Vec<u8>> {
    if name.is_empty() || name.len() > 255 || origin.is_empty() || origin.len() > 255 {
        return None;
    }
    if t > i64::MAX as u64 || (t != 0 && start != 0) || end < start {
        return None;
    }
    let mut m = b"subtree/v1\n\x00".to_vec();
    m.push(name.len() as u8);
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(&t.to_be_bytes());
    m.push(origin.len() as u8);
    m.extend_from_slice(origin.as_bytes());
    m.extend_from_slice(&start.to_be_bytes());
    m.extend_from_slice(&end.to_be_bytes());
    m.extend_from_slice(h);
    Some(m)
}

/// A canonical decimal: no sign, no leading zeros.
pub(crate) fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&n| n <= i64::MAX as u64)
}

/// A canonical base64 SHA-256 hash.
pub(crate) fn parse_hash(s: &str) -> Option<Hash> {
    let b = B64.decode(s).ok()?;
    let h: Hash = b.try_into().ok()?;
    (B64.encode(h) == s).then_some(h)
}

/// A signed statement that a log's records [start, end) hash to hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subtree {
    /// The log.
    pub origin: String,
    /// The first record.
    pub start: u64,
    /// One past the last record.
    pub end: u64,
    /// The Merkle tree hash of the records.
    pub hash: Hash,
}

impl Subtree {
    pub(crate) fn text(&self) -> String {
        format!(
            "{SUBTREE_HEADER}{}\n{} {}\n{}\n",
            self.origin,
            self.start,
            self.end,
            B64.encode(self.hash)
        )
    }
}

pub(crate) fn parse_subtree_text(text: &[u8]) -> Result<Subtree> {
    let bad = || Error::NotVerified("malformed subtree note".into());
    let text = std::str::from_utf8(text).map_err(|_| bad())?;
    let rest = text.strip_prefix(SUBTREE_HEADER).ok_or_else(bad)?;
    let lines: Vec<&str> = rest.split('\n').collect();
    if lines.len() != 4 || !lines[3].is_empty() || !valid_name(lines[0]) {
        return Err(bad());
    }
    let (a, b) = lines[1].split_once(' ').ok_or_else(bad)?;
    let (start, end, hash) = (
        parse_decimal(a).ok_or_else(bad)?,
        parse_decimal(b).ok_or_else(bad)?,
        parse_hash(lines[2]).ok_or_else(bad)?,
    );
    if !valid_subtree(start, end) {
        return Err(bad());
    }
    Ok(Subtree {
        origin: lines[0].into(),
        start,
        end,
        hash,
    })
}

/// A signature line that a known verifier checked.
pub(crate) struct Sig {
    pub(crate) name: String,
    pub(crate) hash: u32,
}

/// Opens a signed note as golang.org/x/mod/sumdb/note.Open does: returns its
/// text and the signatures by known verifiers, each checked. Unknown
/// signatures are skipped, a bad one by a known key fails the note, and at
/// least one must be known.
pub(crate) fn open<'a>(msg: &'a [u8], known: &[&Verifier]) -> Result<(&'a [u8], Vec<Sig>)> {
    let bad = |m: &str| Error::NotVerified(format!("note: {m}"));
    let s = std::str::from_utf8(msg).map_err(|_| bad("malformed"))?;
    if s.chars().any(|c| (c as u32) < 0x20 && c != '\n') {
        return Err(bad("malformed"));
    }
    let split = s.rfind("\n\n").ok_or_else(|| bad("malformed"))?;
    let (text, mut sigs) = (&msg[..split + 1], &s[split + 2..]);
    if sigs.is_empty() || !sigs.ends_with('\n') {
        return Err(bad("malformed"));
    }
    let mut out: Vec<Sig> = Vec::new();
    let mut count = 0;
    while let Some(i) = sigs.find('\n') {
        let line = &sigs[..i];
        sigs = &sigs[i + 1..];
        let line = line.strip_prefix(SIG_PREFIX).ok_or_else(|| bad("malformed"))?;
        let (name, b64) = line.split_once(' ').unwrap_or((line, ""));
        let sig = B64_LENIENT.decode(b64).map_err(|_| bad("malformed"))?;
        if name.is_empty() || name.contains('+') || name.chars().any(char::is_whitespace) || b64.is_empty() || sig.len() < 5 {
            return Err(bad("malformed"));
        }
        count += 1;
        if count > 100 {
            return Err(bad("malformed"));
        }
        let hash = u32::from_be_bytes(sig[..4].try_into().unwrap());
        let matches: Vec<&&Verifier> = known.iter().filter(|v| v.name == name && v.hash == hash).collect();
        let Some(v) = matches.first() else { continue };
        if matches.iter().any(|w| w.key_bytes != v.key_bytes) {
            return Err(bad(&format!("ambiguous key {name}+{hash:08x}")));
        }
        if out.iter().any(|s| s.name == name && s.hash == hash) {
            continue;
        }
        if !v.verify_note(text, &sig[4..]) {
            return Err(bad(&format!("invalid signature for key {name}+{hash:08x}")));
        }
        out.push(Sig { name: name.into(), hash });
    }
    if out.is_empty() {
        return Err(bad("no signature by a known key"));
    }
    Ok((text, out))
}
