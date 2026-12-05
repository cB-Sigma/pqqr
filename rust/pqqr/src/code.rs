//! A code: a payload and the proof that its issuer logged it.

use crate::merkle::{proof_len, record_hash, sha256, valid_subtree, Hash};
use crate::note::valid_name;
use crate::{base45, Error, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Starts every code's text: "PQ", the format version, ':'.
pub const PREFIX: &str = "PQ1:";
/// Separates a verifier page's address from the code in a code's link form.
pub const URL_MARKER: &str = "#pq1.";
/// The largest payload, in bytes.
pub const MAX_PAYLOAD: usize = 2048;
const VERSION: u8 = 1;
const ENTRY_LABEL: &[u8] = b"github.com/cb-sigma/pqqr/entry/v1\x00";

/// What a QR code carries: a payload, and the proof that its issuer logged
/// it. It holds no signature: that is on the subtree the proof leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// The issuer's log.
    pub origin: String,
    /// The first record of the subtree the proof leads to.
    pub start: u64,
    /// One past its last record.
    pub end: u64,
    /// The record's index in the log.
    pub index: u64,
    /// Hides the payload from whoever reads the log.
    pub salt: [u8; 16],
    /// From the record up to the subtree's hash.
    pub proof: Vec<Hash>,
    /// What the issuer vouches for.
    pub payload: Vec<u8>,
}

/// The log's entry for a code: a commitment to its payload.
pub(crate) fn entry(salt: &[u8; 16], payload: &[u8]) -> Hash {
    sha256(&[ENTRY_LABEL, salt, payload])
}

fn put_uvarint(b: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        b.push(v as u8 | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn uvarint(&mut self) -> Option<u64> {
        let (mut x, mut s) = (0u64, 0u32);
        for i in 0..10 {
            let b = *self.0.get(i)?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return None;
                }
                self.0 = &self.0[i + 1..];
                let v = x | (b as u64) << s;
                return (v <= 1 << 62).then_some(v);
            }
            x |= ((b & 0x7f) as u64) << s;
            s += 7;
        }
        None
    }

    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
}

impl Code {
    /// The code's leaf in the log's Merkle tree.
    pub fn record_hash(&self) -> Hash {
        record_hash(&entry(&self.salt, &self.payload))
    }

    /// Where the issuer's log keeps the signed subtree this code needs.
    pub fn subtree_path(&self) -> String {
        format!("subtree/{}-{}", self.start, self.end)
    }

    /// The binary code.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !valid_subtree(self.start, self.end) || self.index < self.start || self.index >= self.end {
            return Err(Error::Invalid("code: index not in subtree".into()));
        }
        if self.proof.len() != proof_len(self.start, self.end, self.index) {
            return Err(Error::Invalid("code: proof has the wrong length".into()));
        }
        if !valid_name(&self.origin) || self.payload.len() > MAX_PAYLOAD {
            return Err(Error::Invalid("code: bad origin or payload too long".into()));
        }
        let mut b = vec![VERSION];
        put_uvarint(&mut b, self.origin.len() as u64);
        b.extend_from_slice(self.origin.as_bytes());
        put_uvarint(&mut b, self.start);
        put_uvarint(&mut b, self.end - self.start);
        put_uvarint(&mut b, self.index - self.start);
        b.extend_from_slice(&self.salt);
        put_uvarint(&mut b, self.payload.len() as u64);
        b.extend_from_slice(&self.payload);
        for h in &self.proof {
            b.extend_from_slice(h);
        }
        Ok(b)
    }

    /// Decodes a binary code. Each code has exactly one encoding.
    pub fn from_bytes(b: &[u8]) -> Result<Code> {
        let bad = |w: &str| Error::Malformed(w.into());
        if b.first() != Some(&VERSION) {
            return Err(bad("unknown version"));
        }
        let mut r = Reader(&b[1..]);
        let n = r.uvarint().filter(|&n| n <= 255).ok_or_else(|| bad("origin"))?;
        let origin = std::str::from_utf8(r.take(n as usize).ok_or_else(|| bad("origin"))?)
            .map_err(|_| bad("origin"))?
            .to_string();
        if !valid_name(&origin) {
            return Err(bad("origin"));
        }
        let (start, size, off) = match (r.uvarint(), r.uvarint(), r.uvarint()) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => return Err(bad("subtree")),
        };
        if !valid_subtree(start, start.saturating_add(size)) || off >= size {
            return Err(bad("subtree"));
        }
        let salt: [u8; 16] = r.take(16).ok_or_else(|| bad("salt"))?.try_into().unwrap();
        let n = r.uvarint().filter(|&n| n as usize <= MAX_PAYLOAD).ok_or_else(|| bad("payload"))?;
        let payload = r.take(n as usize).ok_or_else(|| bad("payload"))?.to_vec();
        let (end, index) = (start + size, start + off);
        let want = proof_len(start, end, index);
        if r.0.len() != want * 32 {
            return Err(bad("proof length"));
        }
        let proof = r.0.chunks(32).map(|c| c.try_into().unwrap()).collect();
        let c = Code {
            origin,
            start,
            end,
            index,
            salt,
            proof,
            payload,
        };
        if c.to_bytes().ok().as_deref() != Some(b) {
            return Err(bad("not canonical"));
        }
        Ok(c)
    }

    /// The code's text, as it goes in a QR code: PREFIX and base45.
    pub fn to_text(&self) -> String {
        format!("{PREFIX}{}", base45::encode(&self.to_bytes().expect("a valid code")))
    }

    /// The code as a link to a verifier page at base, the code in the
    /// fragment. Makes a larger QR code than to_text.
    pub fn to_link(&self, base: &str) -> String {
        format!(
            "{}{URL_MARKER}{}",
            base.trim_end_matches('#'),
            URL_SAFE_NO_PAD.encode(self.to_bytes().expect("a valid code"))
        )
    }

    /// Decodes a code's text, or its link form.
    pub fn parse(text: &str) -> Result<Code> {
        let s = text.trim();
        if let Some((_, frag)) = s.split_once(URL_MARKER) {
            let b = URL_SAFE_NO_PAD
                .decode(frag)
                .map_err(|_| Error::Malformed("malformed code link".into()))?;
            return Code::from_bytes(&b);
        }
        let rest = s
            .strip_prefix(PREFIX)
            .ok_or_else(|| Error::Malformed(format!("not a pqqr code (it does not start with {PREFIX:?})")))?;
        Code::from_bytes(&base45::decode(rest).ok_or_else(|| Error::Malformed("not base45".into()))?)
    }
}
