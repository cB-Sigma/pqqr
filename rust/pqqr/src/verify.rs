//! Checking codes against the signed subtrees they need.

use crate::code::Code;
use crate::merkle::record_root;
use crate::note::{open, parse_subtree_text, Subtree, Verifier};
use crate::{Error, Result};

/// Whom to trust for one issuer: its key, and optionally witnesses, of
/// which at least quorum must have cosigned each subtree.
#[derive(Debug, Clone)]
pub struct Policy {
    /// The issuer's key; its name is the log's origin.
    pub issuer: Verifier,
    /// Witness keys.
    pub witnesses: Vec<Verifier>,
    /// How many distinct witnesses must have cosigned.
    pub quorum: usize,
}

impl Policy {
    /// Trusts the issuer with this verifier key, and no witnesses.
    pub fn new(issuer_vkey: &str) -> Result<Policy> {
        Ok(Policy {
            issuer: Verifier::parse(issuer_vkey)?,
            witnesses: vec![],
            quorum: 0,
        })
    }

    /// Also requires quorum of these witnesses.
    pub fn with_witnesses<S: AsRef<str>>(mut self, vkeys: &[S], quorum: usize) -> Result<Policy> {
        self.witnesses = vkeys.iter().map(|k| Verifier::parse(k.as_ref())).collect::<Result<_>>()?;
        if quorum > self.witnesses.len() {
            return Err(Error::Invalid("quorum is more than the witnesses".into()));
        }
        self.quorum = quorum;
        Ok(self)
    }

    /// The log the policy is for.
    pub fn origin(&self) -> &str {
        self.issuer.name()
    }

    /// Verifies a signed subtree note against the policy.
    pub fn check_subtree(&self, note: &[u8]) -> Result<Subtree> {
        let mut known = vec![&self.issuer];
        known.extend(self.witnesses.iter());
        let (text, sigs) = open(note, &known)?;
        let s = parse_subtree_text(text)?;
        if s.origin != self.origin() {
            return Err(Error::NotVerified(format!("subtree of {}, not {}", s.origin, self.origin())));
        }
        if !sigs.iter().any(|g| g.name == self.issuer.name && g.hash == self.issuer.hash) {
            return Err(Error::NotVerified("subtree is not signed by its issuer".into()));
        }
        let mut keys: Vec<&[u8]> = vec![];
        for g in &sigs {
            for w in &self.witnesses {
                if g.name == w.name && g.hash == w.hash && !keys.contains(&w.key_bytes.as_slice()) {
                    keys.push(&w.key_bytes);
                }
            }
        }
        if keys.len() < self.quorum {
            return Err(Error::NotVerified(format!(
                "subtree has {} of the {} witness cosignatures required",
                keys.len(),
                self.quorum
            )));
        }
        Ok(s)
    }
}

/// Checks a parsed code against a policy and the signed subtree note it
/// needs, code.subtree_path() in the issuer's log.
pub fn verify_code(code: &Code, policy: &Policy, subtree_note: &[u8]) -> Result<()> {
    if code.origin != policy.origin() {
        return Err(Error::NotVerified(format!("issued by {}, not {}", code.origin, policy.origin())));
    }
    let s = policy.check_subtree(subtree_note)?;
    if s.start != code.start || s.end != code.end {
        return Err(Error::NotVerified("the subtree note is not the code's subtree".into()));
    }
    if record_root(&code.proof, code.start, code.end, code.index, code.record_hash()) != Some(s.hash) {
        return Err(Error::NotVerified(
            "the code is not in its issuer's log (altered, or forged)".into(),
        ));
    }
    Ok(())
}

/// Parses and checks a code's text (or link) and returns the code, whose
/// payload the issuer vouches for.
pub fn verify(text: &str, policy: &Policy, subtree_note: &[u8]) -> Result<Code> {
    let code = Code::parse(text)?;
    verify_code(&code, policy, subtree_note)?;
    Ok(code)
}
