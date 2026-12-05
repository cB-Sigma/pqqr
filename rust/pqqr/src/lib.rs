//! Post-quantum signed QR codes that still scan.
//!
//! pqqr signs codes with ML-DSA-44 (FIPS 204) through a transparency log:
//! each batch of codes is covered by one or two signed subtrees of the log,
//! and a code carries a Merkle proof of a few hundred bytes instead of a
//! 2,420-byte signature. This crate is a second implementation of
//! [pqqr](https://github.com/cB-Sigma/pqqr), compatible with its Go command,
//! library and npm package: the same codes, keys and logs.
//!
//! ```
//! use pqqr::{Key, Log, MemStore, Policy};
//!
//! // Issue
//! let key = Key::generate("tickets.example.com/2026").unwrap();
//! let mut log = Log::create(MemStore::default(), key.clone()).unwrap();
//! let codes = log.issue(&[b"Admit one. Seat 14".to_vec()]).unwrap();
//! let svg = pqqr::qr_svg(&codes[0].to_text()).unwrap();
//!
//! // Verify, with the signed subtree note the code needs from the log
//! let policy = Policy::new(&key.vkey()).unwrap();
//! let note = log.subtree_note(&codes[0]).unwrap();
//! let code = pqqr::verify(&codes[0].to_text(), &policy, &note).unwrap();
//! assert_eq!(code.payload, b"Admit one. Seat 14");
//! # let _ = svg;
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod base45;
mod code;
mod key;
mod log;
mod merkle;
mod note;
mod qr;
mod verify;

pub use code::{Code, MAX_PAYLOAD, PREFIX, URL_MARKER};
pub use key::Key;
pub use log::{Checkpoint, DirStore, Log, MemStore, Store};
pub use merkle::{cover_interval, valid_subtree, Hash};
pub use note::{Subtree, Verifier};
pub use qr::{qr_matrix, qr_svg, QrMatrix};
pub use verify::{verify, verify_code, Policy};

use std::fmt;

/// Why something failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not a pqqr code, or not one this version reads.
    Malformed(String),
    /// A well-formed code that fails to verify: forged, altered, or from an
    /// issuer other than the one trusted.
    NotVerified(String),
    /// A bad key, name or argument.
    Invalid(String),
    /// Reading or writing a log failed.
    Io(String),
}

impl Error {
    /// Reports whether a code failed to verify, as opposed to anything else
    /// going wrong.
    pub fn is_not_verified(&self) -> bool {
        matches!(self, Error::NotVerified(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(m) => write!(f, "malformed code: {m}"),
            Error::NotVerified(m) => write!(f, "not verified: {m}"),
            Error::Invalid(m) | Error::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;
