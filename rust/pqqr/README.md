# pqqr

Post-quantum signed QR codes that still scan. Codes signed with ML-DSA-44
(FIPS 204) through a transparency log: a signature per batch, and in each
code a Merkle proof of a few hundred bytes instead of a 2.4 KB signature.

```rust
use pqqr::{DirStore, Key, Log, Policy};

// Make codes
let key = Key::generate("tickets.example.com/2026")?;
std::fs::write("issuer.key", key.to_pem())?;
let mut log = Log::create(DirStore::new("log")?, key.clone())?;
let codes = log.issue(&[b"Admit one. Seat 14".to_vec()])?;
std::fs::write("ticket.svg", pqqr::qr_svg(&codes[0].to_text())?)?;

// Check them: with the signed subtree the code needs, from the log
// (served at https://tickets.example.com/2026/, at codes[0].subtree_path())
let policy = Policy::new(&key.vkey())?;
let code = pqqr::verify(&scanned, &policy, &log.subtree_note(&codes[0])?)?;
```

This crate makes and checks the same codes, keys and logs as pqqr's Go
command and library, npm package and browser page; CI checks it against
test vectors from the Go code and has both append to one log. See
https://github.com/cB-Sigma/pqqr for how it works and its limits.

Apache-2.0.
