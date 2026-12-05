# Security

## Reporting a vulnerability

Please report it privately through GitHub's
[security advisories](https://github.com/cB-Sigma/pqqr/security/advisories/new),
not in a public issue. We aim to answer within three working days.

## What pqqr promises

- `Client.Verify` accepts a code only if its record is in a subtree signed by
  the issuer's ML-DSA-44 key under the code's origin, and cosigned by at least
  the policy's quorum of witnesses. The record commits to the payload and salt
  exactly, and each code has exactly one encoding.
- A cached subtree is verified again every time it is read: the cache needs no
  protection beyond what an attacker could fetch anyway.
- `Client.Cosign` cosigns a checkpoint only if the log grew from the last one
  this witness cosigned, and cosigns a subtree only if it is in the log at
  that checkpoint.
- The log holds salted commitments, never payloads.

Everything cryptographic is Go's standard library (`crypto/mldsa`,
`crypto/sha256`) and `golang.org/x/mod/sumdb` (the Go checksum database's
Merkle tree and signed notes). pqqr's own code is the subtree arithmetic, the
formats, and the issuing and checking around them, which is where the review
effort goes.

## Review log

pqqr has had no outside audit. These are our own passes.

### December 2026: before v0.1.0

- The subtree arithmetic, the cosignature format, the log's tiles and entry
  bundles, and c2sp.org/tlog-proof output are tested against torchwood, an
  independent implementation, in CI.
- QR codes are tested against zxing-cpp, an independent decoder, in CI.
- An adversarial review of the whole tree (reviewer reproducers became the
  tests in `regress_test.go`) found, and we fixed:
  - **Critical: a witness could cosign what it never audited.** `Cosign`
    fetched each subtree note twice, once to audit and once to sign, and
    fetched the checkpoint twice, once for the consistency check and once for
    the audit. A malicious log could serve honest bytes to the first fetch
    and a forged subtree or a fork to the second, and get the forgery
    cosigned. The witness now fetches the checkpoint once and cosigns exactly
    the note bytes it audited. `CosignSubtreeNote` also checks the issuer's
    signature and origin itself.
  - `issue -out` signed and logged a batch before finding that a payload was
    too long for a QR code, losing those codes. Every payload is checked to
    fit, at the worst case, before anything is logged, and all code texts are
    printed before any image is written.
  - An `issue` that crashed after signing its subtrees but before its
    checkpoint left signed subtrees the next run re-signed with other
    hashes; verifiers that had cached the first kept rejecting the second,
    and audits failed. The next `issue` now repairs the log first, verifiers
    refetch a cached subtree whose proof does not match, and subtrees listed
    past the checkpoint are skipped until a checkpoint covers them.
  - `add-cosignatures` copied any signature line, so one corrupted line made
    a batch fail for every verifier listing that witness. It now keeps only
    valid signatures from the witnesses named with `-witness`, one each.
  - A payload with newlines, terminal escapes or bidirectional controls
    could print a fake `VERIFIED` line. `verify` now prefixes every payload
    line and replaces control and format characters; `-raw` writes the bytes
    with the status on stderr.
  - An origin of `..` wrote cache files outside the cache directory, and an
    origin equal to the subtree header made checkpoints unverifiable. Both
    are refused, and cache directories are escaped.
  - Fetches had no timeout or size limit, and followed redirects. They now
    time out after 30 s, refuse redirects and responses over 16 MiB.
  - Smaller: `Verify` returned a code alongside an error; witnesses in a
    quorum are counted by key, not by name; usage errors exit 2; the log
    fsyncs its directory after each rename.

## Known limits

- With a quorum of 0, a verifier trusts the issuer alone, and the log only
  helps those who audit it.
- Checkpoint timestamps are not checked: a verifier offline from the log can
  be shown an old checkpoint. This matters for `sync` and `audit`, not for
  verifying a code, which needs only its signed subtree.
- Fetching a subtree online tells the log's server which batch a code is
  from. Sync ahead to avoid that.
