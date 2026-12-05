# pqqr formats, version 1

This is what pqqr writes and reads, precisely enough to implement a verifier
without reading pqqr's code. Hashes are SHA-256. Merkle trees are RFC 6962's.
Numbers in text are ASCII decimal with no leading zeros. Base64 is standard
and padded (RFC 4648 section 4), and must be canonical.

## Keys and signatures

All signatures are ML-DSA-44 (FIPS 204, pure, empty context), made as
[c2sp.org/tlog-cosignature](https://c2sp.org/tlog-cosignature) defines. A
signer has a name: the log's origin for the issuer, or the witness's name.
It signs this structure, in the TLS presentation language:

```
struct {
    uint8 label[12] = "subtree/v1\n\0";
    opaque cosigner_name<1..2^8-1>;
    uint64 timestamp;
    opaque log_origin<1..2^8-1>;
    uint64 start;
    uint64 end;
    uint8 hash[32];
} CosignedSubtree;
```

A signature is encoded as the 8-byte big-endian timestamp followed by the
2420-byte ML-DSA-44 signature. On a checkpoint, the timestamp is the time of
signing, `start` is 0 and `end` is the tree size. On a subtree, the timestamp
is 0.

The verifier key (vkey) is a [c2sp.org/signed-note](https://c2sp.org/signed-note)
key of type `0x06`: `NAME+KEYID+BASE64(0x06 || public key)`. The key ID is the
first 4 bytes of SHA-256(name || 0x0A || 0x06 || public key), in hex.

## The log

The log follows [c2sp.org/tlog-tiles](https://c2sp.org/tlog-tiles), served from
a URL prefix, by default `https://ORIGIN/`:

- `checkpoint` is a [c2sp.org/tlog-checkpoint](https://c2sp.org/tlog-checkpoint)
  with no extension lines, as a signed note. It is signed by the issuer and
  possibly by witnesses.
- `tile/<L>/<N>[.p/<W>]` are the Merkle tree tiles.
- `tile/entries/<N>[.p/<W>]` are the entry bundles: each entry is a big-endian
  uint16 length (always 32) followed by the entry.

An **entry** is a commitment to a code's payload:

```
entry = SHA-256("github.com/cb-sigma/pqqr/entry/v1" || 0x00 || salt || payload)
```

Here `salt` is the code's 16 random bytes. The record hash, the tree's leaf,
is RFC 6962's SHA-256(0x00 || entry).

pqqr adds two kinds of files to tlog-tiles:

- `subtree/<start>-<end>` is a signed subtree, described below.
- `subtrees` lists every subtree the issuer has published, one per line as
  `<start> <end>`, in the order they were published.

## Subtrees

`[start, end)` is a **subtree** when `0 <= start < end` and `start` is a
multiple of the smallest power of two that is not below `end - start`. Its hash
is the RFC 6962 Merkle tree hash of records `start` to `end - 1`. This is the
definition in draft-ietf-plants-merkle-tree-certs.

Each `issue` appends records `[old, new)` to the log and publishes the subtrees
that cover them. There are at most two: `[mid, new)`, and the smallest subtree
`[left, mid)` with `left <= old`. Here `mid` is `new - 1` with every bit below
the highest bit in which `old` and `new - 1` differ cleared. If `new - old` is
1, the only subtree is `[old, new)`.

A **signed subtree** is a [c2sp.org/signed-note](https://c2sp.org/signed-note)
whose text is:

```
github.com/cb-sigma/pqqr/subtree/v1
<origin>
<start> <end>
<base64 subtree hash>
```

Each signature line is `— NAME BASE64(key ID || signature)`, where the
signature is a subtree cosignature (timestamp 0). A witness's subtree
cosignature uses the same format, so one note carries the issuer's signature
and the witnesses'.

## Codes

A code in binary:

| field | encoding |
|---|---|
| version | 1 byte: `0x01` |
| origin | uvarint length (1 to 255), then the bytes |
| start | uvarint |
| end − start | uvarint |
| index − start | uvarint |
| salt | 16 bytes |
| payload | uvarint length (0 to 2048), then the bytes |
| proof | the rest: 32-byte hashes |

Uvarints are those of Go's `encoding/binary` (LEB128), and must be minimal. The
proof has exactly as many hashes as an inclusion proof of `index` in
`[start, end)` needs. These are RFC 6962's audit path within the subtree,
listed from the record upward. Each code has exactly one encoding; anything
else is rejected.

The **text** of a code, which is what goes in the QR code, is `PQ1:` followed by
the base45 (RFC 9285) of the binary. Every character is in the QR alphanumeric
set. pqqr's QR codes are alphanumeric mode, error correction level M, in the
smallest version that fits.

## Verifying a code

1. Parse the text and the binary, rejecting anything non-canonical.
2. Find the policy for the code's origin. It holds the issuer's vkey, which
   must be named as the origin, the witnesses' vkeys, and a quorum. If there is
   no policy for the origin, reject.
3. Get the signed subtree `[start, end)`, from a cache or from
   `<prefix>/subtree/<start>-<end>`. Check that it carries a valid signature by
   the issuer, valid signatures by at least `quorum` distinct witnesses, and
   the code's origin, start and end.
4. Compute the record hash from the salt and payload, run the proof up to
   `[start, end)` (RFC 6962 section 2.1.1, within the subtree), and compare the
   result with the signed hash.

The payload is then the issuer's.

## Auditing and witnessing

An auditor fetches the checkpoint and checks it against the policy. For every
line of `subtrees`, it computes the subtree's hash from the tiles and compares
it with the signed subtree. A witness also keeps the last checkpoint it
cosigned, and checks that the tree hash at that size has not changed, before
it cosigns the new checkpoint and the new subtrees.
