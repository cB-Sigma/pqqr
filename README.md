# pqqr

**QR codes signed with a post-quantum signature, small enough to scan.**
Tickets, certificates, permits, product labels, ID cards: anything printed with
a QR code that has to be checked as genuine. pqqr signs codes with ML-DSA-44
(FIPS 204), so they cannot be forged once quantum computers break the ECDSA and
RSA signatures in today's signed QR codes. The codes stay small enough to scan.

```sh
pqqr init  -origin tickets.example.com/2026          # an issuer key and an empty log
pqqr issue -out qr/ -f attendees.txt                  # one code per line: qr/0.png, qr/1.png ...
pqqr verify -vkey "$VKEY" 'PQ1:...'                   # VERIFIED: issued by tickets.example.com/2026
```

## The problem

Signed QR codes are everywhere: the EU's digital COVID certificates, India's
Aadhaar secure QR and e-invoice QR codes, the security field of IATA boarding
passes, event tickets. They are signed with ECDSA or RSA. A
cryptographically relevant quantum computer forges those. Anyone holding one
could then mint a valid-looking pass, certificate or invoice for anyone.

Swapping in a post-quantum signature does not work. An ML-DSA-44 signature is
2,420 bytes, and SLH-DSA's smallest is 7,856. A QR code holds at most about
2,900 bytes, at version 40 (177×177 modules, low error correction), and such
codes are hard to scan from paper or a phone screen. A code with an ML-DSA
signature in it does not fit at the usual error-correction level, and barely
fits at the lowest one.

## The idea

Keep the signature out of the code. The signature is made once for a whole
batch, and the code carries only a proof that it belongs to that batch.

- The issuer keeps a **transparency log**: a Merkle tree of every code it has
  issued. The log stores a salted hash of each code, never the payload.
- Each batch, whether one code or a million, is covered by one or two
  **subtrees** of that tree. The issuer signs each subtree once with ML-DSA-44.
- A **code** carries its payload, a salt, and a Merkle **inclusion proof** of
  its record in the subtree: one hash per doubling of the batch size.
- A **verifier** checks the proof against the signed subtree. It fetches the
  subtree the first time it needs it, or syncs ahead of time to work offline.

This is the design of Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs),
the IETF's answer to post-quantum signatures being too big for TLS, applied to
QR codes. pqqr is built on the specifications that work produced:
[c2sp.org/tlog-tiles](https://c2sp.org/tlog-tiles) for the log,
[c2sp.org/tlog-cosignature](https://c2sp.org/tlog-cosignature) for the
ML-DSA-44 signatures, and [c2sp.org/tlog-checkpoint](https://c2sp.org/tlog-checkpoint).

Code sizes, for a 52-byte payload ("Admit one. Hall 2, row C, seat 14.
2026-12-31 20:00"), at error correction level M:

| codes in the batch | proof hashes | code bytes | text characters | QR modules |
|---:|---:|---:|---:|---:|
| 1 | 0 | 102 | 157 | 45×45 |
| 100 | 7 | 327 | 495 | 73×73 |
| 1,000 | 10 | 423 | 639 | 81×81 |
| 10,000 | 14 | 552 | 832 | 93×93 |
| 1,000,000 | 20 | 744 | 1,120 | 105×105 |

A code with the ML-DSA-44 signature inside would need about 3,780 characters.
That is more than a version 40 code holds at level M (3,391).

### What the log adds

Because every code is in a public, append-only log, an issuer cannot quietly
issue codes. The log records that something was issued and when; the salted
hashes do not reveal what. **Witnesses**, independent parties, can check
that the log only grows and that every signed subtree is in it, and then
cosign. A verifier can require their cosignatures. Then even someone holding
the issuer's key cannot issue codes outside the public log without the
witnesses seeing it.

## Install

pqqr comes as a command-line tool (`pqqr`), a web page, and libraries for
JavaScript, Python, Rust and Go. They all make and check the same codes, so
pick whichever fits; a code issued by one verifies in all the others.

| You want to | Use | Install |
|---|---|---|
| Issue or check codes from a terminal or script | the `pqqr` command | see below, by platform |
| Make or check codes with nothing installed | the web page | open [cb-sigma.github.io/pqqr](https://cb-sigma.github.io/pqqr/) |
| Build pqqr into a web or Node app | [`pqqr-wasm`](https://www.npmjs.com/package/pqqr-wasm) | `npm install pqqr-wasm` |
| Build pqqr into a Python app | [`pqqr`](https://pypi.org/project/pqqr/) | `pip install pqqr` |
| Build pqqr into a Rust app | [`pqqr`](https://crates.io/crates/pqqr) | `cargo add pqqr` |
| Build pqqr into a Go app | `github.com/cB-Sigma/pqqr` | `go get github.com/cB-Sigma/pqqr` |

### The `pqqr` command

Each [release](https://github.com/cB-Sigma/pqqr/releases/latest) has a
single static binary for Linux (x86-64, ARM64, ARMv7), macOS (Intel, Apple
silicon), Windows (x86-64, ARM64) and FreeBSD (x86-64, ARM64), with no
dependencies.

**Linux, macOS, FreeBSD**, with the install script:

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqqr/main/install.sh | sh
```

It picks the right build, checks it against the release's `checksums.txt`, and
checks who built it when `cosign` or `gh` is installed. It installs to
`/usr/local/bin` (asking for `sudo` if it needs to). To change that, set these
before `sh`: `PQQR_INSTALL_DIR=~/.local/bin`, `PQQR_VERSION=v0.1.1` for a
given release, or `PQQR_REQUIRE_SIGNATURE=1` to refuse a release whose
builder cannot be checked.

**Debian, Ubuntu** (`.deb`), **Fedora, RHEL, openSUSE** (`.rpm`), **Alpine** (`.apk`):

```sh
v=0.1.1 arch=amd64    # or arm64, armv7
url=https://github.com/cB-Sigma/pqqr/releases/download/v$v

curl -fsSLO $url/pqqr_${v}_linux_$arch.deb && sudo apt install ./pqqr_${v}_linux_$arch.deb
sudo dnf install $url/pqqr_${v}_linux_$arch.rpm
curl -fsSLO $url/pqqr_${v}_linux_$arch.apk && sudo apk add --allow-untrusted pqqr_${v}_linux_$arch.apk
```

These put `pqqr` in `/usr/bin` and let the package manager remove it later.

**Windows**, in PowerShell (use `arm64` in place of `amd64` on ARM):

```powershell
$dir = "$env:LOCALAPPDATA\Programs\pqqr"
Invoke-WebRequest https://github.com/cB-Sigma/pqqr/releases/latest/download/pqqr_windows_amd64.zip -OutFile "$env:TEMP\pqqr.zip"
Expand-Archive -Force "$env:TEMP\pqqr.zip" $dir
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$dir", "User")
```

Open a new terminal, then run `pqqr version`.

**Any platform with Go 1.27 or later:**

```sh
go install github.com/cB-Sigma/pqqr/cmd/pqqr@latest
```

**By hand:** download the archive for your platform from the
[release page](https://github.com/cB-Sigma/pqqr/releases/latest), unpack it,
and put `pqqr` (`pqqr.exe` on Windows) somewhere on your `PATH`. On macOS, a
binary downloaded with a browser is quarantined; clear that with
`xattr -d com.apple.quarantine pqqr`.

Check it worked:

```sh
pqqr version
pqqr help
```

### Check a download

Every release file is listed in `checksums.txt`, which this repository's
release workflow signs with [Sigstore](https://www.sigstore.dev/), so you can
check that a download is the one GitHub Actions built from this repository:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/cB-Sigma/pqqr/\.github/workflows/release\.yml@refs/(tags/v.+|heads/main)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository cB-Sigma/pqqr
sha256sum --ignore-missing -c checksums.txt        # shasum -a 256 on macOS
gh attestation verify pqqr_linux_amd64.tar.gz --repo cB-Sigma/pqqr   # or, with the GitHub CLI
```

### The libraries

| Package | Needs | Runs on |
|---|---|---|
| `npm install pqqr-wasm` | Node 20+ or a current browser | anywhere WebAssembly runs; no native code, no dependencies |
| `pip install pqqr` | Python 3.9+ | prebuilt wheels for Linux (x86-64, ARM64; glibc 2.17+), macOS (Intel, Apple silicon) and Windows x86-64; elsewhere pip builds from source, which needs [Rust](https://rustup.rs) |
| `cargo add pqqr` | Rust 1.80+ | anywhere Rust does; pure Rust |
| `go get github.com/cB-Sigma/pqqr` | Go 1.27+ | anywhere Go does; pure Go |

How to use each is under [Use it from JavaScript](#use-it-from-javascript),
[Python](#use-it-from-python), [Rust](#use-it-from-rust) and
[Go](#use-it-as-a-go-library).

## Quick start

### Issue codes

```sh
pqqr init -origin tickets.example.com/2026
```

This writes `issuer.key` (keep it secret) and an empty log in `log/`. It prints
the **verifier key**, a [c2sp.org/signed-note](https://c2sp.org/signed-note)
vkey, which is what verifiers trust:

```
tickets.example.com/2026+9cbd5e0f+BlXc...
```

The origin names the log. It should be where the log is served, with the
scheme left off.

```sh
pqqr issue -out qr/ "Admit one. Hall 2, row C, seat 14"     # or -f FILE, one payload a line
```

This checks that every payload fits in a QR code, then prints each code's
text and writes `qr/INDEX.png` and `qr/INDEX.svg`. Then
publish `log/` as static files at `https://tickets.example.com/2026/`. Any web
server, object store or GitHub Pages will do. Allow cross-origin reads
(`Access-Control-Allow-Origin: *`) if browsers will verify. Issue in batches:
one `issue` with ten thousand payloads makes one signature, not ten thousand.

### Verify codes

```sh
export PQQR_VKEY='tickets.example.com/2026+9cbd5e0f+BlXc...'
pqqr verify 'PQ1:...'                  # or pipe the text from a scanner: ... | pqqr verify -
```

```
VERIFIED: issued by tickets.example.com/2026, record 1041
│ Admit one. Hall 2, row C, seat 14
```

`verify` fetches the subtree a code needs from `https://ORIGIN/` (or `-log
URL`), checks its ML-DSA-44 signature, and keeps it in a cache. To verify with
no network, at a gate or in the field, sync first:

```sh
pqqr sync -log https://tickets.example.com/2026 -cache ./cache
pqqr verify -cache ./cache 'PQ1:...'
```

Each payload line is printed after `│ `, with control characters replaced, so
a payload cannot fake a status line; `-raw` writes the payload's exact bytes
and the status to stderr. Exit status: 0 verified, 3 not verified (forged,
altered, or from an issuer you do not trust), 2 a usage error, 1 another
error (for example, the network).

### Verify in a browser

The [verifier page](https://cb-sigma.github.io/pqqr/) checks codes on any phone
with no app: it scans with the camera, reads a photo, or opens a code's link.
The checking is pqqr's own Go code compiled to WebAssembly, so nothing scanned
leaves the phone. It remembers each batch it has fetched and works offline once
loaded, and a **Sync** button fetches every batch ahead of time. Add an issuer's
key once and it is trusted from then on.

For people with no pqqr page at hand, issue codes as links:

```sh
pqqr issue -url https://cb-sigma.github.io/pqqr/ -out qr/ "Admit one"
```

A phone's camera app opens the link, and the page checks the code from the
link's fragment, which browsers never send to a server. Link codes are larger
(byte mode, base64url). To have the page trust your key without the user
adding it, host the page yourself, `web/build.sh DIR`, with an `issuers.json`
beside it:

```json
[{"vkey": "tickets.example.com/2026+9cbd5e0f+BlXc...", "url": "https://tickets.example.com/2026"}]
```

The log must allow cross-origin reads for the page to fetch it.

### Witnesses

```sh
pqqr keygen -name witness.example.org -key witness.key      # once; prints the witness's vkey
pqqr cosign -key witness.key -vkey "$VKEY" -log https://tickets.example.com/2026 -out wit/
```

`cosign` checks that the log only grew since the witness last cosigned it, and
that every subtree the issuer signed is in it. It then writes the cosigned
checkpoint and subtrees to `wit/`. The issuer adds them to its log:

```sh
pqqr add-cosignatures -witness 'witness.example.org+...' wit/checkpoint wit/subtree/*
```

Verifiers then require them:

```sh
pqqr verify -witness 'witness.example.org+...' -quorum 1 'PQ1:...'
```

Anyone can also run `pqqr audit` to check that the issuer has signed nothing
outside its log.

### Interoperate

`pqqr proof` turns a code into a [c2sp.org/tlog-proof](https://c2sp.org/tlog-proof):
a standard, self-contained proof that the record is in the log at its latest
checkpoint. Any tlog-proof verifier can check it. The log is plain tlog-tiles,
readable by any tlog client.

### Make codes in a browser

The [same page](https://cb-sigma.github.io/pqqr/) makes codes too: type what
the code should say, press **Make QR code**, and save the SVG. The signing key
is made in the browser the first time and stays there, and codes made there
verify there at once. For anyone else to verify them, host the log (under
**Advanced**) and give them the key.

## Use it from JavaScript

```sh
npm install pqqr-wasm
```

```js
import * as pqqr from "pqqr-wasm";

const { privateKey, vkey } = await pqqr.generateKey("tickets.example.com/2026");
let log = await pqqr.createLog(privateKey);                     // {path: bytes}: serve these at the origin
const { codes, files } = await pqqr.issue(privateKey, log, ["Admit one"]);
const { svg } = await pqqr.qr(codes[0].text);

const v = await pqqr.verifyOnline(codes[0].text, { issuers: [{ vkey }] });
v.text; // "Admit one"
```

pqqr's Go code compiled to WebAssembly, for browsers and Node 20+, with no
dependencies. It issues, verifies and draws QR codes the same way the
command does, and CI checks that the command verifies what it issues.

## Use it from Python

```sh
pip install pqqr
```

```python
import pqqr

issuer = pqqr.Issuer("tickets.example.com/2026")   # makes issuer.key and pqqr-log/ the first time
for code in issuer.issue(["Admit one. Seat 14", "Admit one. Seat 15"]):
    open(f"ticket-{code.index}.svg", "w").write(code.svg())

pqqr.Verifier([issuer.vkey]).verify(scanned).text  # raises pqqr.NotVerified if forged
```

## Use it from Rust

```sh
cargo add pqqr
```

```rust
use pqqr::{DirStore, Key, Log, Policy};

let key = Key::generate("tickets.example.com/2026")?;
std::fs::write("issuer.key", key.to_pem())?;
let mut log = Log::create(DirStore::new("log")?, key.clone())?;
let codes = log.issue(&[b"Admit one. Seat 14".to_vec()])?;
std::fs::write("ticket.svg", pqqr::qr_svg(&codes[0].to_text())?)?;

let policy = Policy::new(&key.vkey())?;
let code = pqqr::verify(&scanned, &policy, &log.subtree_note(&codes[0])?)?;
```

The `pqqr` crate makes and checks codes with `Key`, `Log` and `verify`. It is
a second, independent implementation in Rust (ML-DSA-44 from the `fips204`
crate), and the Python package is built on it. Both use the same codes, keys
and logs as the Go command: CI checks them against test vectors from the Go
code, and has Go and Rust append to one log that Go then verifies and audits.

## Use it as a Go library

```go
import "github.com/cB-Sigma/pqqr"

signer, _ := pqqr.LoadKeyFile("issuer.key")
codes, _ := pqqr.OpenLog("log", signer).Issue([][]byte{[]byte("Admit one")})
qr, _ := pqqr.EncodeQR(codes[0].String())
os.WriteFile("ticket.png", qr.PNG(8), 0o644)

vkey, _ := pqqr.ParseVerifier(os.Getenv("PQQR_VKEY"))
client := &pqqr.Client{Policies: []*pqqr.Policy{{Issuer: vkey, URL: "https://tickets.example.com/2026"}}}
code, err := client.Verify(ctx, scanned) // code.Payload is what the issuer vouches for
```

## Build from source

You need Go 1.27+ for the command, the web page and the npm package; Rust
1.80+ for the crate and the Python package; Node 20+ for the page and the npm
package; and Python 3.9+ with [maturin](https://www.maturin.rs) for the
Python package.

```sh
git clone https://github.com/cB-Sigma/pqqr && cd pqqr

go build -o pqqr ./cmd/pqqr && ./pqqr version     # the command
go test ./...                                       # Go tests

web/build.sh /tmp/site && python3 -m http.server -d /tmp/site 8080
                                                    # the web page, at http://localhost:8080
(cd npm && sh build.sh && npm test)                 # the npm package
(cd rust && cargo test)                             # the Rust crate
(cd rust/python && python3 -m venv .venv && . .venv/bin/activate \
  && pip install maturin pytest && maturin develop && pytest)   # the Python package
```

The page's camera works on `localhost` or over HTTPS; browsers refuse it on
other plain-HTTP addresses. `interop/mixed.sh` has Go and Rust write one log
and checks it, and `go run ./interop/vectors > testdata/vectors.json`
rewrites the test vectors every implementation is checked against.

## How a code is built

```
                       signed subtree [1024, 2048)    ◄── one ML-DSA-44 signature, fetched once
                      /                          \
                    ...                          ...
                   /   \                        /   \
     H(0x00 ‖ entry 1041)  sibling       ...           ...
               ▲
   entry = SHA-256(label ‖ salt ‖ payload)
```

The code is `PQ1:` followed by base45 (RFC 9285) of the binary code: version,
origin, subtree, index, salt, payload and proof. Base45 uses exactly the
characters of a QR code's alphanumeric mode, so the text packs almost as
densely as raw bytes and comes back unchanged from any scanner. The QR is
level M (15% of it can be damaged), with the mask chosen by the standard's
penalty rules. [SPEC.md](SPEC.md) has the exact formats.

## Checked against

- **torchwood**, Filippo Valsorda's independent implementation of the same C2SP
  specifications, in CI. The two agree on subtree hashes and inclusion proofs
  (57,000 proofs compared) and on the interval covering. Each verifies the
  other's ML-DSA-44 checkpoint and subtree cosignatures. torchwood reads pqqr's
  log through its tlog-tiles client, entry by entry, and verifies
  `pqqr proof` output as c2sp.org/tlog-proof.
- **zxing-cpp**, an independent QR decoder, in CI: it reads pqqr's QR codes,
  from 45×45 to 85×85 modules and in both forms, back to the exact text.
- **The verifier page, in Chromium**, in CI: it verifies a code pasted, a
  link opened and a photo read (with jsQR); it rejects a forged and an
  altered code and flags an unknown issuer; it verifies offline from what it
  fetched before; and it shows a payload with HTML in it as text.
- **pqqr's own Rust implementation**, in CI: it reaches the same verdict as the
  Go code on 41 test vectors (forged, altered, witness quorums, malformed and
  non-canonical codes), written fresh by the Go code each run, and Go and
  Rust issue into one log that the Go command verifies and audits.
- RFC 9285's base45 test vectors.

## Limits

Be clear about what this is and is not:

- **A verifier needs the subtree once.** Codes are not self-contained: a
  verifier needs each batch's signed subtree, fetched online once or synced
  ahead. A verifier that has never seen a batch and has no network cannot check
  its codes. For codes that must verify on a device that never goes online,
  this is the wrong tool.
- **No revocation or expiry.** A code stays valid as long as the issuer's key
  is trusted. Put an expiry date in the payload and check it yourself;
  revocation lists are not built in yet.
- **The payload is readable.** Anyone who scans a code reads its payload.
  The signature proves who issued it and that it was not changed; it does not
  hide anything. The public log reveals only how many codes were issued, and
  when.
- **A copied code is still valid.** Like every signed QR code, a code can be
  photocopied. Bind it to something the verifier checks, such as a name and ID
  in the payload, or a seat that can only be used once.
- **The verifier key comes from the issuer.** pqqr does not tell you which
  vkey is the real issuer's. Get it from somewhere you trust.
- **Witnessing is manual.** `pqqr cosign` and `add-cosignatures` are files
  passed between the witness and the issuer. They do not yet speak the
  c2sp.org/tlog-witness protocol, and only ML-DSA-44 witnesses count
  (today's public witnesses mostly cosign with Ed25519).
- **The log is a directory.** One issuer machine appends to it, and a lock
  file keeps two `issue` runs apart. There is no HSM support yet.
- **A link is only as good as its domain.** A code issued as a link opens the
  page at that link. A forger can print links to a look-alike page that says
  "VERIFIED" to anything. Whoever checks codes should use a verifier they
  chose, with keys they added, not whatever page a code opens.

## Standards

FIPS 204 (ML-DSA), c2sp.org/tlog-tiles, c2sp.org/tlog-checkpoint,
c2sp.org/tlog-cosignature, c2sp.org/signed-note, c2sp.org/tlog-proof,
RFC 6962 (Merkle trees), RFC 9285 (base45), ISO/IEC 18004 (QR code),
draft-ietf-plants-merkle-tree-certs (subtrees).

## Security

See [SECURITY.md](SECURITY.md) to report a problem and for the review log.

## License

Apache-2.0
