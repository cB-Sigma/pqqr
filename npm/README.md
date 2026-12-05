# pqqr

Post-quantum signed QR codes that still scan. Codes are signed with ML-DSA-44
(FIPS 204) through a transparency log, so a code carries a few hundred bytes
of Merkle proof instead of a 2.4 KB signature. This package is
[pqqr](https://github.com/cB-Sigma/pqqr)'s Go code compiled to WebAssembly,
for browsers and Node 20+, with no dependencies.

```js
import * as pqqr from "pqqr-wasm";

// Issue
const { privateKey, vkey } = await pqqr.generateKey("tickets.example.com/2026");
const log = await pqqr.createLog(privateKey);
const { codes, files } = await pqqr.issue(privateKey, log, ["Admit one. Seat 14"]);
const { svg } = await pqqr.qr(codes[0].text);
// Serve `files` as static files at https://tickets.example.com/2026/, and keep
// them: the next issue() takes them.

// Verify
const v = await pqqr.verifyOnline(scannedText, { issuers: [{ vkey }], cache: new Map() });
v.text; // "Admit one. Seat 14"; throws a PqqrError (notVerified: true) if forged
```

`verify(text, { issuer, subtree })` checks a code against a subtree note you
fetched yourself; `parse(text).subtreePath` says which. `zip(files)` packs a
log for upload. See [index.d.ts](index.d.ts) for every function, and the
[pqqr README](https://github.com/cB-Sigma/pqqr#readme) for how it works and
its limits.

Apache-2.0.
