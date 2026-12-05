# pqqr

Post-quantum signed QR codes that still scan. Tickets, certificates, labels:
codes signed with ML-DSA-44 (FIPS 204), so they cannot be forged once quantum
computers break today's ECDSA and RSA. The signature is made once per batch
through a transparency log, so a code carries a few hundred bytes of proof
instead of a 2.4 KB signature.

```sh
pip install pqqr
```

```python
import pqqr

issuer = pqqr.Issuer("tickets.example.com/2026")   # makes issuer.key and pqqr-log/ the first time
for code in issuer.issue(["Admit one. Seat 14", "Admit one. Seat 15"]):
    open(f"ticket-{code.index}.svg", "w").write(code.svg())

# Verify: here, against the log directory; elsewhere, serve pqqr-log/ at
# https://tickets.example.com/2026/ and use pqqr.Verifier([vkey]).
v = issuer.verifier().verify(code.text)
print(v.text)          # raises pqqr.NotVerified if forged or altered
```

The same codes, keys and logs as pqqr's command line tool, Go library, npm
package and browser page. See https://github.com/cB-Sigma/pqqr for how it
works, and its limits.

Apache-2.0.
