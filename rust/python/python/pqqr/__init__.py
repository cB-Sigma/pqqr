"""Post-quantum signed QR codes that still scan.

Make codes::

    import pqqr

    issuer = pqqr.Issuer("tickets.example.com/2026")      # a key and a log, made the first time
    for code in issuer.issue(["Admit one. Seat 14", "Admit one. Seat 15"]):
        open(f"ticket-{code.index}.svg", "w").write(code.svg())

    print(issuer.vkey)    # give this to whoever verifies; serve issuer.log_dir at https://tickets.example.com/2026/

Verify them::

    v = pqqr.Verifier([issuer.vkey])
    print(v.verify(scanned_text).text)                     # raises pqqr.NotVerified if forged

Codes are signed with ML-DSA-44 (FIPS 204) through a transparency log, the
same as pqqr's Go command, Go library and npm package make and check:
https://github.com/cB-Sigma/pqqr
"""

from __future__ import annotations

import os
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence, Union

from . import _pqqr
from ._pqqr import Error, Malformed, NotVerified

__all__ = ["Issuer", "Code", "Verifier", "Verified", "verify", "qr_svg", "qr_matrix", "Error", "NotVerified", "Malformed"]
__version__ = "0.1.1"


def qr_svg(text: str) -> str:
    """Draws text as a QR code in SVG (error correction level M)."""
    return _pqqr.qr_svg(text)


def qr_matrix(text: str) -> list[list[bool]]:
    """Draws text as a QR code: rows of modules, True for dark."""
    size, m = _pqqr.qr_matrix(text)
    return [[m[y * size + x] == 1 for x in range(size)] for y in range(size)]


@dataclass(frozen=True)
class Code:
    """A code just issued."""

    text: str
    """The code's text, PQ1: and base45: what goes in the QR code."""
    index: int
    """Its record in the log."""
    payload: bytes
    link: Optional[str] = None
    """The code as a link to a verifier page, if issued with one."""

    def svg(self) -> str:
        """The QR code in SVG: the link if there is one, else the text."""
        return qr_svg(self.link or self.text)


def _bytes(p: Union[str, bytes]) -> bytes:
    return p.encode() if isinstance(p, str) else bytes(p)


class Issuer:
    """Makes codes, signed with a key kept in key_file, into a log kept in
    log_dir. Both are made the first time, the key named name: the place the
    log will be served, without https:// (default: a random local name, to
    try things out)."""

    def __init__(self, name: Optional[str] = None, *, log_dir: Union[str, os.PathLike] = "pqqr-log",
                 key_file: Union[str, os.PathLike] = "issuer.key"):
        self.log_dir = Path(log_dir)
        self.key_file = Path(key_file)
        if self.key_file.exists():
            self._pem = self.key_file.read_text(encoding="utf-8")
            key_name, self.vkey = _pqqr.key_info(self._pem)
            if name is not None and name != key_name:
                raise Error(f"{self.key_file} is the key of {key_name}, not {name}")
        else:
            if name is None:
                name = "pqqr.local/" + secrets.token_hex(4)
            self._pem, self.vkey = _pqqr.generate_key(name)
            fd = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(self._pem)
        self.name = _pqqr.key_name(self.vkey)
        """The log's origin."""
        self.vkey: str
        """The verifier key: give it to whoever verifies."""

    def issue(self, payloads: Iterable[Union[str, bytes]], *, link: Optional[str] = None) -> list[Code]:
        """Issues one code per payload, as one batch: one or two signatures
        for the lot. With link, a verifier page's URL, each code also comes
        as a link to it, for phones with no verifier."""
        ps = [_bytes(p) for p in payloads]
        if not ps:
            return []
        out = _pqqr.issue(self._pem, str(self.log_dir), ps, link)
        return [Code(text=t, index=i, payload=p, link=l) for (t, l, i), p in zip(out, ps)]

    def verifier(self) -> "Verifier":
        """A verifier that trusts this issuer, reading its log directly."""
        return Verifier([self.vkey], log=str(self.log_dir))


@dataclass(frozen=True)
class Verified:
    """A code that verified."""

    payload: bytes
    """What the issuer vouches for."""
    origin: str
    index: int

    @property
    def text(self) -> Optional[str]:
        """The payload as text, or None if it is not UTF-8."""
        try:
            return self.payload.decode()
        except UnicodeDecodeError:
            return None


def verify(text: str, vkey: str, subtree_note: Union[str, bytes], *, witnesses: Sequence[str] = (), quorum: int = 0) -> Verified:
    """Checks a code against the signed subtree note it needs, which you
    fetched yourself (its path: Verifier.subtree_path). Raises NotVerified."""
    payload, origin, index = _pqqr.verify(text.strip(), vkey, _bytes(subtree_note), list(witnesses), quorum)
    return Verified(payload, origin, index)


class Verifier:
    """Checks codes from the issuers it trusts, fetching each batch's signed
    subtree from the issuer's log once and keeping it in cache_dir.

    issuers: verifier keys. log: where the logs are served, if not at
    https:// and the issuer's name: a URL or a directory, one for all, or a
    dict from issuer name to one. witnesses and quorum: witness keys, and how
    many must have cosigned."""

    def __init__(self, issuers: Sequence[str], *, log: Union[None, str, dict] = None,
                 cache_dir: Union[None, str, os.PathLike] = None, witnesses: Sequence[str] = (), quorum: int = 0,
                 timeout: float = 30):
        self._issuers = {_pqqr.key_name(k): k for k in issuers}
        self._log = log
        self._cache = Path(cache_dir) if cache_dir else None
        self._witnesses = list(witnesses)
        self._quorum = quorum
        self._timeout = timeout

    @staticmethod
    def subtree_path(text: str) -> str:
        """The path, in the issuer's log, of the subtree note a code needs."""
        return _pqqr.parse(text.strip())[4]

    def _base(self, origin: str) -> str:
        log = self._log.get(origin) if isinstance(self._log, dict) else self._log
        return (log or "https://" + origin).rstrip("/")

    def _fetch(self, origin: str, path: str) -> bytes:
        base = self._base(origin)
        if "://" not in base:
            p = Path(base, path)
            if not p.exists():
                raise NotVerified(f"{origin}'s log has no {path}: it did not issue this code")
            return p.read_bytes()
        req = urllib.request.Request(base + "/" + path, headers={"User-Agent": "pqqr-python/" + __version__})
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:
                return r.read(1 << 20)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotVerified(f"{origin}'s log has no {path}: it did not issue this code") from None
            raise Error(f"fetching {base}/{path}: {e}") from None

    def verify(self, text: str) -> Verified:
        """Checks a code's text (or link). Raises NotVerified unless it is
        genuine, and Error if its batch cannot be fetched."""
        origin, _, _, _, path = _pqqr.parse(text.strip())
        vkey = self._issuers.get(origin)
        if vkey is None:
            raise NotVerified(f"issued by {origin}, which is not trusted")
        check = lambda note: verify(text, vkey, note, witnesses=self._witnesses, quorum=self._quorum)  # noqa: E731
        cached = self._cache / origin.replace("/", "%2F") / path if self._cache else None
        if cached and cached.exists():
            try:
                return check(cached.read_bytes())
            except NotVerified:
                pass  # stale: fetch it again
        note = self._fetch(origin, path)
        v = check(note)
        if cached:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(note)
        return v
