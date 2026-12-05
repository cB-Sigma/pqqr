import base64
import json
import os
from pathlib import Path

import pytest

import pqqr

VECTORS = Path(os.environ.get("PQQR_VECTORS", Path(__file__).parents[3] / "testdata" / "vectors.json"))


def test_issue_and_verify(tmp_path):
    issuer = pqqr.Issuer("tickets.example.com/2026", log_dir=tmp_path / "log", key_file=tmp_path / "k")
    codes = issuer.issue(["Admit one. Seat 14", "Admit one. Seat 15", b"\x00\xff"])
    codes += issuer.issue(["late"])
    v = issuer.verifier()
    assert [v.verify(c.text).payload for c in codes] == [b"Admit one. Seat 14", b"Admit one. Seat 15", b"\x00\xff", b"late"]
    assert v.verify(codes[0].text).text == "Admit one. Seat 14"
    assert v.verify(codes[2].text).text is None
    assert codes[3].index == 3
    assert codes[0].svg().startswith("<svg")
    # The same key file again.
    again = pqqr.Issuer(log_dir=tmp_path / "log", key_file=tmp_path / "k")
    assert again.vkey == issuer.vkey
    assert again.issue(["more"])[0].index == 4


def test_forged_and_unknown(tmp_path):
    issuer = pqqr.Issuer("t.example", log_dir=tmp_path / "a", key_file=tmp_path / "ka")
    forger = pqqr.Issuer("t.example", log_dir=tmp_path / "b", key_file=tmp_path / "kb")
    fake = forger.issue(["Admit one"])[0]
    with pytest.raises(pqqr.NotVerified):
        pqqr.Verifier([issuer.vkey], log=str(tmp_path / "b")).verify(fake.text)
    with pytest.raises(pqqr.NotVerified):
        issuer.verifier().verify(fake.text)
    with pytest.raises(pqqr.Malformed):
        issuer.verifier().verify("PQ1:NOTACODE")
    with pytest.raises(pqqr.NotVerified):
        pqqr.Verifier([], log="x").verify(fake.text)  # no issuer trusted


def test_default_name_and_links(tmp_path):
    issuer = pqqr.Issuer(log_dir=tmp_path / "log", key_file=tmp_path / "k")
    assert issuer.name.startswith("pqqr.local/")
    c = issuer.issue(["hello"], link="https://cb-sigma.github.io/pqqr/")[0]
    assert c.link.startswith("https://cb-sigma.github.io/pqqr/#pq1.")
    assert issuer.verifier().verify(c.link).text == "hello"
    with pytest.raises(pqqr.Error):
        issuer.issue(["x" * 2048], link="https://cb-sigma.github.io/pqqr/")
    m = pqqr.qr_matrix(c.text)
    assert len(m) == len(m[0]) and len(m) >= 21


def test_cache(tmp_path):
    issuer = pqqr.Issuer("t.example", log_dir=tmp_path / "log", key_file=tmp_path / "k")
    code = issuer.issue(["x"])[0]
    v = pqqr.Verifier([issuer.vkey], log=str(tmp_path / "log"), cache_dir=tmp_path / "cache")
    v.verify(code.text)
    (tmp_path / "log" / "subtree" / "0-1").unlink()
    assert v.verify(code.text).text == "x"  # from the cache


@pytest.mark.skipif(not VECTORS.exists(), reason="no vectors")
def test_go_vectors():
    for v in json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]:
        try:
            got = pqqr.verify(v["text"], v["issuer"], v["subtree"], witnesses=v["witnesses"], quorum=v["quorum"])
            result = "ok"
        except pqqr.Malformed:
            result = "malformed"
        except pqqr.NotVerified:
            result = "not_verified"
        assert result == v["result"], v["name"]
        if result == "ok":
            assert base64.b64encode(got.payload).decode() == v.get("payload", ""), v["name"]
            assert got.index == v.get("index", 0)
