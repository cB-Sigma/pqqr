// Command vectors writes test vectors for other implementations of the pqqr
// verifier (the Rust crate and the Python package in rust/): codes, the
// signed subtree notes they need, the policy to check them under, and
// whether pqqr's Go code accepts them. Every implementation must agree.
//
//	go run ./interop/vectors > testdata/vectors.json
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/cB-Sigma/pqqr"
	"golang.org/x/mod/sumdb/tlog"
)

type vector struct {
	Name      string   `json:"name"`
	Text      string   `json:"text"`
	Issuer    string   `json:"issuer"`
	Witnesses []string `json:"witnesses"`
	Quorum    int      `json:"quorum"`
	Subtree   string   `json:"subtree"`
	// Result: "ok", "not_verified" (well-formed, fails to verify) or
	// "malformed" (not a code).
	Result  string `json:"result"`
	Payload string `json:"payload,omitempty"` // base64, when ok
	Origin  string `json:"origin,omitempty"`
	Index   int64  `json:"index,omitempty"`
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	dir := must(os.MkdirTemp("", "pqqr-vectors"))
	defer os.RemoveAll(dir)
	issuer, _ := must2(pqqr.GenerateKey("tickets.example.com/2026"))
	l := must(pqqr.CreateLog(dir+"/log", issuer))
	note := func(c *pqqr.Code) string {
		return string(must(os.ReadFile(dir + "/log/" + pqqr.SubtreePath(c.Start, c.End))))
	}
	vkey := issuer.Verifier().String()
	var vs []vector
	add := func(name string, c *pqqr.Code, text, subtree string, witnesses []string, quorum int) {
		if text == "" {
			text = c.String()
		}
		v := vector{Name: name, Text: text, Issuer: vkey, Witnesses: witnesses, Quorum: quorum, Subtree: subtree}
		if v.Witnesses == nil {
			v.Witnesses = []string{}
		}
		p := &pqqr.Policy{Issuer: issuer.Verifier(), Quorum: quorum}
		for _, w := range witnesses {
			p.Witnesses = append(p.Witnesses, must(pqqr.ParseVerifier(w)))
		}
		code, err := pqqr.ParseText(text)
		if err == nil {
			err = pqqr.VerifyCode(code, p, []byte(subtree))
		}
		switch {
		case err == nil:
			v.Result, v.Payload, v.Origin, v.Index = "ok", base64.StdEncoding.EncodeToString(code.Payload), code.Origin, code.Index
		case errors.Is(err, pqqr.ErrNotVerified):
			v.Result = "not_verified"
		default:
			v.Result = "malformed"
		}
		vs = append(vs, v)
	}

	one := must(l.Issue([][]byte{[]byte("Admit one. Hall 2, row C, seat 14")}))[0]
	add("a batch of one: no proof hashes", one, "", note(one), nil, 0)
	var payloads [][]byte
	for i := range 1000 {
		payloads = append(payloads, fmt.Appendf(nil, "Admit one. Seat %d", i))
	}
	batch := must(l.Issue(payloads))
	for _, i := range []int{0, 1, 2, 499, 998, 999} {
		add(fmt.Sprintf("a batch of 1000, record %d", batch[i].Index), batch[i], "", note(batch[i]), nil, 0)
	}
	add("a link", batch[7], batch[7].URL("https://verify.example/"), note(batch[7]), nil, 0)
	add("a link with a query before the fragment", batch[8], batch[8].URL("https://verify.example/v?x=1"), note(batch[8]), nil, 0)
	add("surrounding white space", batch[9], "  \n"+batch[9].String()+"\r\n", note(batch[9]), nil, 0)
	bin := must(l.Issue([][]byte{{0, 1, 2, 0xff, 0xfe}, []byte("ünïcödé ✓")}))
	add("a binary payload", bin[0], "", note(bin[0]), nil, 0)
	add("a UTF-8 payload", bin[1], "", note(bin[1]), nil, 0)
	empty := must(l.Issue([][]byte{{}}))[0]
	add("an empty payload", empty, "", note(empty), nil, 0)

	// Not verified.
	altered := *batch[3]
	altered.Payload = []byte("Admit one. Seat 4")
	add("an altered payload", &altered, "", note(batch[3]), nil, 0)
	moved := *batch[3]
	moved.Salt[0] ^= 1
	add("an altered salt", &moved, "", note(batch[3]), nil, 0)
	proof := *batch[3]
	proof.Proof = append([]tlog.Hash{}, batch[3].Proof...)
	proof.Proof[2][5] ^= 1
	add("an altered proof hash", &proof, "", note(batch[3]), nil, 0)
	add("another batch's subtree note", batch[3], "", note(one), nil, 0)

	forger, _ := must2(pqqr.GenerateKey("tickets.example.com/2026"))
	fl := must(pqqr.CreateLog(dir+"/forged", forger))
	forged := must(fl.Issue([][]byte{[]byte("Admit one. Hall 2, row C, seat 14")}))[0]
	forgedNote := string(must(os.ReadFile(dir + "/forged/" + pqqr.SubtreePath(forged.Start, forged.End))))
	add("another key under the issuer's name", forged, "", forgedNote, nil, 0)
	other, _ := must2(pqqr.GenerateKey("other.example"))
	ol := must(pqqr.CreateLog(dir+"/other", other))
	oc := must(ol.Issue([][]byte{[]byte("x")}))[0]
	add("another issuer", oc, "", string(must(os.ReadFile(dir+"/other/"+pqqr.SubtreePath(oc.Start, oc.End)))), nil, 0)

	n := note(one)
	i := strings.LastIndex(n, " ") + 1
	sig := must(base64.StdEncoding.DecodeString(strings.TrimSpace(n[i:])))
	sig[200] ^= 1
	add("a corrupted issuer signature", one, "", n[:i]+base64.StdEncoding.EncodeToString(sig)+"\n", nil, 0)
	add("a note with no signatures", one, "", n[:strings.Index(n, "\n\n")+2], nil, 0)
	lines := strings.SplitN(n, "\n", 4) // header, origin, range, hash and the rest
	flip := "A"
	if lines[3][0] == 'A' {
		flip = "B"
	}
	add("a subtree note's hash changed", one, "", strings.Join(lines[:3], "\n")+"\n"+flip+lines[3][1:], nil, 0)

	// Witnesses.
	w1, _ := must2(pqqr.GenerateKey("witness-one.example"))
	w2, _ := must2(pqqr.GenerateKey("witness-two.example"))
	w3, _ := must2(pqqr.GenerateKey("witness-two.example")) // same name, another key
	wk := []string{w1.Verifier().String(), w2.Verifier().String()}
	c1 := string(must(pqqr.CosignSubtreeNote([]byte(note(batch[4])), issuer.Verifier(), w1)))
	c12 := string(must(pqqr.CosignSubtreeNote([]byte(c1), issuer.Verifier(), w2)))
	add("cosigned by 2 of 2 witnesses, quorum 2", batch[4], "", c12, wk, 2)
	add("cosigned by 1 of 2 witnesses, quorum 1", batch[4], "", c1, wk, 1)
	add("cosigned by 1 of 2 witnesses, quorum 2", batch[4], "", c1, wk, 2)
	add("no cosignatures, quorum 1", batch[4], "", note(batch[4]), wk, 1)
	add("cosigned, quorum 0", batch[4], "", c12, wk, 0)
	c13 := string(must(pqqr.CosignSubtreeNote([]byte(c1), issuer.Verifier(), w3)))
	add("cosigned by a witness's namesake, quorum 2", batch[4], "", c13, wk, 2)
	dup := c1 + c1[strings.LastIndex(strings.TrimSuffix(c1, "\n"), "\n")+1:]
	add("one witness's signature twice, quorum 2", batch[4], "", dup, wk, 2)
	ci := strings.LastIndex(strings.TrimSuffix(c12, "\n"), " ") + 1
	wsig := must(base64.StdEncoding.DecodeString(strings.TrimSpace(c12[ci:])))
	wsig[100] ^= 1
	add("a corrupted witness signature, quorum 1", batch[4], "", c12[:ci]+base64.StdEncoding.EncodeToString(wsig)+"\n", wk, 1)
	add("cosigned by witnesses not required", batch[4], "", c12, nil, 0)

	// Malformed codes.
	add("garbage", nil, "PQ1:NOTACODE", n, nil, 0)
	add("no prefix", nil, strings.TrimPrefix(one.String(), "PQ1:"), n, nil, 0)
	add("a lower-case code", nil, strings.ToLower(one.String()), n, nil, 0)
	raw := must(one.Marshal())
	add("trailing bytes", nil, pqqr.Prefix+base45(append(append([]byte{}, raw...), 0)), n, nil, 0)
	add("a truncated code", nil, pqqr.Prefix+base45(raw[:len(raw)-1]), n, nil, 0)
	ver := append([]byte{}, raw...)
	ver[0] = 2
	add("version 2", nil, pqqr.Prefix+base45(ver), n, nil, 0)
	// A varint with a redundant continuation byte: the same code, encoded twice over.
	long := []byte{raw[0], raw[1] | 0x80, 0x00}
	long = append(long, raw[2:]...)
	add("a non-canonical varint", nil, pqqr.Prefix+base45(long), n, nil, 0)
	b45 := one.String()
	add("a base45 triple over 65535", nil, b45[:len(b45)-3]+"GGW", n, nil, 0)
	add("a bad link", nil, "https://verify.example/#pq1.!!!", n, nil, 0)
	add("a link with padding", nil, one.URL("https://v.example/")+"=", n, nil, 0)

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{
		"comment": "pqqr verifier test vectors, from interop/vectors. result: ok, not_verified (a well-formed code that fails), malformed (not a code).",
		"vectors": vs,
	}); err != nil {
		log.Fatal(err)
	}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		log.Fatal(err)
	}
	return a, b
}

// base45 encodes as RFC 9285.
func base45(b []byte) string {
	const alpha = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
	var out bytes.Buffer
	for len(b) >= 2 {
		x := int(binary.BigEndian.Uint16(b))
		out.WriteByte(alpha[x%45])
		out.WriteByte(alpha[x/45%45])
		out.WriteByte(alpha[x/2025])
		b = b[2:]
	}
	if len(b) == 1 {
		out.WriteByte(alpha[int(b[0])%45])
		out.WriteByte(alpha[int(b[0])/45])
	}
	return out.String()
}
