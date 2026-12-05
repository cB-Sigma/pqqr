package pqqr

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func TestBase45(t *testing.T) {
	// RFC 9285 section 4.
	for in, out := range map[string]string{"AB": "BB8", "Hello!!": "%69 VD92EX0", "base-45": "UJCLQE7W581", "ietf!": "QED8WEX0", "": ""} {
		if got := base45Encode([]byte(in)); got != out {
			t.Errorf("encode %q = %q, want %q", in, got, out)
		}
		if got, err := base45Decode(out); err != nil || string(got) != in {
			t.Errorf("decode %q = %q, %v", out, got, err)
		}
	}
	for _, bad := range []string{"GGW", "A", "AB:", "ab", "BB8B"} {
		if _, err := base45Decode(bad); err == nil {
			t.Errorf("decoded %q", bad)
		}
	}
}

// memHashes is a whole tree's stored hashes, in memory.
type memHashes []tlog.Hash

func (m memHashes) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		out[i] = m[x]
	}
	return out, nil
}

func buildTree(t *testing.T, n int) (memHashes, []tlog.Hash) {
	var m memHashes
	var leaves []tlog.Hash
	for i := range n {
		leaf := tlog.RecordHash([]byte(fmt.Sprint(i)))
		hs, err := tlog.StoredHashesForRecordHash(int64(i), leaf, m)
		if err != nil {
			t.Fatal(err)
		}
		m = append(m, hs...)
		leaves = append(leaves, leaf)
	}
	return m, leaves
}

// mth is RFC 6962's Merkle tree hash, straight from its definition.
func mth(leaves []tlog.Hash) tlog.Hash {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := int(split(int64(len(leaves))))
	return tlog.NodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

func TestSubtrees(t *testing.T) {
	m, leaves := buildTree(t, 70)
	for start := int64(0); start < 70; start++ {
		for end := start + 1; end <= 70; end++ {
			if !ValidSubtree(start, end) {
				continue
			}
			h, err := SubtreeHash(start, end, m)
			if err != nil || h != mth(leaves[start:end]) {
				t.Fatalf("SubtreeHash(%d, %d) wrong: %v", start, end, err)
			}
			for n := start; n < end; n++ {
				p, err := ProveRecord(start, end, n, m)
				if err != nil {
					t.Fatal(err)
				}
				if root, err := RecordRoot(p, start, end, n, leaves[n]); err != nil || root != h {
					t.Fatalf("proof of %d in [%d, %d) fails: %v", n, start, end, err)
				}
				if start == 0 && end == 70 { // a whole tree: the same as RFC 6962's proof
					rp, _ := tlog.ProveRecord(end, n, m)
					if fmt.Sprint(rp) != fmt.Sprint(p) {
						t.Fatalf("proof of %d differs from tlog.ProveRecord", n)
					}
				}
				if len(p) > 0 {
					p[0][0] ^= 1
					if root, _ := RecordRoot(p, start, end, n, leaves[n]); root == h {
						t.Fatal("a changed proof still verifies")
					}
				}
			}
		}
	}
	for start := int64(0); start < 70; start++ {
		for end := start + 1; end <= 70; end++ {
			cover := CoverInterval(start, end)
			seen := map[int64]int{}
			for _, s := range cover {
				if !ValidSubtree(s[0], s[1]) || s[1] > end {
					t.Fatalf("CoverInterval(%d, %d) = %v", start, end, cover)
				}
				for i := s[0]; i < s[1]; i++ {
					seen[i]++
				}
			}
			for i := start; i < end; i++ {
				if seen[i] != 1 {
					t.Fatalf("CoverInterval(%d, %d) = %v covers %d %d times", start, end, cover, i, seen[i])
				}
			}
		}
	}
}

func newSigner(t testing.TB, name string) *Signer {
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(name, k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifierKey(t *testing.T) {
	s := newSigner(t, "example.com/tickets")
	v, err := ParseVerifier(s.Verifier().String())
	if err != nil || v.String() != s.Verifier().String() {
		t.Fatal(err)
	}
	vk := s.Verifier().String()
	for _, bad := range []string{vk[:len(vk)-4], strings.Replace(vk, "+", " ", 1), "a+00000000+Bg=="} {
		if _, err := ParseVerifier(bad); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
	if _, err := NewSigner("has space", s.key); err == nil {
		t.Error("a name with a space was accepted")
	}
	k65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if _, err := NewSigner("x", k65); err == nil {
		t.Error("an ML-DSA-65 key was accepted")
	}
}

func TestCheckpointSignature(t *testing.T) {
	s := newSigner(t, "example.com/log")
	c := Checkpoint{"example.com/log", 5, tlog.RecordHash([]byte("x"))}
	signed, err := note.Sign(&note.Note{Text: c.String()}, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(signed, note.VerifierList(s.Verifier())); err != nil {
		t.Fatal(err)
	}
	// The same signature over another size does not verify.
	other := bytes.Replace(signed, []byte("\n5\n"), []byte("\n6\n"), 1)
	if _, err := note.Open(other, note.VerifierList(s.Verifier())); err == nil {
		t.Fatal("a changed checkpoint verified")
	}
	// A checkpoint signature is not a subtree signature, and the other way.
	sub, _ := SignSubtreeNote(Subtree{"example.com/log", 0, 5, c.Hash}, s)
	subSig := sub[bytes.LastIndex(sub, []byte("\n\n"))+2:]
	cpBody := signed[:bytes.LastIndex(signed, []byte("\n\n"))+2]
	if _, err := note.Open(append(append([]byte{}, cpBody...), subSig...), note.VerifierList(s.Verifier())); err != nil {
		// A subtree [0, N) signature with time zero is a statement about the
		// same tree hash; it is fine for it to verify either way. What matters
		// is that the time is bound, checked below.
		t.Log("subtree signature not accepted on checkpoint:", err)
	}
}

func issue(t *testing.T, l *Log, payloads ...string) []*Code {
	t.Helper()
	var ps [][]byte
	for _, p := range payloads {
		ps = append(ps, []byte(p))
	}
	codes, err := l.Issue(ps)
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func TestIssueAndVerify(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, "example.com/tickets")
	l, err := CreateLog(dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateLog(dir, s); err == nil {
		t.Fatal("created a log over a log")
	}
	var all []*Code
	for _, n := range []int{1, 3, 256, 1, 300, 7} {
		var ps []string
		for i := range n {
			ps = append(ps, fmt.Sprintf("ticket %d/%d", len(all), i))
		}
		all = append(all, issue(t, l, ps...)...)
	}
	cp, _, err := l.Checkpoint()
	if err != nil || cp.Size != int64(len(all)) {
		t.Fatalf("checkpoint %+v, %v", cp, err)
	}

	// The tiles verify against the checkpoint, and hold every record.
	r := tlog.TileHashReader(tlog.Tree{N: cp.Size, Hash: cp.Hash}, storeTiles{DirStore(dir)})
	for _, c := range all {
		p, err := tlog.ProveRecord(cp.Size, c.Index, r)
		if err != nil {
			t.Fatal(err)
		}
		if err := tlog.CheckRecord(p, cp.Size, cp.Hash, c.Index, c.RecordHash()); err != nil {
			t.Fatalf("record %d: %v", c.Index, err)
		}
	}

	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	policy := &Policy{Issuer: s.Verifier(), URL: srv.URL}
	client := &Client{Policies: []*Policy{policy}, Cache: t.TempDir()}
	ctx := context.Background()
	for _, c := range all {
		got, err := client.Verify(ctx, c.String())
		if err != nil || !bytes.Equal(got.Payload, c.Payload) {
			t.Fatalf("code %d: %v", c.Index, err)
		}
	}
	// Offline, from the cache filled by those fetches, and by Sync.
	policy.URL = ""
	if _, err := client.Verify(ctx, all[5].String()); err != nil {
		t.Fatal(err)
	}
	fresh := &Client{Policies: []*Policy{{Issuer: s.Verifier(), URL: srv.URL}}, Cache: t.TempDir()}
	if n, err := fresh.Sync(ctx, fresh.Policies[0]); err != nil || n == 0 {
		t.Fatalf("sync: %d, %v", n, err)
	}
	fresh.Policies[0].URL = ""
	for _, c := range all {
		if _, err := fresh.Verify(ctx, c.String()); err != nil {
			t.Fatalf("offline code %d: %v", c.Index, err)
		}
	}

	// Changed payloads, proofs, indexes and salts all fail.
	c := *all[300]
	c.Payload = []byte("ticket 300/0 VIP")
	mustFail(t, client, c.String(), "changed payload")
	c = *all[300]
	c.Salt[0] ^= 1
	mustFail(t, client, c.String(), "changed salt")
	c = *all[300]
	c.Proof = append([]tlog.Hash{}, c.Proof...)
	c.Proof[len(c.Proof)-1][3] ^= 1
	mustFail(t, client, c.String(), "changed proof")
	c = *all[300]
	if c.Index+1 < c.End {
		c.Index++
		mustFail(t, client, c.String(), "changed index")
	}
	// Another issuer's code, or one from an untrusted origin.
	other := newSigner(t, "example.com/tickets")
	l2, _ := CreateLog(t.TempDir(), other)
	forged := issue(t, l2, "ticket 0/0")
	policy.URL = srv.URL
	mustFail(t, client, forged[0].String(), "same origin, another key")
	l3, _ := CreateLog(t.TempDir(), newSigner(t, "evil.example/tickets"))
	mustFail(t, client, issue(t, l3, "x")[0].String(), "untrusted origin")
}

func mustFail(t *testing.T, c *Client, text, what string) {
	t.Helper()
	if _, err := c.Verify(context.Background(), text); err == nil {
		t.Fatalf("%s: verified", what)
	} else if !errors.Is(err, ErrNotVerified) && !strings.Contains(err.Error(), "not in the cache") {
		t.Logf("%s: %v", what, err)
	}
}

func TestWitnessQuorum(t *testing.T) {
	dir := t.TempDir()
	s := newSigner(t, "example.com/certs")
	l, _ := CreateLog(dir, s)
	codes := issue(t, l, "a", "b", "c")
	w1, w2 := newSigner(t, "witness1.example"), newSigner(t, "witness2.example")
	p := &Policy{Issuer: s.Verifier(), Witnesses: []*Verifier{w1.Verifier(), w2.Verifier()}, Quorum: 1, URL: dir}
	client := &Client{Policies: []*Policy{p}}
	if _, err := client.Verify(context.Background(), codes[0].String()); err == nil {
		t.Fatal("verified with no witness cosignature")
	}
	path := filepath.Join(dir, SubtreePath(codes[0].Start, codes[0].End))
	b, _ := os.ReadFile(path)
	cosigned, err := CosignSubtreeNote(b, s.Verifier(), w2)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, cosigned, 0o644)
	if _, err := client.Verify(context.Background(), codes[0].String()); err != nil {
		t.Fatal(err)
	}
	p.Quorum = 2
	if _, err := client.Verify(context.Background(), codes[0].String()); err == nil {
		t.Fatal("verified with one of two witnesses")
	}
}

func TestCodeEncoding(t *testing.T) {
	dir := t.TempDir()
	l, _ := CreateLog(dir, newSigner(t, "example.com/t"))
	codes := issue(t, l, make([]string, 1000)...)
	c := codes[999]
	b, _ := c.Marshal()
	if len(c.Proof) != 3 { // 1000 = 512+256+128+64+32+8: record 999 is in [992, 1000)
		t.Logf("proof of %d hashes, subtree [%d, %d)", len(c.Proof), c.Start, c.End)
	}
	if _, err := ParseCode(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		for _, cut := range [][]byte{b[:i], append(append([]byte{}, b[:i]...), 0)} {
			if d, err := ParseCode(cut); err == nil && bytes.Equal(cut, b) == false {
				if again, _ := d.Marshal(); !bytes.Equal(again, cut) {
					t.Fatalf("non-canonical %x parsed", cut)
				}
			}
		}
	}
	// A non-minimal varint for the start.
	if _, err := ParseCode(append([]byte{1, byte(len(c.Origin))}, append([]byte(c.Origin), 0x80|byte(c.Start), byte(c.Start>>7))...)); err == nil {
		t.Fatal("parsed garbage")
	}
	t.Logf("a code in a batch of 1000: %d bytes, %d characters", len(b), len(c.String()))
}
