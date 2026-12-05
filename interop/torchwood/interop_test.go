// Package interop tests pqqr against torchwood, Filippo Valsorda's
// independent implementation of the same C2SP specifications: subtree
// arithmetic, ML-DSA-44 cosignatures on checkpoints and subtrees,
// c2sp.org/tlog-tiles logs, and c2sp.org/tlog-proof proofs.
package interop

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/torchwood"
	"github.com/cB-Sigma/pqqr"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type memHashes []tlog.Hash

func (m memHashes) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		out[i] = m[x]
	}
	return out, nil
}

func TestSubtreeArithmetic(t *testing.T) {
	const n = 300
	var m memHashes
	for i := range n {
		hs, err := tlog.StoredHashes(int64(i), []byte(fmt.Sprint(i)), m)
		if err != nil {
			t.Fatal(err)
		}
		m = append(m, hs...)
	}
	checked := 0
	for start := int64(0); start < n; start++ {
		for end := start + 1; end <= n; end++ {
			ours := pqqr.CoverInterval(start, end)
			ls, mid, err := torchwood.CoverInterval(start, end)
			if err != nil {
				t.Fatal(err)
			}
			var theirs [][2]int64
			for _, s := range [][2]int64{{ls, mid}, {mid, end}} {
				if s[0] < s[1] {
					theirs = append(theirs, s)
				}
			}
			if fmt.Sprint(ours) != fmt.Sprint(theirs) {
				t.Fatalf("CoverInterval(%d, %d): pqqr %v, torchwood %v", start, end, ours, theirs)
			}
			if pqqr.ValidSubtree(start, end) != torchwood.ValidSubtree(start, end) {
				t.Fatalf("ValidSubtree(%d, %d) differs", start, end)
			}
			if !pqqr.ValidSubtree(start, end) || end-start > 64 && start%7 != 0 {
				continue
			}
			h1, err1 := pqqr.SubtreeHash(start, end, m)
			h2, err2 := torchwood.SubtreeHash(start, end, m)
			if err1 != nil || err2 != nil || h1 != h2 {
				t.Fatalf("SubtreeHash(%d, %d) differs: %v %v", start, end, err1, err2)
			}
			for i := start; i < end; i++ {
				p1, err1 := pqqr.ProveRecord(start, end, i, m)
				p2, err2 := torchwood.ProveRecordInSubtree(start, end, i, m)
				if err1 != nil || err2 != nil || fmt.Sprint(p1) != fmt.Sprint([]tlog.Hash(p2)) {
					t.Fatalf("proof of %d in [%d, %d) differs", i, start, end)
				}
				leaf, _ := m.ReadHashes([]int64{tlog.StoredHashIndex(0, i)})
				if err := torchwood.CheckRecordInSubtree(p1, start, end, h1, i, leaf[0]); err != nil {
					t.Fatalf("torchwood rejects pqqr's proof of %d in [%d, %d)", i, start, end)
				}
				checked++
			}
		}
	}
	t.Logf("%d proofs agree", checked)
}

func keys(t *testing.T, name string) (*pqqr.Signer, *torchwood.CosignatureSigner) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	ours, err := pqqr.NewSigner(name, k)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := torchwood.NewCosignatureSigner(name, k)
	if err != nil {
		t.Fatal(err)
	}
	return ours, theirs
}

func TestCosignatures(t *testing.T) {
	ours, theirs := keys(t, "example.com/log")
	if ours.Verifier().String() != theirs.Verifier().String() {
		t.Fatalf("vkeys differ:\n%s\n%s", ours.Verifier(), theirs.Verifier())
	}
	if _, err := pqqr.ParseVerifier(theirs.Verifier().String()); err != nil {
		t.Fatal(err)
	}
	cp := pqqr.Checkpoint{Origin: "example.com/log", Size: 1234, Hash: tlog.RecordHash([]byte("root"))}
	text := cp.String()

	// Checkpoints, each way.
	signed, err := note.Sign(&note.Note{Text: text}, ours)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(signed, note.VerifierList(theirs.Verifier())); err != nil {
		t.Fatalf("torchwood rejects pqqr's checkpoint: %v", err)
	}
	signed, err = note.Sign(&note.Note{Text: text}, theirs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(signed, note.VerifierList(ours.Verifier())); err != nil {
		t.Fatalf("pqqr rejects torchwood's checkpoint: %v", err)
	}

	// Subtrees, each way.
	h := tlog.RecordHash([]byte("subtree"))
	st, err := pqqr.SignSubtreeNote(pqqr.Subtree{Origin: "example.com/log", Start: 1024, End: 1234, Hash: h}, ours)
	if err != nil {
		t.Fatal(err)
	}
	line := st[bytes.LastIndex(st, []byte("\n\n"))+2:]
	if !theirs.Verifier().VerifySubtree("example.com/log", 1024, 1234, h, line) {
		t.Fatal("torchwood rejects pqqr's subtree signature")
	}
	if theirs.Verifier().VerifySubtree("example.com/log", 1024, 1235, h, line) {
		t.Fatal("torchwood accepts pqqr's subtree signature for another subtree")
	}
	w, wt := keys(t, "witness.example")
	tline, err := wt.SignSubtree("example.com/log", 1024, 1234, h)
	if err != nil {
		t.Fatal(err)
	}
	cosigned := append(append([]byte{}, st...), tline...)
	p := &pqqr.Policy{Issuer: ours.Verifier(), Witnesses: []*pqqr.Verifier{w.Verifier()}, Quorum: 1}
	if _, err := p.CheckSubtree(cosigned); err != nil {
		t.Fatalf("pqqr rejects torchwood's subtree cosignature: %v", err)
	}
}

func TestLogAndProofs(t *testing.T) {
	ours, theirs := keys(t, "example.com/tickets")
	dir := t.TempDir()
	l, err := pqqr.CreateLog(dir, ours)
	if err != nil {
		t.Fatal(err)
	}
	var codes []*pqqr.Code
	for _, n := range []int{5, 300, 1, 600} {
		ps := make([][]byte, n)
		for i := range ps {
			ps[i] = []byte(fmt.Sprintf("payload %d", len(codes)+i))
		}
		c, err := l.Issue(ps)
		if err != nil {
			t.Fatal(err)
		}
		codes = append(codes, c...)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()

	// torchwood reads the checkpoint, the tiles and the entry bundles.
	signed, _ := os.ReadFile(filepath.Join(dir, "checkpoint"))
	logV, err := torchwood.NewLogVerifier(theirs.Verifier().String())
	if err != nil {
		t.Fatal(err)
	}
	policy := torchwood.ThresholdPolicy(2, torchwood.OriginPolicy("example.com/tickets"), torchwood.SingleVerifierPolicy(logV))
	cp, _, err := torchwood.VerifyCheckpoint(signed, policy)
	if err != nil {
		t.Fatalf("torchwood rejects the checkpoint: %v", err)
	}
	fetcher, err := torchwood.NewTileFetcher(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := torchwood.NewClient(fetcher)
	if err != nil {
		t.Fatal(err)
	}
	i := int64(0)
	for idx, entry := range client.AllEntries(context.Background(), cp.Tree, 0) {
		c := codes[idx]
		if idx != i || !bytes.Equal(entry, pqqr.Entry(c.Salt, c.Payload)) {
			t.Fatalf("entry %d differs", idx)
		}
		i++
	}
	if err := client.Err(); err != nil || i != int64(len(codes)) {
		t.Fatalf("read %d entries: %v", i, err)
	}

	// A full c2sp.org/tlog-proof for a code, verified by torchwood.
	r := tlog.TileHashReader(cp.Tree, dirTiles(dir))
	for _, c := range []*pqqr.Code{codes[0], codes[400], codes[len(codes)-1]} {
		rp, err := tlog.ProveRecord(cp.N, c.Index, r)
		if err != nil {
			t.Fatal(err)
		}
		proof := torchwood.FormatProof(c.Index, rp, signed)
		if err := torchwood.VerifyProof(policy, c.RecordHash(), proof); err != nil {
			t.Fatalf("torchwood rejects the proof of %d: %v", c.Index, err)
		}
	}
}

type dirTiles string

func (d dirTiles) Height() int { return 8 }
func (d dirTiles) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	var out [][]byte
	for _, t := range tiles {
		b, err := os.ReadFile(filepath.Join(string(d), torchwood.TilePath(t)))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
func (d dirTiles) SaveTiles([]tlog.Tile, [][]byte) {}
