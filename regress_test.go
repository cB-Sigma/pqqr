package pqqr

// Regression tests for the findings of the security review (see SECURITY.md).
// Each was first a reproducer that showed the bug.

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

// A server that answers the witness's audit honestly and then serves a forged
// subtree note must not get the forgery cosigned: the witness signs exactly
// the bytes it audited.
func TestRegressCosignTOCTOU(t *testing.T) {
	dir := t.TempDir()
	issuer := newSigner(t, "example.com/tickets")
	l, _ := CreateLog(dir, issuer)
	issue(t, l, "a", "b", "c")
	forged := &Code{Origin: issuer.Name(), Start: 2, End: 3, Index: 2, Salt: NewSalt(), Payload: []byte("FORGED VIP")}
	forgedNote, err := SignSubtreeNote(Subtree{issuer.Name(), 2, 3, forged.RecordHash()}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	fs := http.FileServer(http.Dir(dir))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/subtree/2-3" && hits.Add(1) > 1 {
			w.Write(forgedNote)
			return
		}
		fs.ServeHTTP(w, r)
	}))
	defer srv.Close()
	wit := newSigner(t, "witness.example")
	out := t.TempDir()
	p := &Policy{Issuer: issuer.Verifier(), URL: srv.URL}
	(&Client{}).Cosign(context.Background(), p, wit, out)
	cosigned, _ := os.ReadFile(filepath.Join(out, "subtree", "2-3"))
	victim := t.TempDir()
	os.MkdirAll(filepath.Join(victim, "subtree"), 0o755)
	os.WriteFile(filepath.Join(victim, "subtree", "2-3"), cosigned, 0o644)
	vp := &Policy{Issuer: issuer.Verifier(), Witnesses: []*Verifier{wit.Verifier()}, Quorum: 1, URL: victim}
	if _, err := (&Client{Policies: []*Policy{vp}}).Verify(context.Background(), forged.String()); err == nil {
		t.Fatal("a witness-quorum verifier accepted a payload that was never logged")
	}
}

// A witness cosigns only subtree notes its issuer signed, for its origin.
func TestRegressCosignSubtreeNoteChecks(t *testing.T) {
	wit := newSigner(t, "witness.example")
	issuer := newSigner(t, "bank.example/accounts")
	junk := newSigner(t, "nobody")
	st := Subtree{"bank.example/accounts", 0, 1, tlog.RecordHash([]byte("x"))}
	n, _ := SignSubtreeNote(st, junk)
	if _, err := CosignSubtreeNote(n, issuer.Verifier(), wit); err == nil {
		t.Error("cosigned a subtree signed by an unknown key")
	}
	other := newSigner(t, "other.example")
	st.Origin = "other.example"
	n, _ = SignSubtreeNote(st, other)
	if _, err := CosignSubtreeNote(n, issuer.Verifier(), wit); err == nil {
		t.Error("cosigned another origin's subtree")
	}
}

// AddCosignatures keeps only valid signatures from the named witnesses, so a
// corrupted line cannot break verification of the batch.
func TestRegressAddCosignaturesInvalid(t *testing.T) {
	dir := t.TempDir()
	issuer := newSigner(t, "example.com/tickets")
	l, _ := CreateLog(dir, issuer)
	codes := issue(t, l, "a")
	wit := newSigner(t, "witness.example")
	b, _ := os.ReadFile(filepath.Join(dir, SubtreePath(0, 1)))
	cs, _ := CosignSubtreeNote(b, issuer.Verifier(), wit)
	i := bytes.LastIndex(cs, []byte("— witness.example "))
	raw, _ := base64.StdEncoding.DecodeString(string(cs[i+len("— witness.example ") : len(cs)-1]))
	raw[100] ^= 1
	bad := append(append([]byte{}, cs[:i]...), []byte("— witness.example "+base64.StdEncoding.EncodeToString(raw)+"\n")...)
	f := filepath.Join(t.TempDir(), "cosig")
	os.WriteFile(f, bad, 0o644)
	if n, err := l.AddCosignatures([]*Verifier{wit.Verifier()}, []string{f}); err == nil && n > 0 {
		t.Fatalf("added %d invalid signatures", n)
	}
	p := &Policy{Issuer: issuer.Verifier(), Witnesses: []*Verifier{wit.Verifier()}, Quorum: 0, URL: dir}
	if _, err := (&Client{Policies: []*Policy{p}}).Verify(context.Background(), codes[0].String()); err != nil {
		t.Fatalf("batch broken by a bad cosignature: %v", err)
	}
	// The good one is added once.
	os.WriteFile(f, cs, 0o644)
	if n, err := l.AddCosignatures([]*Verifier{wit.Verifier()}, []string{f, f}); err != nil || n != 1 {
		t.Fatalf("good cosignature: n=%d err=%v", n, err)
	}
}

// An Issue that crashed before its checkpoint landed is repaired by the next
// one, and a verifier that cached the orphaned subtree recovers.
func TestRegressCrashRepair(t *testing.T) {
	dir := t.TempDir()
	issuer := newSigner(t, "example.com/tickets")
	l, _ := CreateLog(dir, issuer)
	issue(t, l, "a", "b", "c")
	cp, _ := os.ReadFile(filepath.Join(dir, "checkpoint"))
	issue(t, l, "d", "e")
	os.WriteFile(filepath.Join(dir, "checkpoint"), cp, 0o644)

	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	p := &Policy{Issuer: issuer.Verifier(), URL: srv.URL}
	v := &Client{Policies: []*Policy{p}, Cache: t.TempDir()}
	if _, err := v.Sync(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Audit(context.Background(), p); err != nil {
		t.Fatalf("audit in the crash window: %v", err)
	}
	codes := issue(t, l, "d", "e")
	if _, err := v.Verify(context.Background(), codes[0].String()); err != nil {
		t.Fatalf("cached verifier rejects a genuine code: %v", err)
	}
	if _, err := (&Client{}).Audit(context.Background(), p); err != nil {
		t.Fatalf("audit after repair: %v", err)
	}
}

// Origins cannot escape the cache directory or collide with the subtree header.
func TestRegressBadOrigins(t *testing.T) {
	for _, name := range []string{"..", ".", strings.TrimSuffix(subtreeHeader, "\n")} {
		if _, err := NewSigner(name, newSigner(t, "x").key); err == nil {
			t.Errorf("origin %q accepted", name)
		}
	}
	base := t.TempDir()
	cache := filepath.Join(base, "x", "y", "cache")
	issuer := newSigner(t, "a/../../b")
	dir := t.TempDir()
	l, _ := CreateLog(dir, issuer)
	codes := issue(t, l, "a")
	p := &Policy{Issuer: issuer.Verifier(), URL: dir}
	if _, err := (&Client{Policies: []*Policy{p}, Cache: cache}).Verify(context.Background(), codes[0].String()); err != nil {
		t.Fatal(err)
	}
	filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(path, cache) && strings.Contains(path, "subtree") {
			t.Errorf("wrote %s outside the cache %s", path, cache)
		}
		return nil
	})
}

// A witness audits and cosigns the same checkpoint it checked for
// consistency, so a server that switches to a fork mid-run gets nothing.
func TestRegressCosignForkedAudit(t *testing.T) {
	honest := t.TempDir()
	issuer := newSigner(t, "example.com/tickets")
	l, _ := CreateLog(honest, issuer)
	issue(t, l, "a", "b", "c")
	wit := newSigner(t, "witness.example")
	out := t.TempDir()
	if _, err := (&Client{}).Cosign(context.Background(), &Policy{Issuer: issuer.Verifier(), URL: honest}, wit, out); err != nil {
		t.Fatal(err)
	}
	fork := t.TempDir()
	os.CopyFS(fork, os.DirFS(honest))
	issue(t, l, "d")
	fc, _ := OpenLog(fork, issuer).Issue([][]byte{[]byte("FORGED")})
	var cps atomic.Int32
	hs, fs := http.FileServer(http.Dir(honest)), http.FileServer(http.Dir(fork))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/checkpoint" {
			cps.Add(1)
		}
		if cps.Load() >= 2 {
			fs.ServeHTTP(w, r)
		} else {
			hs.ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	(&Client{}).Cosign(context.Background(), &Policy{Issuer: issuer.Verifier(), URL: srv.URL}, wit, out)
	cosigned, _ := os.ReadFile(filepath.Join(out, "subtree", "3-4"))
	victim := t.TempDir()
	os.MkdirAll(filepath.Join(victim, "subtree"), 0o755)
	os.WriteFile(filepath.Join(victim, "subtree", "3-4"), cosigned, 0o644)
	vp := &Policy{Issuer: issuer.Verifier(), Witnesses: []*Verifier{wit.Verifier()}, Quorum: 1, URL: victim}
	if _, err := (&Client{Policies: []*Policy{vp}}).Verify(context.Background(), fc[0].String()); err == nil {
		t.Fatal("a fork's code verified under the witness")
	}
}
