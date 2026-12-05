package pqqr

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

func seedCode(f *testing.F) *Code {
	c := &Code{Origin: "example.com/t", Start: 992, End: 1000, Index: 997, Payload: []byte("hello"), Proof: make([]tlog.Hash, ProofLen(992, 1000, 997))}
	return c
}

func FuzzParseCode(f *testing.F) {
	b, _ := seedCode(f).Marshal()
	f.Add(b)
	big := &Code{Origin: "o", Start: 1 << 62, End: 1<<63 - 1, Index: 1<<63 - 2}
	big.Proof = make([]tlog.Hash, ProofLen(big.Start, big.End, big.Index))
	if bb, err := big.Marshal(); err == nil {
		f.Add(bb)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCode(b)
		if err != nil {
			return
		}
		again, err := c.Marshal()
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("non-canonical")
		}
		RecordRoot(c.Proof, c.Start, c.End, c.Index, c.RecordHash())
	})
}

func FuzzParseText(f *testing.F) {
	f.Add(seedCode(f).String())
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseText(s)
		if err == nil && c.String() != strings.TrimSpace(s) {
			t.Fatal("non-canonical text")
		}
	})
}

func FuzzBase45(f *testing.F) {
	f.Add("%69 VD92EX0")
	f.Fuzz(func(t *testing.T, s string) {
		b, err := base45Decode(s)
		if err == nil && base45Encode(b) != s {
			t.Fatal("non-canonical base45")
		}
	})
}

func FuzzParseCheckpoint(f *testing.F) {
	f.Add([]byte(Checkpoint{"example.com/t", 5, tlog.Hash{1}}.String()))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCheckpoint(b)
		if err == nil && c.String() != string(b) {
			t.Fatalf("non-canonical checkpoint %q", b)
		}
	})
}

func FuzzParseSubtree(f *testing.F) {
	f.Add([]byte(Subtree{"example.com/t", 4, 8, tlog.Hash{1}}.String()))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := parseSubtreeText(b)
		if err == nil && s.String() != string(b) {
			t.Fatalf("non-canonical subtree %q", b)
		}
	})
}

func FuzzParseVerifier(f *testing.F) {
	f.Add("a+00000000+Bg==")
	f.Add("witness.example+143a1d8a+" + strings.Repeat("A", 1748))
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseVerifier(s)
		if err == nil && v.String() != strings.TrimSpace(s) {
			t.Fatalf("non-canonical vkey %q", s)
		}
	})
}
