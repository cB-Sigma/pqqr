package pqqr

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/sumdb/tlog"
)

// A Code is what a QR code carries: a payload, and the proof that its issuer
// logged it. It holds no signature. The signature is on the subtree the
// proof leads to, made once for a whole batch and fetched (or synced ahead
// of time) by whoever verifies. That is what lets a post-quantum signature,
// ML-DSA-44's 2420 bytes, stand behind a code of a few hundred.
type Code struct {
	Origin  string      // the issuer's log
	Start   int64       // the subtree [Start, End) the proof leads to
	End     int64       //
	Index   int64       // the record's index in the log
	Salt    [16]byte    // hides the payload from whoever reads the log
	Proof   []tlog.Hash // from the record up to the subtree's hash
	Payload []byte      // what the issuer vouches for
}

// Prefix starts every code's text: "PQ", the format version, ':'.
const Prefix = "PQ1:"

const codeVersion = 1

// MaxPayload is the largest payload pqqr issues. A QR code holds at most
// about 2900 bytes; past a few hundred they get hard to scan.
const MaxPayload = 2048

// Entry is what the log holds for a code: a commitment to its payload, so the
// public log reveals nothing about what was issued.
func Entry(salt [16]byte, payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte("github.com/cb-sigma/pqqr/entry/v1\x00"))
	h.Write(salt[:])
	h.Write(payload)
	return h.Sum(nil)
}

// RecordHash is the code's leaf in the log's Merkle tree.
func (c *Code) RecordHash() tlog.Hash { return tlog.RecordHash(Entry(c.Salt, c.Payload)) }

// NewSalt returns a random salt.
func NewSalt() (s [16]byte) {
	rand.Read(s[:])
	return
}

// Marshal encodes the code in binary:
//
//	version      byte (1)
//	origin       uvarint length, bytes
//	start        uvarint
//	end-start    uvarint
//	index-start  uvarint
//	salt         16 bytes
//	payload      uvarint length, bytes
//	proof        the rest: 32-byte hashes, as many as the subtree's shape needs
func (c *Code) Marshal() ([]byte, error) {
	if !ValidSubtree(c.Start, c.End) || c.Index < c.Start || c.Index >= c.End {
		return nil, errors.New("pqqr: code: index not in subtree")
	}
	if len(c.Proof) != ProofLen(c.Start, c.End, c.Index) {
		return nil, errors.New("pqqr: code: proof has the wrong length")
	}
	if !validName(c.Origin) || len(c.Payload) > MaxPayload {
		return nil, errors.New("pqqr: code: bad origin or payload too long")
	}
	b := []byte{codeVersion}
	b = binary.AppendUvarint(b, uint64(len(c.Origin)))
	b = append(b, c.Origin...)
	b = binary.AppendUvarint(b, uint64(c.Start))
	b = binary.AppendUvarint(b, uint64(c.End-c.Start))
	b = binary.AppendUvarint(b, uint64(c.Index-c.Start))
	b = append(b, c.Salt[:]...)
	b = binary.AppendUvarint(b, uint64(len(c.Payload)))
	b = append(b, c.Payload...)
	for _, h := range c.Proof {
		b = append(b, h[:]...)
	}
	return b, nil
}

// ParseCode decodes a binary code. It accepts exactly one encoding of each
// code.
func ParseCode(b []byte) (*Code, error) {
	bad := func(what string) error { return fmt.Errorf("pqqr: malformed code: %s", what) }
	if len(b) == 0 || b[0] != codeVersion {
		return nil, bad("unknown version")
	}
	r := bytes.NewReader(b[1:])
	uv := func() (int64, error) {
		v, err := binary.ReadUvarint(r)
		if err != nil || v > 1<<62 {
			return 0, errors.New("bad number")
		}
		return int64(v), nil
	}
	c := &Code{}
	n, err := uv()
	if err != nil || n > 255 || int64(r.Len()) < n {
		return nil, bad("origin")
	}
	o := make([]byte, n)
	r.Read(o)
	c.Origin = string(o)
	if !validName(c.Origin) {
		return nil, bad("origin")
	}
	start, err1 := uv()
	size, err2 := uv()
	off, err3 := uv()
	if errors.Join(err1, err2, err3) != nil || !ValidSubtree(start, start+size) || off >= size {
		return nil, bad("subtree")
	}
	c.Start, c.End, c.Index = start, start+size, start+off
	if k, _ := r.Read(c.Salt[:]); k != len(c.Salt) {
		return nil, bad("salt")
	}
	n, err = uv()
	if err != nil || n > MaxPayload || int64(r.Len()) < n {
		return nil, bad("payload")
	}
	c.Payload = make([]byte, n)
	r.Read(c.Payload)
	want := ProofLen(c.Start, c.End, c.Index)
	if r.Len() != want*tlog.HashSize {
		return nil, bad("proof length")
	}
	c.Proof = make([]tlog.Hash, want)
	for i := range c.Proof {
		r.Read(c.Proof[i][:])
	}
	// Varints have more than one encoding; the code has one.
	if again, err := c.Marshal(); err != nil || !bytes.Equal(again, b) {
		return nil, bad("not canonical")
	}
	return c, nil
}

// String returns the code's text, as it goes in a QR code: Prefix and the
// binary code in base45.
func (c *Code) String() string {
	b, err := c.Marshal()
	if err != nil {
		return ""
	}
	return Prefix + base45Encode(b)
}

// URLMarker separates a verifier page's address from the code in a code's
// URL form.
const URLMarker = "#pq1."

// URL returns the code as a link to a verifier page at base: the code goes in
// the fragment, which browsers do not send to the server, in base64url. A
// phone's camera app opens it without any pqqr software. It makes a larger
// QR code than String: byte mode, not alphanumeric.
func (c *Code) URL(base string) string {
	b, err := c.Marshal()
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(base, "#") + URLMarker + base64.RawURLEncoding.EncodeToString(b)
}

// ParseText decodes a code's text, or its URL form.
func ParseText(s string) (*Code, error) {
	s = strings.TrimSpace(s)
	if _, frag, ok := strings.Cut(s, URLMarker); ok {
		b, err := base64.RawURLEncoding.Strict().DecodeString(frag)
		if err != nil {
			return nil, errors.New("pqqr: malformed code link")
		}
		return ParseCode(b)
	}
	if !strings.HasPrefix(s, Prefix) {
		return nil, fmt.Errorf("pqqr: not a pqqr code (it does not start with %q)", Prefix)
	}
	b, err := base45Decode(s[len(Prefix):])
	if err != nil {
		return nil, err
	}
	return ParseCode(b)
}
