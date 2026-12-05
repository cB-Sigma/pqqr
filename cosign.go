package pqqr

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// ML-DSA-44 cosignatures, as c2sp.org/tlog-cosignature defines them: one
// signature format for both checkpoints (the whole tree, with a time) and
// subtrees (any subtree, time zero). The log signs with one too, under its
// own origin as the name.

const algMLDSA44Cosignature = 0x06

// sigSize is the encoded cosignature: an 8-byte time and the ML-DSA-44
// signature.
const sigSize = 8 + mldsa.MLDSA44SignatureSize

// A Signer makes ML-DSA-44 cosignatures. It is a note.Signer for checkpoints.
type Signer struct {
	v   Verifier
	key *mldsa.PrivateKey
	now func() time.Time
}

// NewSigner returns a signer for an ML-DSA-44 key under a name: the log's
// origin, for the log's own key.
func NewSigner(name string, key *mldsa.PrivateKey) (*Signer, error) {
	v, err := NewVerifier(name, key.PublicKey())
	if err != nil {
		return nil, err
	}
	return &Signer{v: *v, key: key, now: time.Now}, nil
}

func (s *Signer) Name() string        { return s.v.name }
func (s *Signer) KeyHash() uint32     { return s.v.hash }
func (s *Signer) Verifier() *Verifier { return &s.v }

// Sign signs a checkpoint note's text: a note.Signer.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	c, err := ParseCheckpoint(msg)
	if err != nil {
		return nil, err
	}
	t := uint64(s.now().Unix())
	return s.sign(t, c.Origin, 0, c.Size, c.Hash)
}

// SignSubtree signs the subtree [start, end) of the log origin with hash h.
func (s *Signer) SignSubtree(origin string, start, end int64, h tlog.Hash) ([]byte, error) {
	if !ValidSubtree(start, end) {
		return nil, errors.New("pqqr: not a subtree")
	}
	return s.sign(0, origin, start, end, h)
}

func (s *Signer) sign(t uint64, origin string, start, end int64, h tlog.Hash) ([]byte, error) {
	m, err := cosignedMessage(s.v.name, t, origin, start, end, h)
	if err != nil {
		return nil, err
	}
	sig, err := s.key.Sign(nil, m, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint64(make([]byte, 0, sigSize), t), sig...), nil
}

// cosignedMessage is the CosignedSubtree structure of c2sp.org/tlog-cosignature.
func cosignedMessage(name string, t uint64, origin string, start, end int64, h tlog.Hash) ([]byte, error) {
	if len(name) == 0 || len(name) > 255 || len(origin) == 0 || len(origin) > 255 {
		return nil, errors.New("pqqr: names must be 1 to 255 bytes")
	}
	if t > 1<<63-1 || (t != 0 && start != 0) {
		return nil, errors.New("pqqr: only a whole-tree signature has a time")
	}
	if start < 0 || end < start {
		return nil, errors.New("pqqr: bad subtree")
	}
	m := []byte("subtree/v1\n\x00")
	m = append(m, byte(len(name)))
	m = append(m, name...)
	m = binary.BigEndian.AppendUint64(m, t)
	m = append(m, byte(len(origin)))
	m = append(m, origin...)
	m = binary.BigEndian.AppendUint64(m, uint64(start))
	m = binary.BigEndian.AppendUint64(m, uint64(end))
	return append(m, h[:]...), nil
}

// A Verifier checks one party's ML-DSA-44 cosignatures. It is a
// note.Verifier for checkpoints and for subtree notes.
type Verifier struct {
	name string
	key  *mldsa.PublicKey
	hash uint32
}

// NewVerifier returns a verifier for an ML-DSA-44 public key under a name.
func NewVerifier(name string, key *mldsa.PublicKey) (*Verifier, error) {
	if key.Parameters() != mldsa.MLDSA44() {
		return nil, errors.New("pqqr: cosignature keys are ML-DSA-44")
	}
	if !validName(name) {
		return nil, fmt.Errorf("pqqr: %q is not a valid key name", name)
	}
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{'\n', algMLDSA44Cosignature})
	h.Write(key.Bytes())
	return &Verifier{name: name, key: key, hash: binary.BigEndian.Uint32(h.Sum(nil))}, nil
}

// validName follows c2sp.org/signed-note: non-empty, at most 255 bytes, no
// spaces, no '+', no control characters.
func validName(name string) bool {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) || name == "." || name == ".." || name+"\n" == subtreeHeader {
		return false
	}
	for _, r := range name {
		if r == '+' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ParseVerifier parses a c2sp.org/signed-note verifier key (vkey) of type
// 0x06, as NAME+HASH+BASE64.
func ParseVerifier(vkey string) (*Verifier, error) {
	name, rest, ok1 := strings.Cut(strings.TrimSpace(vkey), "+")
	hash16, key64, ok2 := strings.Cut(rest, "+")
	hash, err1 := strconv.ParseUint(hash16, 16, 32)
	key, err2 := base64.StdEncoding.Strict().DecodeString(key64)
	if !ok1 || !ok2 || len(hash16) != 8 || err1 != nil || err2 != nil || len(key) == 0 {
		return nil, errors.New("pqqr: malformed verifier key")
	}
	if key[0] != algMLDSA44Cosignature {
		return nil, fmt.Errorf("pqqr: verifier key of type %#x, want ML-DSA-44 (0x06)", key[0])
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), key[1:])
	if err != nil {
		return nil, fmt.Errorf("pqqr: verifier key: %w", err)
	}
	v, err := NewVerifier(name, pub)
	if err != nil {
		return nil, err
	}
	if uint32(hash) != v.hash {
		return nil, errors.New("pqqr: verifier key hash does not match its key")
	}
	return v, nil
}

// String returns the verifier key (vkey).
func (v *Verifier) String() string {
	return fmt.Sprintf("%s+%08x+%s", v.name, v.hash,
		base64.StdEncoding.EncodeToString(append([]byte{algMLDSA44Cosignature}, v.key.Bytes()...)))
}

func (v *Verifier) Name() string    { return v.name }
func (v *Verifier) KeyHash() uint32 { return v.hash }

// Verify checks a signature on a checkpoint or a subtree note: a
// note.Verifier.
func (v *Verifier) Verify(msg, sig []byte) bool {
	if len(sig) != sigSize {
		return false
	}
	t := binary.BigEndian.Uint64(sig)
	var origin string
	var start, end int64
	var h tlog.Hash
	if bytes.HasPrefix(msg, []byte(subtreeHeader)) && bytes.Count(msg, []byte("\n")) == 4 {
		s, err := parseSubtreeText(msg)
		if err != nil || t != 0 {
			return false
		}
		origin, start, end, h = s.Origin, s.Start, s.End, s.Hash
	} else {
		c, err := ParseCheckpoint(msg)
		if err != nil {
			return false
		}
		origin, end, h = c.Origin, c.Size, c.Hash
	}
	m, err := cosignedMessage(v.name, t, origin, start, end, h)
	if err != nil {
		return false
	}
	return mldsa.Verify(v.key, m, sig[8:], &mldsa.Options{}) == nil
}

var _ note.Signer = (*Signer)(nil)
var _ note.Verifier = (*Verifier)(nil)

// A Checkpoint is a c2sp.org/tlog-checkpoint body. ML-DSA-44 cosignatures
// do not cover extension lines, so there must be none.
type Checkpoint struct {
	Origin string
	Size   int64
	Hash   tlog.Hash
}

func (c Checkpoint) String() string {
	return fmt.Sprintf("%s\n%d\n%s\n", c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Hash[:]))
}

// ParseCheckpoint parses a checkpoint's note text (not its signatures).
func ParseCheckpoint(text []byte) (Checkpoint, error) {
	lines := strings.Split(string(text), "\n")
	if len(lines) != 4 || lines[3] != "" {
		return Checkpoint{}, errors.New("pqqr: malformed checkpoint (extension lines are not supported)")
	}
	n, err := parseDecimal(lines[1])
	if err != nil || !validName(lines[0]) {
		return Checkpoint{}, errors.New("pqqr: malformed checkpoint")
	}
	h, err := parseHash(lines[2])
	if err != nil {
		return Checkpoint{}, errors.New("pqqr: malformed checkpoint hash")
	}
	return Checkpoint{lines[0], n, h}, nil
}

// parseDecimal parses a non-negative decimal with no leading zeros.
func parseDecimal(s string) (int64, error) {
	if s == "" || (len(s) > 1 && s[0] == '0') || strings.TrimLeft(s, "0123456789") != "" {
		return 0, errors.New("not a canonical decimal")
	}
	return strconv.ParseInt(s, 10, 64)
}

func parseHash(s string) (tlog.Hash, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != tlog.HashSize || base64.StdEncoding.EncodeToString(b) != s {
		return tlog.Hash{}, errors.New("not a canonical base64 SHA-256 hash")
	}
	return tlog.Hash(b), nil
}

// A Subtree is a signed statement that a log's records [Start, End) hash to
// Hash. pqqr publishes them as notes:
//
//	github.com/cb-sigma/pqqr/subtree/v1
//	example.com/tickets
//	1024 2048
//	<base64 hash>
//
//	— example.com/tickets <base64 key hash, zero time, ML-DSA-44 signature>
//
// Each signature is a c2sp.org/tlog-cosignature subtree cosignature, so a
// witness that cosigns subtrees can sign the same note.
type Subtree struct {
	Origin     string
	Start, End int64
	Hash       tlog.Hash
}

const subtreeHeader = "github.com/cb-sigma/pqqr/subtree/v1\n"

func (s Subtree) String() string {
	return fmt.Sprintf("%s%s\n%d %d\n%s\n", subtreeHeader, s.Origin, s.Start, s.End, base64.StdEncoding.EncodeToString(s.Hash[:]))
}

func parseSubtreeText(text []byte) (Subtree, error) {
	lines := strings.Split(strings.TrimPrefix(string(text), subtreeHeader), "\n")
	bad := errors.New("pqqr: malformed subtree note")
	if !bytes.HasPrefix(text, []byte(subtreeHeader)) || len(lines) != 4 || lines[3] != "" || !validName(lines[0]) {
		return Subtree{}, bad
	}
	a, b, ok := strings.Cut(lines[1], " ")
	start, err1 := parseDecimal(a)
	end, err2 := parseDecimal(b)
	h, err3 := parseHash(lines[2])
	if !ok || errors.Join(err1, err2, err3) != nil || !ValidSubtree(start, end) {
		return Subtree{}, bad
	}
	return Subtree{lines[0], start, end, h}, nil
}

// SignSubtreeNote returns the subtree as a note signed by signers.
func SignSubtreeNote(s Subtree, signers ...*Signer) ([]byte, error) {
	if !ValidSubtree(s.Start, s.End) {
		return nil, errors.New("pqqr: not a subtree")
	}
	var ns []note.Signer
	for _, sg := range signers {
		ns = append(ns, subtreeSigner{sg, s})
	}
	return note.Sign(&note.Note{Text: s.String()}, ns...)
}

type subtreeSigner struct {
	*Signer
	s Subtree
}

func (s subtreeSigner) Sign([]byte) ([]byte, error) {
	return s.SignSubtree(s.s.Origin, s.s.Start, s.s.End, s.s.Hash)
}

// CosignSubtreeNote adds signers' cosignatures to a subtree note signed by
// issuer, under issuer's origin. Check the subtree is in the log first.
func CosignSubtreeNote(signed []byte, issuer *Verifier, signers ...*Signer) ([]byte, error) {
	n, err := note.Open(signed, note.VerifierList(issuer))
	if err != nil {
		return nil, fmt.Errorf("pqqr: subtree note: %w", err)
	}
	s, err := parseSubtreeText([]byte(n.Text))
	if err != nil {
		return nil, err
	}
	if s.Origin != issuer.Name() {
		return nil, fmt.Errorf("pqqr: subtree of %s, not %s", s.Origin, issuer.Name())
	}
	var ns []note.Signer
	for _, sg := range signers {
		ns = append(ns, subtreeSigner{sg, s})
	}
	n.Sigs = append(n.Sigs, n.UnverifiedSigs...)
	n.UnverifiedSigs = nil
	return note.Sign(n, ns...)
}
