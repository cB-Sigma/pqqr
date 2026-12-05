package pqqr

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Cosign acts as a witness for a log: it checks that the log's latest
// checkpoint extends the last one this witness cosigned (kept in dir), that
// every subtree the issuer listed is in the log at that checkpoint, and then
// writes, in dir, the checkpoint and the new subtree notes cosigned by w:
// exactly the notes it checked. The issuer adds the cosignatures to its log
// with AddCosignatures. It returns the number of subtrees cosigned. It never
// cosigns two different hashes for one subtree.
//
// A witness that cosigns only what is in one append-only log is what stops
// an issuer from showing different verifiers different logs.
func (c *Client) Cosign(ctx context.Context, p *Policy, w *Signer, dir string) (int, error) {
	issuerOnly := &Policy{Issuer: p.Issuer, URL: p.URL}
	cp, signed, err := c.Checkpoint(ctx, issuerOnly)
	if err != nil {
		return 0, err
	}
	r := c.tileReader(ctx, issuerOnly, cp)
	statePath := filepath.Join(dir, "checkpoint")
	if prev, err := os.ReadFile(statePath); err == nil {
		n, err := note.Open(prev, note.VerifierList(w.Verifier()))
		if err != nil {
			return 0, fmt.Errorf("pqqr: %s: %w", statePath, err)
		}
		old, err := ParseCheckpoint([]byte(n.Text))
		if err != nil {
			return 0, err
		}
		if old.Origin != cp.Origin || old.Size > cp.Size {
			return 0, notVerified{fmt.Errorf("pqqr: the log shrank from %d to %d records", old.Size, cp.Size)}
		}
		if old.Size > 0 {
			h, err := tlog.TreeHash(old.Size, r)
			if err != nil {
				return 0, err
			}
			if h != old.Hash {
				return 0, notVerified{fmt.Errorf("pqqr: the log at %d records is not the one cosigned before: it was rewritten", old.Size)}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}

	// Subtrees cosigned before were checked against an earlier checkpoint,
	// which this one extends; their notes in dir record what was cosigned.
	cosignedBefore := func(start, end int64) bool {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(SubtreePath(start, end))))
		return err == nil
	}
	audited, err := c.auditAt(ctx, issuerOnly, cp, r, cosignedBefore)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range audited {
		cosigned, err := CosignSubtreeNote(a.note, p.Issuer, w)
		if err != nil {
			return n, err
		}
		if err := writeFile(filepath.Join(dir, filepath.FromSlash(SubtreePath(a.Start, a.End))), cosigned); err != nil {
			return n, err
		}
		n++
	}
	// The listed subtrees cosigned before must still have the hash cosigned.
	ranges, err := c.listing(ctx, issuerOnly, cp)
	if err != nil {
		return n, err
	}
	for _, rg := range ranges {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(SubtreePath(rg[0], rg[1]))))
		if err != nil {
			return n, err
		}
		text, _, err := splitNote(b)
		if err != nil {
			return n, err
		}
		s, err := parseSubtreeText([]byte(text))
		if err != nil {
			return n, err
		}
		if h, err := SubtreeHash(rg[0], rg[1], r); err != nil || h != s.Hash {
			return n, notVerified{fmt.Errorf("pqqr: subtree %d-%d no longer has the hash this witness cosigned", rg[0], rg[1])}
		}
	}
	cosigned, err := cosignNote(signed, w)
	if err != nil {
		return n, err
	}
	return n, writeFile(statePath, cosigned)
}

// cosignNote adds w's signature to a checkpoint note.
func cosignNote(signed []byte, w *Signer) ([]byte, error) {
	_, err := note.Open(signed, note.VerifierList())
	var u *note.UnverifiedNoteError
	if !errors.As(err, &u) {
		return nil, fmt.Errorf("pqqr: malformed note: %v", err)
	}
	u.Note.Sigs = append(u.Note.Sigs, u.Note.UnverifiedSigs...)
	u.Note.UnverifiedSigs = nil
	return note.Sign(u.Note, w)
}

// AddCosignatures adds the witnesses' signatures in cosigned notes (from
// their Cosign) to the log's checkpoint and subtree notes with the same text.
// Only valid signatures by the given witnesses are added, one per witness.
// It returns the number of signatures added.
func (l *Log) AddCosignatures(witnesses []*Verifier, files []string) (int, error) {
	unlock, err := lockDir(l.Dir)
	if err != nil {
		return 0, err
	}
	defer unlock()
	added := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return added, err
		}
		text, sigs, err := splitNote(b)
		if err != nil {
			return added, fmt.Errorf("%s: %w", f, err)
		}
		var target string
		if s, err := parseSubtreeText([]byte(text)); err == nil {
			target = filepath.Join(l.Dir, filepath.FromSlash(SubtreePath(s.Start, s.End)))
		} else if _, err := ParseCheckpoint([]byte(text)); err == nil {
			target = filepath.Join(l.Dir, "checkpoint")
		} else {
			return added, fmt.Errorf("%s: not a checkpoint or a subtree note", f)
		}
		mine, err := os.ReadFile(target)
		if err != nil {
			return added, err
		}
		myText, mySigs, err := splitNote(mine)
		if err != nil {
			return added, err
		}
		if myText != text {
			if strings.HasSuffix(target, "checkpoint") {
				continue // cosigns an older checkpoint
			}
			return added, fmt.Errorf("%s: its subtree differs from the log's", f)
		}
		merged := mine
		for _, sig := range sigs {
			w := signedBy(sig, witnesses)
			if w == nil || signedBy(bytes.Join(mySigs, nil), []*Verifier{w}) != nil {
				continue // not a witness given, or one already in
			}
			candidate := append(append([]byte{}, merged...), sig...)
			if _, err := note.Open(candidate, note.VerifierList(l.Signer.Verifier(), w)); err != nil {
				return added, fmt.Errorf("%s: %s's signature: %w", f, w.Name(), err)
			}
			if len(mySigs)+1 > maxSigs {
				return added, fmt.Errorf("%s: over %d signatures", target, maxSigs)
			}
			merged, mySigs = candidate, append(mySigs, sig)
			added++
		}
		if err := writeFile(target, merged); err != nil {
			return added, err
		}
	}
	return added, nil
}

// splitNote returns a note's text and its signature lines, each with its
// newline.
func splitNote(b []byte) (string, [][]byte, error) {
	i := bytes.LastIndex(b, []byte("\n\n"))
	if i < 0 || !bytes.HasSuffix(b, []byte("\n")) {
		return "", nil, errors.New("malformed note")
	}
	var sigs [][]byte
	for _, line := range bytes.SplitAfter(b[i+2:], []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if !bytes.HasPrefix(line, []byte("— ")) {
			return "", nil, errors.New("malformed note signature")
		}
		sigs = append(sigs, line)
	}
	return string(b[:i+1]), sigs, nil
}

// maxSigs caps the signatures on a note: note.Open refuses more than 100.
const maxSigs = 32

// signedBy returns the witness one of whose signature lines is in sigs.
func signedBy(sigs []byte, witnesses []*Verifier) *Verifier {
	for _, w := range witnesses {
		var id [4]byte
		binary.BigEndian.PutUint32(id[:], w.KeyHash())
		for _, line := range bytes.SplitAfter(sigs, []byte("\n")) {
			name, b64, ok := bytes.Cut(bytes.TrimPrefix(bytes.TrimSuffix(line, []byte("\n")), []byte("— ")), []byte(" "))
			if !ok || string(name) != w.Name() {
				continue
			}
			if raw, err := base64.StdEncoding.DecodeString(string(b64)); err == nil && len(raw) > 4 && bytes.Equal(raw[:4], id[:]) {
				return w
			}
		}
	}
	return nil
}
