package pqqr

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Checkpoint fetches the log's latest checkpoint and checks it is signed by
// the issuer and Quorum of the policy's witnesses.
func (c *Client) Checkpoint(ctx context.Context, p *Policy) (Checkpoint, []byte, error) {
	if p.URL == "" {
		return Checkpoint{}, nil, errors.New("pqqr: no log URL")
	}
	signed, err := c.fetch(ctx, p.URL, "checkpoint")
	if err != nil {
		return Checkpoint{}, nil, err
	}
	vs := append([]note.Verifier{p.Issuer}, toNote(p.Witnesses)...)
	n, err := note.Open(signed, note.VerifierList(vs...))
	if err != nil {
		return Checkpoint{}, nil, notVerified{fmt.Errorf("pqqr: checkpoint: %w", err)}
	}
	cp, err := ParseCheckpoint([]byte(n.Text))
	if err != nil {
		return Checkpoint{}, nil, notVerified{err}
	}
	if cp.Origin != p.Origin() {
		return Checkpoint{}, nil, notVerified{fmt.Errorf("pqqr: checkpoint of %s, not %s", cp.Origin, p.Origin())}
	}
	issuer, witnesses := false, map[string]bool{}
	for _, s := range n.Sigs {
		if s.Name == p.Issuer.Name() && s.Hash == p.Issuer.KeyHash() {
			issuer = true
		}
		for _, w := range p.Witnesses {
			if s.Name == w.Name() && s.Hash == w.KeyHash() {
				witnesses[string(w.key.Bytes())] = true
			}
		}
	}
	if !issuer || len(witnesses) < p.Quorum {
		return Checkpoint{}, nil, notVerified{errors.New("pqqr: checkpoint lacks the signatures the policy requires")}
	}
	return cp, signed, nil
}

// tiles reads a log's tiles through the client, keeping each it has read.
type tiles struct {
	ctx  context.Context
	c    *Client
	base string
	mu   *sync.Mutex
	seen map[string][]byte
}

func (c *Client) tileReader(ctx context.Context, p *Policy, cp Checkpoint) tlog.HashReader {
	return tlog.TileHashReader(tlog.Tree{N: cp.Size, Hash: cp.Hash}, tiles{ctx, c, p.URL, new(sync.Mutex), map[string][]byte{}})
}

func (t tiles) Height() int { return tileHeight }

func (t tiles) ReadTiles(ts []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(ts))
	for i, tl := range ts {
		path := tilePath(tl, false)
		t.mu.Lock()
		b, ok := t.seen[path]
		t.mu.Unlock()
		if !ok {
			var err error
			if b, err = t.c.fetch(t.ctx, t.base, path); err != nil {
				return nil, err
			}
		}
		out[i] = b
	}
	return out, nil
}

// SaveTiles keeps tiles that TileHashReader has authenticated.
func (t tiles) SaveTiles(ts []tlog.Tile, data [][]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, tl := range ts {
		t.seen[tilePath(tl, false)] = data[i]
	}
}

// TlogProof returns a c2sp.org/tlog-proof@v1 for a verified code: the proof
// that its record is in the log at the latest checkpoint, with that
// checkpoint and its signatures. Any tlog-proof verifier can check it,
// given the code's record hash and the log's key.
func (c *Client) TlogProof(ctx context.Context, code *Code) ([]byte, error) {
	p := c.policy(code.Origin)
	if p == nil {
		return nil, fmt.Errorf("pqqr: %s is not trusted", code.Origin)
	}
	cp, signed, err := c.Checkpoint(ctx, p)
	if err != nil {
		return nil, err
	}
	if code.Index >= cp.Size {
		return nil, errors.New("pqqr: the code's record is not in the log's latest checkpoint")
	}
	r := c.tileReader(ctx, p, cp)
	rp, err := tlog.ProveRecord(cp.Size, code.Index, r)
	if err != nil {
		return nil, err
	}
	if err := tlog.CheckRecord(rp, cp.Size, cp.Hash, code.Index, code.RecordHash()); err != nil {
		return nil, notVerified{fmt.Errorf("pqqr: the code's record is not in the log: %w", err)}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "c2sp.org/tlog-proof@v1\nindex %d\n", code.Index)
	for _, h := range rp {
		b.WriteString(base64.StdEncoding.EncodeToString(h[:]) + "\n")
	}
	b.WriteString("\n")
	b.Write(signed)
	return []byte(b.String()), nil
}

// Audit checks that every subtree the issuer has listed is part of its log as
// the latest checkpoint has it: that the issuer is not signing, for some
// verifiers, records it keeps out of the log everyone else sees. It returns
// the number of subtrees checked.
func (c *Client) Audit(ctx context.Context, p *Policy) (int, error) {
	cp, _, err := c.Checkpoint(ctx, p)
	if err != nil {
		return 0, err
	}
	audited, err := c.auditAt(ctx, p, cp, c.tileReader(ctx, p, cp), nil)
	return len(audited), err
}

// auditedSubtree is a signed subtree note checked against the log.
type auditedSubtree struct {
	Subtree
	note []byte
}

// auditAt checks every listed subtree, except those skip reports, against
// the log at cp, and returns the exact notes it checked.
func (c *Client) auditAt(ctx context.Context, p *Policy, cp Checkpoint, r tlog.HashReader, skip func(start, end int64) bool) ([]auditedSubtree, error) {
	ranges, err := c.listing(ctx, p, cp)
	if err != nil {
		return nil, err
	}
	var out []auditedSubtree
	for _, rg := range ranges {
		if skip != nil && skip(rg[0], rg[1]) {
			continue
		}
		b, s, err := c.fetchSubtreeNote(ctx, p, rg[0], rg[1])
		if err != nil {
			return out, err
		}
		h, err := SubtreeHash(rg[0], rg[1], r)
		if err != nil {
			return out, err
		}
		if h != s.Hash {
			return out, notVerified{fmt.Errorf("pqqr: the issuer signed subtree %d-%d with a hash the log does not have", rg[0], rg[1])}
		}
		out = append(out, auditedSubtree{s, b})
	}
	return out, nil
}

func (c *Client) policy(origin string) *Policy {
	for _, p := range c.Policies {
		if p.Origin() == origin {
			return p
		}
	}
	return nil
}
