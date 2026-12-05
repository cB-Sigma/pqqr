package pqqr

import (
	"errors"
	"math/bits"

	"golang.org/x/mod/sumdb/tlog"
)

// Subtrees, as draft-ietf-plants-merkle-tree-certs and c2sp.org/tlog-cosignature
// define them: [start, end) is a subtree of an RFC 6962 Merkle tree when start
// is a multiple of the smallest power of two not below end-start. Its hash is
// the Merkle tree hash of the records in it, and it is a node of every tree
// at least end records long, or (at the right edge) a node of the tree of
// exactly end records.
//
// A code proves its record is in a subtree. Proofs are log2 of the subtree's
// size, not of the whole log's, which keeps codes small.

// ValidSubtree reports whether [start, end) is a non-empty subtree.
func ValidSubtree(start, end int64) bool {
	if start < 0 || end <= start || end-start > 1<<62 {
		return false
	}
	return start&(bitCeil(end-start)-1) == 0
}

// bitCeil is the smallest power of two not below n, for n >= 1.
func bitCeil(n int64) int64 { return 1 << bits.Len64(uint64(n-1)) }

// split is the size of the left child of a node over n >= 2 records: the
// largest power of two below n (RFC 6962 section 2.1).
func split(n int64) int64 { return 1 << (bits.Len64(uint64(n-1)) - 1) }

// spine lists the stored hashes that make up the subtree [lo, hi): the
// largest complete subtrees from the left. Its hash is them folded from the
// right.
func spine(lo, hi int64, out []int64) []int64 {
	for {
		n := hi - lo
		if n&(n-1) == 0 {
			level := bits.TrailingZeros64(uint64(n))
			return append(out, tlog.StoredHashIndex(level, lo>>level))
		}
		k := split(n)
		level := bits.TrailingZeros64(uint64(k))
		out = append(out, tlog.StoredHashIndex(level, lo>>level))
		lo += k
	}
}

func fold(hs []tlog.Hash) tlog.Hash {
	h := hs[len(hs)-1]
	for i := len(hs) - 2; i >= 0; i-- {
		h = tlog.NodeHash(hs[i], h)
	}
	return h
}

// SubtreeHash returns the hash of the subtree [start, end), reading stored
// hashes from r.
func SubtreeHash(start, end int64, r tlog.HashReader) (tlog.Hash, error) {
	if !ValidSubtree(start, end) {
		return tlog.Hash{}, errors.New("pqqr: not a subtree")
	}
	idx := spine(start, end, nil)
	hs, err := r.ReadHashes(idx)
	if err != nil {
		return tlog.Hash{}, err
	}
	if len(hs) != len(idx) {
		return tlog.Hash{}, errors.New("pqqr: short hash read")
	}
	return fold(hs), nil
}

// siblings lists, from the record up, the subtrees whose hashes prove record
// n is in [lo, hi).
func siblings(lo, hi, n int64) [][2]int64 {
	var path [][2]int64
	for hi-lo > 1 {
		k := split(hi - lo)
		if n < lo+k {
			path = append(path, [2]int64{lo + k, hi})
			hi = lo + k
		} else {
			path = append(path, [2]int64{lo, lo + k})
			lo += k
		}
	}
	// Collected from the top down; a proof lists them from the record up.
	for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
		path[i], path[j] = path[j], path[i]
	}
	return path
}

// ProofLen is the number of hashes in a proof that record n is in the
// subtree [start, end).
func ProofLen(start, end, n int64) int { return len(siblings(start, end, n)) }

// ProveRecord returns the proof that the subtree [start, end) holds record n.
func ProveRecord(start, end, n int64, r tlog.HashReader) ([]tlog.Hash, error) {
	if !ValidSubtree(start, end) || n < start || n >= end {
		return nil, errors.New("pqqr: record not in subtree")
	}
	path := siblings(start, end, n)
	var idx []int64
	var cuts []int
	for _, s := range path {
		idx = spine(s[0], s[1], idx)
		cuts = append(cuts, len(idx))
	}
	hs, err := r.ReadHashes(idx)
	if err != nil {
		return nil, err
	}
	if len(hs) != len(idx) {
		return nil, errors.New("pqqr: short hash read")
	}
	proof := make([]tlog.Hash, len(path))
	from := 0
	for i, to := range cuts {
		proof[i] = fold(hs[from:to])
		from = to
	}
	return proof, nil
}

// RecordRoot returns the hash of the subtree [start, end) that proof makes
// of record n with hash h, or an error if the proof has the wrong shape.
func RecordRoot(proof []tlog.Hash, start, end, n int64, h tlog.Hash) (tlog.Hash, error) {
	if !ValidSubtree(start, end) || n < start || n >= end {
		return tlog.Hash{}, errors.New("pqqr: record not in subtree")
	}
	path := siblings(start, end, n)
	if len(proof) != len(path) {
		return tlog.Hash{}, errors.New("pqqr: proof has the wrong length")
	}
	for i, s := range path {
		if s[0] > n {
			h = tlog.NodeHash(h, proof[i])
		} else {
			h = tlog.NodeHash(proof[i], h)
		}
	}
	return h, nil
}

// CoverInterval returns the at most two subtrees that together cover the
// records [start, end), the left one possibly starting before start. Each
// record in [start, end) is in exactly one of them.
func CoverInterval(start, end int64) [][2]int64 {
	if start < 0 || end <= start {
		return nil
	}
	if end-start == 1 {
		return [][2]int64{{start, end}}
	}
	last := end - 1
	d := bits.Len64(uint64(start^last)) - 1 // highest bit where they differ
	mid := last &^ (1<<d - 1)
	// The left subtree ends at mid, which is a multiple of 2^d: the smallest
	// aligned block below mid that reaches back to start.
	mask := int64(1)<<d - 1
	j := bits.Len64(uint64(^start & mask))
	left := start &^ (1<<j - 1)
	return [][2]int64{{left, mid}, {mid, end}}
}
