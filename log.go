package pqqr

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A Log is an issuer's transparency log, kept as the static files of
// c2sp.org/tlog-tiles in one directory, ready to serve from any web server:
//
//	checkpoint                  the signed checkpoint
//	tile/<L>/<N>[.p/<W>]        Merkle tree tiles
//	tile/entries/<N>[.p/<W>]    entry bundles: each entry a code's commitment
//	subtree/<start>-<end>       signed subtree notes, one or two per batch
//	subtrees                    every subtree published, "start end" a line
//
// Nothing in it is secret: entries are salted commitments, not payloads.
//
// The files are kept in a Store: a directory (CreateLog, OpenLog), or memory
// (NewMemStore), as in a browser.
type Log struct {
	Store  Store
	Origin string
	Signer *Signer
}

const tileHeight = 8

var emptyHash = tlog.Hash(sha256.Sum256(nil))

// CreateLog starts an empty log in dir, which must not hold one already.
func CreateLog(dir string, signer *Signer) (*Log, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return CreateLogIn(DirStore(dir), signer)
}

// CreateLogIn starts an empty log in a store, which must not hold one already.
func CreateLogIn(st Store, signer *Signer) (*Log, error) {
	l := &Log{Store: st, Origin: signer.Name(), Signer: signer}
	if _, err := st.ReadFile("checkpoint"); err == nil {
		return nil, fmt.Errorf("pqqr: %s already holds a log", st)
	}
	signed, err := note.Sign(&note.Note{Text: Checkpoint{l.Origin, 0, emptyHash}.String()}, signer)
	if err != nil {
		return nil, err
	}
	return l, st.WriteFile("checkpoint", signed)
}

// OpenLog opens the log in dir, signing as signer, whose name is the origin.
func OpenLog(dir string, signer *Signer) *Log { return OpenLogIn(DirStore(dir), signer) }

// OpenLogIn opens the log in a store.
func OpenLogIn(st Store, signer *Signer) *Log {
	return &Log{Store: st, Origin: signer.Name(), Signer: signer}
}

// Checkpoint reads and verifies the log's latest checkpoint.
func (l *Log) Checkpoint() (Checkpoint, []byte, error) {
	signed, err := l.Store.ReadFile("checkpoint")
	if err != nil {
		return Checkpoint{}, nil, err
	}
	n, err := note.Open(signed, note.VerifierList(l.Signer.Verifier()))
	if err != nil {
		return Checkpoint{}, nil, fmt.Errorf("pqqr: the log's checkpoint: %w", err)
	}
	c, err := ParseCheckpoint([]byte(n.Text))
	if err != nil {
		return Checkpoint{}, nil, err
	}
	if c.Origin != l.Origin {
		return Checkpoint{}, nil, fmt.Errorf("pqqr: the log in %s is %s, not %s", l.Store, c.Origin, l.Origin)
	}
	return c, signed, nil
}

// Issue appends one record per payload and returns their codes. The batch
// is covered by one or two subtrees, each signed once; the codes prove
// their records are in them.
func (l *Log) Issue(payloads [][]byte) ([]*Code, error) {
	if len(payloads) == 0 {
		return nil, nil
	}
	for _, p := range payloads {
		if len(p) > MaxPayload {
			return nil, fmt.Errorf("pqqr: a payload of %d bytes is over the limit of %d", len(p), MaxPayload)
		}
	}
	unlock, err := l.Store.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	old, _, err := l.Checkpoint()
	if err != nil {
		return nil, err
	}
	if err := l.repair(old); err != nil {
		return nil, err
	}
	tiles := storeTiles{l.Store}
	var base tlog.HashReader = tlog.HashReaderFunc(func([]int64) ([]tlog.Hash, error) {
		return nil, errors.New("pqqr: empty log")
	})
	if old.Size > 0 {
		base = tlog.TileHashReader(tlog.Tree{N: old.Size, Hash: old.Hash}, tiles)
	}
	o := &overlay{base: base, first: tlog.StoredHashCount(old.Size)}

	codes := make([]*Code, len(payloads))
	entries := make([][]byte, len(payloads))
	for i, p := range payloads {
		c := &Code{Origin: l.Origin, Index: old.Size + int64(i), Salt: NewSalt(), Payload: p}
		entries[i] = Entry(c.Salt, p)
		hs, err := tlog.StoredHashesForRecordHash(c.Index, tlog.RecordHash(entries[i]), o)
		if err != nil {
			return nil, err
		}
		o.added = append(o.added, hs...)
		codes[i] = c
	}
	newSize := old.Size + int64(len(payloads))
	root, err := tlog.TreeHash(newSize, o)
	if err != nil {
		return nil, err
	}

	// Tiles and entry bundles.
	for _, t := range tlog.NewTiles(tileHeight, old.Size, newSize) {
		data, err := tlog.ReadTileData(t, o)
		if err != nil {
			return nil, err
		}
		if err := l.Store.WriteFile(tilePath(t, false), data); err != nil {
			return nil, err
		}
		if t.L != 0 {
			continue
		}
		var bundle []byte
		first := t.N << tileHeight
		if first < old.Size { // a partial bundle to extend
			prev := t
			prev.W = int(old.Size - first)
			if bundle, err = l.Store.ReadFile(tilePath(prev, true)); err != nil {
				return nil, err
			}
		}
		for i := max(first, old.Size); i < first+int64(t.W); i++ {
			e := entries[i-old.Size]
			bundle = binary.BigEndian.AppendUint16(bundle, uint16(len(e)))
			bundle = append(bundle, e...)
		}
		if err := l.Store.WriteFile(tilePath(t, true), bundle); err != nil {
			return nil, err
		}
	}

	// Subtrees, signed; and each code's proof.
	var listing []byte
	for _, s := range CoverInterval(old.Size, newSize) {
		h, err := SubtreeHash(s[0], s[1], o)
		if err != nil {
			return nil, err
		}
		signed, err := SignSubtreeNote(Subtree{l.Origin, s[0], s[1], h}, l.Signer)
		if err != nil {
			return nil, err
		}
		if err := l.Store.WriteFile(SubtreePath(s[0], s[1]), signed); err != nil {
			return nil, err
		}
		listing = fmt.Appendf(listing, "%d %d\n", s[0], s[1])
		for _, c := range codes {
			if c.Index < s[0] || c.Index >= s[1] {
				continue
			}
			c.Start, c.End = s[0], s[1]
			if c.Proof, err = ProveRecord(s[0], s[1], c.Index, o); err != nil {
				return nil, err
			}
		}
	}
	// The checkpoint: until it is written, none of this is the log. Then the
	// listing, which names only subtrees in the log. A crash in between is
	// put right by the next Issue.
	signed, err := note.Sign(&note.Note{Text: Checkpoint{l.Origin, newSize, root}.String()}, l.Signer)
	if err != nil {
		return nil, err
	}
	if err := l.Store.WriteFile("checkpoint", signed); err != nil {
		return nil, err
	}
	if err := appendFile(l.Store, "subtrees", listing); err != nil {
		return nil, err
	}
	return codes, nil
}

// repair puts right what an Issue that crashed left: subtree notes past the
// checkpoint (never part of the log, and about to be signed afresh) are
// removed, and subtrees in the log but missing from the listing are added.
func (l *Log) repair(cp Checkpoint) error {
	listed := map[string]bool{}
	list, err := l.Store.ReadFile("subtrees")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, line := range strings.Split(string(list), "\n") {
		listed[line] = true
	}
	names, err := l.Store.List("subtree")
	if err != nil {
		return err
	}
	type rng struct{ start, end int64 }
	var missing []rng
	for _, name := range names {
		a, b, ok := strings.Cut(name, "-")
		start, err1 := parseDecimal(a)
		end, err2 := parseDecimal(b)
		if !ok || err1 != nil || err2 != nil {
			continue
		}
		if end > cp.Size {
			if err := l.Store.Remove("subtree/" + name); err != nil {
				return err
			}
			continue
		}
		if !listed[fmt.Sprintf("%d %d", start, end)] {
			missing = append(missing, rng{start, end})
		}
	}
	slices.SortFunc(missing, func(a, b rng) int { return cmp.Compare(a.end, b.end) })
	var add []byte
	for _, m := range missing {
		add = fmt.Appendf(add, "%d %d\n", m.start, m.end)
	}
	if len(add) == 0 {
		return nil
	}
	return appendFile(l.Store, "subtrees", add)
}

// SubtreePath is where a log keeps the signed note for subtree [start, end).
func SubtreePath(start, end int64) string { return fmt.Sprintf("subtree/%d-%d", start, end) }

// tilePath is the c2sp.org/tlog-tiles path of a tile, or of its entry bundle.
func tilePath(t tlog.Tile, entries bool) string {
	n := strconv.FormatInt(t.N, 10)
	for len(n)%3 != 0 {
		n = "0" + n
	}
	var parts []string
	for i := 0; i < len(n); i += 3 {
		parts = append(parts, n[i:i+3])
	}
	for i := range len(parts) - 1 {
		parts[i] = "x" + parts[i]
	}
	level := strconv.Itoa(t.L)
	if entries {
		level = "entries"
	}
	p := "tile/" + level + "/" + strings.Join(parts, "/")
	if t.W < 1<<t.H {
		p += ".p/" + strconv.Itoa(t.W)
	}
	return p
}

// overlay reads stored hashes from base, then from the hashes added since.
type overlay struct {
	base  tlog.HashReader
	first int64
	added []tlog.Hash
}

func (o *overlay) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	var old []int64
	for _, i := range idx {
		if i < o.first {
			old = append(old, i)
		}
	}
	var got []tlog.Hash
	if len(old) > 0 {
		var err error
		if got, err = o.base.ReadHashes(old); err != nil {
			return nil, err
		}
		if len(got) != len(old) {
			return nil, errors.New("pqqr: short hash read")
		}
	}
	for k, i := range idx {
		switch {
		case i < o.first:
			out[k], got = got[0], got[1:]
		case i-o.first < int64(len(o.added)):
			out[k] = o.added[i-o.first]
		default:
			return nil, fmt.Errorf("pqqr: no stored hash %d", i)
		}
	}
	return out, nil
}

// StoreTiles reads a log's tiles from its store, for tlog.TileHashReader.
func StoreTiles(st Store) tlog.TileReader { return storeTiles{st} }

// storeTiles reads tiles from a log's store.
type storeTiles struct{ st Store }

func (d storeTiles) Height() int { return tileHeight }

func (d storeTiles) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(tiles))
	for i, t := range tiles {
		b, err := d.st.ReadFile(tilePath(t, false))
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

func (d storeTiles) SaveTiles([]tlog.Tile, [][]byte) {}

func appendFile(st Store, name string, data []byte) error {
	old, err := st.ReadFile(name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return st.WriteFile(name, append(old, data...))
}
