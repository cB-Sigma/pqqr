package pqqr

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// A Store holds a log's files. Names are slash-separated paths relative to
// the log's root, such as "checkpoint" or "tile/0/000".
type Store interface {
	// ReadFile returns a file's contents, or an error that wraps
	// fs.ErrNotExist if there is no such file.
	ReadFile(name string) ([]byte, error)
	// WriteFile replaces a file, atomically: a reader sees the old
	// contents or the new, never part of either.
	WriteFile(name string, data []byte) error
	Remove(name string) error
	// List returns the names of the files directly in a directory, or none
	// if there is no such directory.
	List(dir string) ([]string, error)
	// Lock keeps two issuers from appending to one log at once.
	Lock() (unlock func(), err error)
}

// DirStore is a log in a directory, ready to serve as static files.
type DirStore string

func (d DirStore) String() string { return string(d) }

func (d DirStore) path(name string) string { return filepath.Join(string(d), filepath.FromSlash(name)) }

func (d DirStore) ReadFile(name string) ([]byte, error) { return os.ReadFile(d.path(name)) }

func (d DirStore) Remove(name string) error { return os.Remove(d.path(name)) }

func (d DirStore) List(dir string) ([]string, error) {
	entries, err := os.ReadDir(d.path(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	return names, err
}

// WriteFile replaces a file atomically and durably.
func (d DirStore) WriteFile(name string, data []byte) error {
	p := d.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(p)); err == nil {
		dir.Sync() // make the rename durable; not supported everywhere
		dir.Close()
	}
	return nil
}

func (d DirStore) Lock() (func(), error) {
	p := d.path(".lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("pqqr: %s is locked: another issue is running, or one crashed (then remove the file)", p)
		}
		return nil, err
	}
	fmt.Fprintf(f, "%d %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	f.Close()
	return func() { os.Remove(p) }, nil
}

// A MemStore is a log in memory: for a browser, or to keep the files
// somewhere a Store cannot reach. It records which files each change wrote.
type MemStore struct {
	mu      sync.Mutex
	files   map[string][]byte
	changed map[string]bool
	locked  bool
}

// NewMemStore returns a store holding files, which it takes ownership of.
func NewMemStore(files map[string][]byte) *MemStore {
	if files == nil {
		files = map[string][]byte{}
	}
	return &MemStore{files: files, changed: map[string]bool{}}
}

func (m *MemStore) String() string { return "memory" }

func (m *MemStore) ReadFile(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[name]
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	return slices.Clone(b), nil
}

func (m *MemStore) WriteFile(name string, data []byte) error {
	if !fs.ValidPath(name) {
		return &fs.PathError{Op: "write", Path: name, Err: fs.ErrInvalid}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = slices.Clone(data)
	m.changed[name] = true
	return nil
}

func (m *MemStore) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[name]; !ok {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrNotExist}
	}
	delete(m.files, name)
	m.changed[name] = true
	return nil
}

func (m *MemStore) List(dir string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var names []string
	for name := range m.files {
		if path.Dir(name) == dir {
			names = append(names, path.Base(name))
		}
	}
	slices.Sort(names)
	return names, nil
}

func (m *MemStore) Lock() (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return nil, errors.New("pqqr: the log is locked: another issue is running")
	}
	m.locked = true
	return func() { m.mu.Lock(); m.locked = false; m.mu.Unlock() }, nil
}

// Files returns every file in the store.
func (m *MemStore) Files() map[string][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.files)
}

// Changes returns the files written or removed since the last call: a
// removed file maps to nil.
func (m *MemStore) Changes() map[string][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]byte{}
	for name := range m.changed {
		out[name] = m.files[name]
	}
	clear(m.changed)
	return out
}

// writeFile replaces the file at path atomically.
func writeFile(path string, data []byte) error {
	return DirStore(filepath.Dir(path)).WriteFile(filepath.Base(path), data)
}
