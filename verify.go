package pqqr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// A Policy says whose signatures a subtree needs before pqqr believes it:
// the issuer's own, under the log's origin, and Quorum of Witnesses.
type Policy struct {
	Issuer    *Verifier
	Witnesses []*Verifier
	Quorum    int
	// URL is where the log is served (its checkpoint at URL/checkpoint), to
	// fetch subtrees a code needs that are not cached. Empty: offline.
	URL string
}

// Origin is the log the policy is for: the issuer key's name.
func (p *Policy) Origin() string { return p.Issuer.Name() }

// CheckSubtree verifies a signed subtree note against the policy.
func (p *Policy) CheckSubtree(signed []byte) (Subtree, error) {
	vs := append([]note.Verifier{p.Issuer}, toNote(p.Witnesses)...)
	n, err := note.Open(signed, note.VerifierList(vs...))
	if err != nil {
		return Subtree{}, fmt.Errorf("pqqr: subtree: %w", err)
	}
	s, err := parseSubtreeText([]byte(n.Text))
	if err != nil {
		return Subtree{}, err
	}
	if s.Origin != p.Origin() {
		return Subtree{}, fmt.Errorf("pqqr: subtree of %s, not %s", s.Origin, p.Origin())
	}
	issuer, witnesses := false, map[string]bool{}
	for _, sig := range n.Sigs {
		if sig.Name == p.Issuer.Name() && sig.Hash == p.Issuer.KeyHash() {
			issuer = true
		}
		for _, w := range p.Witnesses {
			if sig.Name == w.Name() && sig.Hash == w.KeyHash() {
				witnesses[string(w.key.Bytes())] = true
			}
		}
	}
	if !issuer {
		return Subtree{}, errors.New("pqqr: subtree is not signed by its issuer")
	}
	if len(witnesses) < p.Quorum {
		return Subtree{}, fmt.Errorf("pqqr: subtree has %d of the %d witness cosignatures required", len(witnesses), p.Quorum)
	}
	return s, nil
}

func toNote(vs []*Verifier) []note.Verifier {
	out := make([]note.Verifier, len(vs))
	for i, v := range vs {
		out[i] = v
	}
	return out
}

// A Client verifies codes.
type Client struct {
	// Policies, one per issuer the client trusts.
	Policies []*Policy
	// Cache is a directory of subtree notes, from Sync or earlier fetches.
	// They are verified each time they are read. Empty: no cache.
	Cache string
	// HTTPClient fetches from logs. Nil: a client that follows no
	// redirects and gives up after 30 seconds.
	HTTPClient *http.Client
}

// ErrNotVerified wraps every reason a code fails to verify, as opposed to
// failing to fetch what is needed to check it.
var ErrNotVerified = errors.New("not verified")

type notVerified struct{ error }

func (e notVerified) Unwrap() []error { return []error{e.error, ErrNotVerified} }

// Verify checks a code's text and returns the code, whose payload the
// issuer vouches for.
func (c *Client) Verify(ctx context.Context, text string) (*Code, error) {
	code, err := ParseText(text)
	if err != nil {
		return nil, notVerified{err}
	}
	p := c.policy(code.Origin)
	if p == nil {
		return nil, notVerified{fmt.Errorf("pqqr: issued by %s, which is not trusted", code.Origin)}
	}
	// The cached subtree first; if the code does not match it, the log's
	// current one, in case the cache holds a stale copy.
	if s, ok := c.cached(p, code.Start, code.End); ok && checkProof(code, s) == nil {
		return code, nil
	}
	s, err := c.fetchSubtree(ctx, p, code.Start, code.End)
	if err != nil {
		return nil, err
	}
	if err := checkProof(code, s); err != nil {
		return nil, err
	}
	return code, nil
}

// VerifyCode checks a parsed code against a policy and the signed subtree
// note it needs (SubtreePath(code.Start, code.End) in the issuer's log), for
// verifiers that fetch and keep subtrees themselves.
func VerifyCode(code *Code, p *Policy, subtreeNote []byte) error {
	if code.Origin != p.Origin() {
		return notVerified{fmt.Errorf("pqqr: issued by %s, not %s", code.Origin, p.Origin())}
	}
	s, err := p.CheckSubtree(subtreeNote)
	if err != nil {
		return notVerified{err}
	}
	if s.Start != code.Start || s.End != code.End {
		return notVerified{errors.New("pqqr: the subtree note is not the code's subtree")}
	}
	return checkProof(code, s)
}

func checkProof(code *Code, s Subtree) error {
	root, err := RecordRoot(code.Proof, code.Start, code.End, code.Index, code.RecordHash())
	if err != nil || root != s.Hash {
		return notVerified{errors.New("pqqr: the code is not in its issuer's log (altered, or forged)")}
	}
	return nil
}

func (c *Client) cachePath(p *Policy, start, end int64) string {
	if c.Cache == "" {
		return ""
	}
	return filepath.Join(c.Cache, cacheDir(p.Origin()), filepath.FromSlash(SubtreePath(start, end)))
}

// cached returns the cached subtree [start, end), verified again.
func (c *Client) cached(p *Policy, start, end int64) (Subtree, bool) {
	path := c.cachePath(p, start, end)
	if path == "" {
		return Subtree{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Subtree{}, false
	}
	s, err := p.CheckSubtree(b)
	return s, err == nil && s.Start == start && s.End == end
}

// fetchSubtree fetches and verifies the subtree [start, end), and caches it.
func (c *Client) fetchSubtree(ctx context.Context, p *Policy, start, end int64) (Subtree, error) {
	if p.URL == "" {
		return Subtree{}, fmt.Errorf("pqqr: subtree %d-%d of %s is not in the cache, and no log URL to fetch it from", start, end, p.Origin())
	}
	b, s, err := c.fetchSubtreeNote(ctx, p, start, end)
	if err != nil {
		return Subtree{}, err
	}
	if path := c.cachePath(p, start, end); path != "" {
		writeFile(path, b) // best effort
	}
	return s, nil
}

func (c *Client) fetchSubtreeNote(ctx context.Context, p *Policy, start, end int64) ([]byte, Subtree, error) {
	b, err := c.fetch(ctx, p.URL, SubtreePath(start, end))
	if err != nil {
		return nil, Subtree{}, err
	}
	s, err := p.CheckSubtree(b)
	if err != nil {
		return nil, Subtree{}, notVerified{err}
	}
	if s.Start != start || s.End != end {
		return nil, Subtree{}, notVerified{errors.New("pqqr: the log served the wrong subtree")}
	}
	return b, s, nil
}

// Sync fetches every subtree in the log's latest checkpoint that is not
// already cached, so codes can then be verified offline. Each is checked
// against the log's tiles before it is cached. It returns how many it added.
func (c *Client) Sync(ctx context.Context, p *Policy) (int, error) {
	if c.Cache == "" || p.URL == "" {
		return 0, errors.New("pqqr: sync needs a cache directory and the log's URL")
	}
	cp, _, err := c.Checkpoint(ctx, p)
	if err != nil {
		return 0, err
	}
	ranges, err := c.listing(ctx, p, cp)
	if err != nil {
		return 0, err
	}
	r := c.tileReader(ctx, p, cp)
	added := 0
	for _, rg := range ranges {
		path := c.cachePath(p, rg[0], rg[1])
		if s, ok := c.cached(p, rg[0], rg[1]); ok {
			if h, err := SubtreeHash(rg[0], rg[1], r); err == nil && h == s.Hash {
				continue
			}
		}
		b, s, err := c.fetchSubtreeNote(ctx, p, rg[0], rg[1])
		if err != nil {
			return added, err
		}
		h, err := SubtreeHash(rg[0], rg[1], r)
		if err != nil {
			return added, err
		}
		if h != s.Hash {
			return added, notVerified{fmt.Errorf("pqqr: the issuer signed subtree %d-%d with a hash its log does not have", rg[0], rg[1])}
		}
		if err := writeFile(path, b); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

// listing fetches the log's list of subtrees, all of which must be in cp.
func (c *Client) listing(ctx context.Context, p *Policy, cp Checkpoint) ([][2]int64, error) {
	list, err := c.fetch(ctx, p.URL, "subtrees")
	if err != nil {
		return nil, err
	}
	var out [][2]int64
	seen := map[[2]int64]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(list), "\n"), "\n") {
		if line == "" {
			continue
		}
		a, b, _ := strings.Cut(line, " ")
		start, err1 := parseDecimal(a)
		end, err2 := parseDecimal(b)
		if err1 != nil || err2 != nil || !ValidSubtree(start, end) {
			return nil, notVerified{fmt.Errorf("pqqr: malformed subtree list line %q", line)}
		}
		if end > cp.Size {
			// Not in this checkpoint yet: an issue that is still running,
			// or one that crashed and will be repaired by the next. Such a
			// subtree is checked once a checkpoint covers it.
			continue
		}
		if !seen[[2]int64{start, end}] {
			seen[[2]int64{start, end}] = true
			out = append(out, [2]int64{start, end})
		}
	}
	return out, nil
}

// cacheDir is a file name for an origin: never "." or "..".
func cacheDir(origin string) string { return "o-" + url.PathEscape(origin) }

func (c *Client) fetch(ctx context.Context, base, rel string) ([]byte, error) {
	u := strings.TrimSuffix(base, "/") + "/" + rel
	if !strings.Contains(base, "://") { // a local directory
		if st, err := os.Stat(base); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("pqqr: %s is neither a URL nor a directory", base)
		}
		b, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(rel)))
		if errors.Is(err, os.ErrNotExist) && strings.HasPrefix(rel, "subtree/") {
			return nil, notVerified{fmt.Errorf("pqqr: the log has no subtree %s: it did not issue this code", strings.TrimPrefix(rel, "subtree/"))}
		}
		return b, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && strings.HasPrefix(rel, "subtree/") {
		// The log is there and does not have the code's batch.
		return nil, notVerified{fmt.Errorf("pqqr: the log has no subtree %s: it did not issue this code", strings.TrimPrefix(rel, "subtree/"))}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pqqr: %s: %s", u, resp.Status)
	}
	const max = 1 << 24
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err == nil && len(b) > max {
		err = fmt.Errorf("pqqr: %s: over %d bytes", u, max)
	}
	return b, err
}
