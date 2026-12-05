// Command pqqr issues and verifies post-quantum signed QR codes.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode"

	"github.com/cB-Sigma/pqqr"
)

var version = ""

const usage = `pqqr: QR codes signed with a post-quantum signature (ML-DSA-44), small
enough to scan. Codes carry a Merkle proof into a transparency log; the
signature is on the log, made once per batch.

Issue codes:
  pqqr init  -origin NAME [-key issuer.key] [-log log]
                                       make an issuer key and an empty log
  pqqr issue [-key issuer.key] [-log log] [-out DIR] PAYLOAD...
                                       issue a code for each payload (or each line
                                       of -f FILE, "-" for stdin); print their text
                                       and write DIR/INDEX.png and .svg
  pqqr vkey  [-key issuer.key]         print the key verifiers need
  pqqr keygen -name NAME -key FILE     make a key, for a witness
  pqqr cosign -key witness.key -vkey VKEY -log URL|DIR -out DIR
                                       as a witness: check every subtree against the
                                       log, and write cosignatures for the issuer
  pqqr add-cosignatures -witness VKEY [-log log] FILE...
                                       add witnesses' cosignatures to the log

Verify codes:
  pqqr verify -vkey VKEY [-log URL] [-cache DIR] [CODE | -]
                                       check a code and print its payload
  pqqr sync   -vkey VKEY -log URL -cache DIR
                                       fetch what verify needs, to verify offline
  pqqr audit  -vkey VKEY -log URL|DIR  check the issuer signed nothing outside its log
  pqqr proof  -vkey VKEY -log URL CODE print a c2sp.org/tlog-proof for the code

  pqqr qr [-o FILE.png|FILE.svg] CODE  draw a code (on the terminal, without -o)
  pqqr version

verify, sync, audit and proof take -witness VKEY (repeatable) and -quorum N
to require N witness cosignatures.

Exit status: 0 done, 1 error, 2 usage, 3 verify: the code does not hold.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	commands := map[string]func([]string) error{
		"init": cmdInit, "keygen": cmdKeygen, "issue": cmdIssue, "vkey": cmdVkey, "verify": cmdVerify, "sync": cmdSync,
		"audit": cmdAudit, "proof": cmdProof, "qr": cmdQR, "cosign": cmdCosign, "add-cosignatures": cmdAddCosignatures,
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "version", "-version", "--version":
		fmt.Println("pqqr", versionString())
		return
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
		return
	}
	f, ok := commands[cmd]
	if !ok {
		fmt.Fprintf(os.Stderr, "pqqr: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err := f(args); err != nil {
		var u usageError
		if errors.Is(err, flag.ErrHelp) || errors.As(err, &u) {
			if !errors.Is(err, flag.ErrHelp) {
				fmt.Fprintln(os.Stderr, "pqqr:", clean(err.Error()))
			}
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "pqqr:", clean(err.Error()))
		if errors.Is(err, pqqr.ErrNotVerified) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}

// usageError is a mistake in how pqqr was run (exit status 2).
type usageError struct{ error }

func usagef(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

// flags wraps a FlagSet so that its parse errors are usage errors.
type flags struct{ *flag.FlagSet }

func (f flags) Parse(args []string) error {
	if err := f.FlagSet.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	return nil
}

func newFlags(name string) flags { return flags{flag.NewFlagSet(name, flag.ContinueOnError)} }

func cmdInit(args []string) error {
	fs := newFlags("init")
	origin := fs.String("origin", "", "the log's name: a URL without its scheme, where it will be served, e.g. tickets.example.com/2026 (required)")
	keyPath := fs.String("key", "issuer.key", "issuer key file to write (never overwritten)")
	logDir := fs.String("log", "log", "directory for the log: serve it as static files at https://ORIGIN/")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *origin == "" || fs.NArg() > 0 {
		return usagef("init: give -origin")
	}
	s, err := pqqr.GenerateKeyFile(*keyPath, *origin)
	if err != nil {
		return err
	}
	if _, err := pqqr.CreateLog(*logDir, s); err != nil {
		os.Remove(*keyPath)
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s (keep it secret) and an empty log in %s/\n", *keyPath, *logDir)
	fmt.Fprintf(os.Stderr, "serve %s/ at https://%s/ and give verifiers this key:\n", *logDir, *origin)
	fmt.Println(s.Verifier())
	return nil
}

func cmdKeygen(args []string) error {
	fs := newFlags("keygen")
	name := fs.String("name", "", "the key's name, e.g. witness.example.com (required)")
	keyPath := fs.String("key", "witness.key", "key file to write (never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return usagef("keygen: give -name")
	}
	s, err := pqqr.GenerateKeyFile(*keyPath, *name)
	if err != nil {
		return err
	}
	fmt.Println(s.Verifier())
	return nil
}

func cmdVkey(args []string) error {
	fs := newFlags("vkey")
	keyPath := fs.String("key", "issuer.key", "key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := pqqr.LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	fmt.Println(s.Verifier())
	return nil
}

func cmdIssue(args []string) error {
	fs := newFlags("issue")
	keyPath := fs.String("key", "issuer.key", "issuer key file")
	logDir := fs.String("log", "log", "log directory")
	file := fs.String("f", "", `read payloads from FILE, one a line ("-": standard input)`)
	out := fs.String("out", "", "write each code's QR as DIR/INDEX.png and DIR/INDEX.svg")
	scale := fs.Int("scale", 8, "PNG pixels a module")
	link := fs.String("url", "", "make each code a link to the verifier page at this URL, which a phone's camera opens (a larger QR code)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var payloads [][]byte
	for _, a := range fs.Args() {
		payloads = append(payloads, []byte(a))
	}
	if *file != "" {
		var r io.Reader = os.Stdin
		if *file != "-" {
			f, err := os.Open(*file)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(nil, pqqr.MaxPayload+1)
		for sc.Scan() {
			if line := strings.TrimSuffix(sc.Text(), "\r"); line != "" {
				payloads = append(payloads, []byte(line))
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	if len(payloads) == 0 {
		return usagef("issue: give payloads, or -f FILE")
	}
	s, err := pqqr.LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	log := pqqr.OpenLog(*logDir, s)
	cp, _, err := log.Checkpoint()
	if err != nil {
		return err
	}
	// Check every code will fit in a QR code before anything is logged: a
	// record whose code cannot be drawn is a code lost.
	for i, p := range payloads {
		if err := pqqr.CheckFits(log.Origin, cp.Size+int64(len(payloads)), p, *link); err != nil {
			return fmt.Errorf("payload %d: %w", i+1, err)
		}
	}
	if *out != "" {
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
	}
	codes, err := log.Issue(payloads)
	if err != nil {
		return err
	}
	texts := make([]string, len(codes))
	w := bufio.NewWriter(os.Stdout)
	for i, c := range codes {
		texts[i] = c.String()
		if *link != "" {
			texts[i] = c.URL(*link)
		}
		fmt.Fprintln(w, texts[i])
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for i, c := range codes {
		if *out == "" {
			break
		}
		q, err := pqqr.EncodeQR(texts[i])
		if err != nil {
			return fmt.Errorf("code %d: %w", c.Index, err)
		}
		base := filepath.Join(*out, strconv.FormatInt(c.Index, 10))
		if err := os.WriteFile(base+".png", q.PNG(*scale), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(base+".svg", q.SVG(), 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "issued %d codes; publish the log directory %s/\n", len(codes), *logDir)
	return nil
}

// policyFlags are the flags that say whom to trust.
type policyFlags struct {
	fs        flags
	vkey      *string
	witnesses multi
	quorum    *int
	log       *string
	cache     *string
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func newPolicyFlags(name string, logRequired bool) *policyFlags {
	p := &policyFlags{fs: newFlags(name)}
	p.vkey = p.fs.String("vkey", os.Getenv("PQQR_VKEY"), "the issuer's key, as pqqr init printed it (default $PQQR_VKEY)")
	p.fs.Var(&p.witnesses, "witness", "a witness's key (repeatable)")
	p.quorum = p.fs.Int("quorum", 0, "witness cosignatures required")
	logHelp := "the log's URL, to fetch what is not cached (default https://ORIGIN/)"
	if logRequired {
		logHelp = "the log's URL or directory"
	}
	p.log = p.fs.String("log", "", logHelp)
	p.cache = p.fs.String("cache", defaultCache(), "directory of subtrees already fetched")
	return p
}

func defaultCache() string {
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "pqqr")
	}
	return ""
}

func (p *policyFlags) client() (*pqqr.Client, *pqqr.Policy, error) {
	if *p.vkey == "" {
		return nil, nil, usagef("%s: give the issuer's key with -vkey", p.fs.Name())
	}
	v, err := pqqr.ParseVerifier(*p.vkey)
	if err != nil {
		return nil, nil, err
	}
	pol := &pqqr.Policy{Issuer: v, Quorum: *p.quorum, URL: *p.log}
	for _, w := range p.witnesses {
		wv, err := pqqr.ParseVerifier(w)
		if err != nil {
			return nil, nil, fmt.Errorf("-witness: %w", err)
		}
		pol.Witnesses = append(pol.Witnesses, wv)
	}
	if pol.Quorum < 0 || pol.Quorum > len(pol.Witnesses) {
		return nil, nil, usagef("-quorum must be between 0 and the number of -witness keys")
	}
	return &pqqr.Client{Policies: []*pqqr.Policy{pol}, Cache: *p.cache}, pol, nil
}

func readCode(fs flags) (string, error) {
	switch {
	case fs.NArg() == 1 && fs.Arg(0) != "-":
		return fs.Arg(0), nil
	case fs.NArg() == 0 || fs.Arg(0) == "-":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
		return strings.TrimSpace(string(b)), err
	}
	return "", usagef("%s: give one code", fs.Name())
}

func cmdVerify(args []string) error {
	p := newPolicyFlags("verify", false)
	raw := p.fs.Bool("raw", false, "print the payload exactly, with nothing added or escaped")
	if err := p.fs.Parse(args); err != nil {
		return err
	}
	text, err := readCode(p.fs)
	if err != nil {
		return err
	}
	c, pol, err := p.client()
	if err != nil {
		return err
	}
	if pol.URL == "" {
		pol.URL = "https://" + pol.Origin()
	}
	code, err := c.Verify(context.Background(), text)
	if err != nil {
		return fmt.Errorf("NOT VERIFIED: %w", err)
	}
	if *raw {
		fmt.Fprintf(os.Stderr, "VERIFIED: issued by %s, record %d\n", code.Origin, code.Index)
		os.Stdout.Write(code.Payload)
		return nil
	}
	// Each payload line is marked, so a payload cannot print a line that
	// looks like pqqr's own.
	fmt.Printf("VERIFIED: issued by %s, record %d\n", code.Origin, code.Index)
	for _, line := range strings.Split(clean(string(code.Payload)), "\n") {
		fmt.Println("│ " + line)
	}
	return nil
}

func cmdSync(args []string) error {
	p := newPolicyFlags("sync", true)
	if err := p.fs.Parse(args); err != nil {
		return err
	}
	c, pol, err := p.client()
	if err != nil {
		return err
	}
	if pol.URL == "" {
		pol.URL = "https://" + pol.Origin()
	}
	n, err := c.Sync(context.Background(), pol)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "fetched %d new subtrees of %s into %s\n", n, pol.Origin(), c.Cache)
	return nil
}

func cmdAudit(args []string) error {
	p := newPolicyFlags("audit", true)
	if err := p.fs.Parse(args); err != nil {
		return err
	}
	c, pol, err := p.client()
	if err != nil {
		return err
	}
	if pol.URL == "" {
		pol.URL = "https://" + pol.Origin()
	}
	n, err := c.Audit(context.Background(), pol)
	if err != nil {
		return fmt.Errorf("AUDIT FAILED: %w", err)
	}
	fmt.Fprintf(os.Stderr, "OK: all %d subtrees %s signed are in its log\n", n, pol.Origin())
	return nil
}

func cmdProof(args []string) error {
	p := newPolicyFlags("proof", false)
	if err := p.fs.Parse(args); err != nil {
		return err
	}
	text, err := readCode(p.fs)
	if err != nil {
		return err
	}
	c, pol, err := p.client()
	if err != nil {
		return err
	}
	if pol.URL == "" {
		pol.URL = "https://" + pol.Origin()
	}
	ctx := context.Background()
	code, err := c.Verify(ctx, text)
	if err != nil {
		return fmt.Errorf("NOT VERIFIED: %w", err)
	}
	proof, err := c.TlogProof(ctx, code)
	if err != nil {
		return err
	}
	os.Stdout.Write(proof)
	return nil
}

func cmdQR(args []string) error {
	fs := newFlags("qr")
	out := fs.String("o", "", "write FILE.png or FILE.svg instead of drawing on the terminal")
	scale := fs.Int("scale", 8, "PNG pixels a module")
	if err := fs.Parse(args); err != nil {
		return err
	}
	text, err := readCode(fs)
	if err != nil {
		return err
	}
	if _, err := pqqr.ParseText(text); err != nil {
		return err
	}
	q, err := pqqr.EncodeQR(text)
	if err != nil {
		return err
	}
	switch {
	case *out == "":
		fmt.Print(q.Text())
		return nil
	case strings.HasSuffix(*out, ".svg"):
		return os.WriteFile(*out, q.SVG(), 0o644)
	case strings.HasSuffix(*out, ".png"):
		return os.WriteFile(*out, q.PNG(*scale), 0o644)
	}
	return usagef("qr: -o must end in .png or .svg")
}

func cmdCosign(args []string) error {
	p := newPolicyFlags("cosign", true)
	keyPath := p.fs.String("key", "witness.key", "the witness's key file (make one with pqqr keygen)")
	out := p.fs.String("out", "", "directory to write cosignatures to (required)")
	if err := p.fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return usagef("cosign: give -out")
	}
	w, err := pqqr.LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	c, pol, err := p.client()
	if err != nil {
		return err
	}
	if pol.URL == "" {
		pol.URL = "https://" + pol.Origin()
	}
	n, err := c.Cosign(context.Background(), pol, w, *out)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "checked every subtree against the log; wrote %d cosignatures to %s/\n", n, *out)
	return nil
}

func cmdAddCosignatures(args []string) error {
	fs := newFlags("add-cosignatures")
	keyPath := fs.String("key", "issuer.key", "issuer key file")
	logDir := fs.String("log", "log", "log directory")
	var wkeys multi
	fs.Var(&wkeys, "witness", "a witness's key: only its signatures are added (repeatable, required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(wkeys) == 0 || fs.NArg() == 0 {
		return usagef("add-cosignatures: give -witness and the witnesses' files")
	}
	var witnesses []*pqqr.Verifier
	for _, k := range wkeys {
		v, err := pqqr.ParseVerifier(k)
		if err != nil {
			return fmt.Errorf("-witness: %w", err)
		}
		witnesses = append(witnesses, v)
	}
	s, err := pqqr.LoadKeyFile(*keyPath)
	if err != nil {
		return err
	}
	n, err := pqqr.OpenLog(*logDir, s).AddCosignatures(witnesses, fs.Args())
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "added %d cosignatures\n", n)
	return nil
}

// clean makes text safe to print: control characters (terminal escapes)
// become "?".
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		// Control characters (terminal escapes) and format characters
		// (right-to-left overrides, zero-width marks) would let text pose
		// as something else.
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
