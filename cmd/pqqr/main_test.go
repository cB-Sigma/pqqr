package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "pqqr")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	run := func(want int, stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = append(os.Environ(), "PQQR_VKEY=")
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Fatalf("pqqr %s: exit %d, want %d\n%s", strings.Join(args, " "), got, want, out)
		}
		return string(out)
	}
	vkey := strings.TrimSpace(lastLine(run(0, "", "init", "-origin", "tickets.example.com/2026")))
	run(1, "", "init", "-origin", "tickets.example.com/2026") // the key exists

	srv := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(dir, "log"))))
	defer srv.Close()

	out := run(0, "", "issue", "-out", "qr", "Admit one: Hall 2, seat 14C", "Admit one: Hall 2, seat 14D")
	codes := strings.Split(strings.TrimSpace(out), "\n")[:2]
	os.WriteFile(filepath.Join(dir, "more.txt"), []byte("a\nb\nc\n\nd\n"), 0o644)
	run(0, "", "issue", "-f", "more.txt")
	if _, err := os.Stat(filepath.Join(dir, "qr", "1.png")); err != nil {
		t.Fatal(err)
	}

	cache := filepath.Join(dir, "cache")
	out = run(0, "", "verify", "-vkey", vkey, "-log", srv.URL, "-cache", cache, codes[1])
	if !strings.Contains(out, "VERIFIED") || !strings.Contains(out, "seat 14D") {
		t.Fatalf("verify:\n%s", out)
	}
	run(0, codes[0]+"\n", "verify", "-vkey", vkey, "-log", srv.URL, "-cache", cache, "-")
	// Offline: from the cache, or a sync.
	run(0, "", "verify", "-vkey", vkey, "-log", "http://127.0.0.1:1", "-cache", cache, codes[0])
	cache2 := filepath.Join(dir, "cache2")
	run(0, "", "sync", "-vkey", vkey, "-log", srv.URL, "-cache", cache2)
	run(0, "", "verify", "-vkey", vkey, "-log", "http://127.0.0.1:1", "-cache", cache2, codes[1])

	// A forged code: another issuer with the same name.
	other := t.TempDir()
	cmd := exec.Command(bin, "init", "-origin", "tickets.example.com/2026")
	cmd.Dir = other
	cmd.Run()
	cmd = exec.Command(bin, "issue", "Admit one: Hall 2, seat 14C")
	cmd.Dir = other
	forged, _ := cmd.Output()
	if out := run(3, "", "verify", "-vkey", vkey, "-log", srv.URL, "-cache", t.TempDir(), strings.TrimSpace(string(forged))); !strings.Contains(out, "NOT VERIFIED") {
		t.Fatalf("forged:\n%s", out)
	}
	run(3, "", "verify", "-vkey", vkey, "-log", srv.URL, "-cache", t.TempDir(), "PQ1:garbage")
	run(2, "", "verify", "-log", srv.URL, codes[0]) // no -vkey
	run(2, "", "verify", "-nosuchflag", codes[0])

	// A payload that cannot print a line of its own, or hide in escapes.
	out = run(0, "", "issue", "x\u202eYZ\x1b[2J")
	sneaky := strings.TrimSpace(strings.Split(out, "\n")[0])
	out = run(0, "", "verify", "-vkey", vkey, "-log", srv.URL, "-cache", cache, sneaky)
	if strings.ContainsAny(out, "\u202e\x1b") || !strings.Contains(out, "│ x?YZ?[2J") {
		t.Fatalf("payload not escaped:\n%q", out)
	}
	// A payload too long for a QR code is refused before anything is logged.
	before, _ := os.ReadFile(filepath.Join(dir, "log", "checkpoint"))
	run(1, "", "issue", "-url", "https://example.com/v/", "-out", "qr", "short", strings.Repeat("x", 2048))
	if after, _ := os.ReadFile(filepath.Join(dir, "log", "checkpoint")); string(after) != string(before) {
		t.Fatal("a refused batch was logged")
	}

	run(0, "", "audit", "-vkey", vkey, "-log", srv.URL)
	proof := run(0, "", "proof", "-vkey", vkey, "-log", srv.URL, "-cache", cache, codes[0])
	if !strings.HasPrefix(proof, "c2sp.org/tlog-proof@v1\nindex 0\n") {
		t.Fatalf("proof:\n%s", proof)
	}
	run(0, "", "qr", "-o", "x.svg", codes[0])
	if out := run(0, "", "qr", codes[0]); strings.Count(out, "\n") < 20 {
		t.Fatal("no QR on the terminal")
	}

	// A witness cosigns; the issuer adds the cosignatures; a verifier that
	// requires the witness accepts the codes.
	wkey := strings.TrimSpace(run(0, "", "keygen", "-name", "witness.example", "-key", "w.key"))
	needWitness := []string{"-vkey", vkey, "-witness", wkey, "-quorum", "1", "-log", srv.URL, "-cache", t.TempDir()}
	run(3, "", append([]string{"verify"}, append(needWitness, codes[0])...)...)
	run(0, "", "cosign", "-key", "w.key", "-vkey", vkey, "-log", srv.URL, "-out", "wout")
	files, _ := filepath.Glob(filepath.Join(dir, "wout", "subtree", "*"))
	run(2, "", append([]string{"add-cosignatures"}, files...)...) // no -witness
	run(0, "", append([]string{"add-cosignatures", "-witness", wkey}, append(files, filepath.Join(dir, "wout", "checkpoint"))...)...)
	run(0, "", append([]string{"verify"}, append(needWitness, codes[0])...)...)
	run(0, "", append([]string{"audit"}, needWitness...)...)
	// More codes; the witness checks the log only grew.
	run(0, "", "issue", "e")
	run(0, "", "cosign", "-key", "w.key", "-vkey", vkey, "-log", srv.URL, "-out", "wout")
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}
