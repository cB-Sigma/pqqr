// Package e2e drives the verifier page in a real browser (Chromium, through
// Playwright): set PQQR_E2E=1, with node and Playwright installed. It builds
// the page with web/build.sh first.
package e2e

import (
	"crypto/mldsa"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cB-Sigma/pqqr"
)

func TestVerifierPage(t *testing.T) {
	if os.Getenv("PQQR_E2E") == "" {
		t.Skip("set PQQR_E2E=1 to drive the verifier page in Chromium")
	}
	dist := t.TempDir()
	if out, err := exec.Command("../build.sh", dist).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	// An issuer, its log served with CORS, and three codes.
	logDir := t.TempDir()
	key, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	s, _ := pqqr.NewSigner("tickets.example.com/2026", key)
	l, err := pqqr.CreateLog(logDir, s)
	if err != nil {
		t.Fatal(err)
	}
	codes, err := l.Issue([][]byte{[]byte("Admit one. Hall 2, row C, seat 14"), []byte("Admit one. Hall 2, row C, seat 15"), []byte("<img src=x onerror=alert(1)>")})
	if err != nil {
		t.Fatal(err)
	}
	logSrv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		http.FileServer(http.Dir(logDir)).ServeHTTP(w, r)
	}))
	issuers, _ := json.Marshal([]map[string]any{{"vkey": s.Verifier().String(), "url": logSrv}})
	os.WriteFile(filepath.Join(dist, "issuers.json"), issuers, 0o644)
	page := serve(t, http.FileServer(http.Dir(dist)))

	// The QR of a code, as a photo to read.
	q, _ := pqqr.EncodeQR(codes[1].String())
	photo := filepath.Join(t.TempDir(), "code.png")
	os.WriteFile(photo, q.PNG(6), 0o644)

	// A code from another issuer with the same name, and one altered.
	k2, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	s2, _ := pqqr.NewSigner("tickets.example.com/2026", k2)
	l2, _ := pqqr.CreateLog(t.TempDir(), s2)
	forged, _ := l2.Issue([][]byte{[]byte("Admit one. Hall 2, row C, seat 14")})
	altered := *codes[0]
	altered.Payload = []byte("Admit one. Hall 2, row A, seat 1")
	k3, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	s3, _ := pqqr.NewSigner("other.example", k3)
	l3, _ := pqqr.CreateLog(t.TempDir(), s3)
	unknown, _ := l3.Issue([][]byte{[]byte("x")})

	cases := map[string]string{
		"page":     page + "/",
		"code":     codes[0].String(),
		"link":     codes[2].URL(page + "/"),
		"photo":    photo,
		"forged":   forged[0].String(),
		"altered":  altered.String(),
		"unknown":  unknown[0].String(),
		"logURL":   logSrv,
		"offline1": codes[1].String(),
	}
	in, _ := json.Marshal(cases)
	cmd := exec.Command("node", "e2e.cjs")
	cmd.Stdin = strings.NewReader(string(in))
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
}

func serve(t *testing.T, h http.Handler) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "http://" + ln.Addr().String()
}
