package pqqr

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestQRScans decodes pqqr's QR codes with zxing-cpp, when PQQR_ZXING names
// a Python that has it (pip install zxing-cpp pillow).
func TestQRScans(t *testing.T) {
	dir := t.TempDir()
	l, err := CreateLog(dir, newSigner(t, "tickets.example.com/2026"))
	if err != nil {
		t.Fatal(err)
	}
	var texts, files []string
	for _, n := range []int{1, 2, 17, 1000} {
		codes := issue(t, l, make([]string, n)...)
		for _, c := range []*Code{codes[0], codes[n-1]} {
			c.Payload = []byte(strings.Repeat("Seat 14C, Hall 2. ", n%7+1))
			text := c.String()
			q, err := EncodeQR(text)
			if err != nil {
				t.Fatal(err)
			}
			for _, scale := range []int{2, 4} {
				f := filepath.Join(dir, filepath.Base(t.Name())+"-"+string(rune('a'+len(files)))+".png")
				os.WriteFile(f, q.PNG(scale), 0o644)
				texts, files = append(texts, text), append(files, f)
			}
			link := c.URL("https://cb-sigma.github.io/pqqr/")
			if d, err := ParseText(link); err != nil || d.String() != text {
				t.Fatalf("URL form does not round-trip: %v", err)
			}
			lq, err := EncodeQR(link)
			if err != nil {
				t.Fatal(err)
			}
			f := filepath.Join(dir, filepath.Base(t.Name())+"-"+string(rune('a'+len(files)))+".png")
			os.WriteFile(f, lq.PNG(3), 0o644)
			texts, files = append(texts, link), append(files, f)
			t.Logf("%d characters: version %d, %d×%d modules", len(text), q.Version, q.Size, q.Size)
		}
	}
	py := os.Getenv("PQQR_ZXING")
	if py == "" {
		t.Skip("set PQQR_ZXING to a python3 with zxing-cpp to check the codes scan")
	}
	out, err := exec.Command(py, append([]string{"interop/zxing/decode.py"}, files...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != len(texts) {
		t.Fatalf("decoded %d codes, want %d", len(got), len(texts))
	}
	for i := range got {
		if got[i] != texts[i] {
			t.Errorf("%s decodes as\n%s\nwant\n%s", files[i], got[i], texts[i])
		}
	}
}
