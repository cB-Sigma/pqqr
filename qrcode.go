package pqqr

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/bits"
	"strings"

	"rsc.io/qr/coding"
)

// A QR is a QR code: a square of modules, true for dark.
type QR struct {
	Size    int
	Version int
	dark    []bool
}

// Dark reports whether the module at (x, y) is dark.
func (q *QR) Dark(x, y int) bool { return q.dark[y*q.Size+x] }

// EncodeQR makes the QR code for a code's text (or URL), in alphanumeric mode at error
// correction level M (15% of it can be lost), in the smallest version that
// holds it and with the mask that scores best under ISO/IEC 18004's penalty
// rules, as scanners expect.
func EncodeQR(text string) (*QR, error) {
	// Alphanumeric mode for a code's text; byte mode for its URL form.
	var enc coding.Encoding = coding.Alpha(text)
	if enc.Check() != nil {
		enc = coding.String(text)
	}
	const level = coding.M
	v := coding.Version(coding.MinVersion)
	for ; enc.Bits(v) > v.DataBytes(level)*8; v++ {
		if v == coding.MaxVersion {
			return nil, errors.New("pqqr: too long for a QR code")
		}
	}
	var best *QR
	bestScore := -1
	for mask := coding.Mask(0); mask < 8; mask++ {
		p, err := coding.NewPlan(v, level, mask)
		if err != nil {
			return nil, err
		}
		c, err := p.Encode(enc)
		if err != nil {
			return nil, err
		}
		q := &QR{Size: c.Size, Version: int(v), dark: make([]bool, c.Size*c.Size)}
		for y := range c.Size {
			for x := range c.Size {
				q.dark[y*c.Size+x] = c.Bitmap[y*c.Stride+x/8]&(1<<uint(7-x&7)) != 0
			}
		}
		if s := q.penalty(); bestScore < 0 || s < bestScore {
			best, bestScore = q, s
		}
	}
	return best, nil
}

// penalty scores a symbol by ISO/IEC 18004 section 7.8.3: lower is easier to
// scan.
func (q *QR) penalty() int {
	n := q.Size
	at := func(x, y int, vertical bool) bool {
		if vertical {
			return q.Dark(y, x)
		}
		return q.Dark(x, y)
	}
	score := 0
	for _, vertical := range []bool{false, true} {
		for y := range n {
			run := 1
			for x := 1; x <= n; x++ {
				if x < n && at(x, y, vertical) == at(x-1, y, vertical) {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5 // N1
				}
				run = 1
			}
			for x := 0; x+7 <= n; x++ { // N3: 1:1:3:1:1 with four light modules beside
				if !(at(x, y, vertical) && !at(x+1, y, vertical) && at(x+2, y, vertical) && at(x+3, y, vertical) &&
					at(x+4, y, vertical) && !at(x+5, y, vertical) && at(x+6, y, vertical)) {
					continue
				}
				light := func(from, to int) bool {
					for i := from; i < to; i++ {
						if i >= 0 && i < n && at(i, y, vertical) {
							return false
						}
					}
					return true
				}
				if light(x-4, x) {
					score += 40
				}
				if light(x+7, x+11) {
					score += 40
				}
			}
		}
	}
	dark := 0
	for y := range n {
		for x := range n {
			if q.Dark(x, y) {
				dark++
			}
			if x+1 < n && y+1 < n {
				d := q.Dark(x, y)
				if d == q.Dark(x+1, y) && d == q.Dark(x, y+1) && d == q.Dark(x+1, y+1) {
					score += 3 // N2
				}
			}
		}
	}
	pct := dark * 100 / (n * n)
	dev := pct - 50
	if dev < 0 {
		dev = -dev
	}
	return score + dev/5*10 // N4
}

const quiet = 4 // the light border scanners need, in modules

// PNG renders the code, scale pixels a module, with its quiet zone.
func (q *QR) PNG(scale int) []byte {
	d := (q.Size + 2*quiet) * scale
	img := image.NewGray(image.Rect(0, 0, d, d))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	for y := range q.Size {
		for x := range q.Size {
			if !q.Dark(x, y) {
				continue
			}
			for dy := range scale {
				for dx := range scale {
					img.SetGray((x+quiet)*scale+dx, (y+quiet)*scale+dy, color.Gray{})
				}
			}
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

// SVG renders the code as an SVG image that scales to any size.
func (q *QR) SVG() []byte {
	var b bytes.Buffer
	d := q.Size + 2*quiet
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, d, d)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, d, d)
	for y := range q.Size {
		for x := 0; x < q.Size; x++ {
			if !q.Dark(x, y) {
				continue
			}
			run := 1
			for x+run < q.Size && q.Dark(x+run, y) {
				run++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x+quiet, y+quiet, run, run)
			x += run - 1
		}
	}
	b.WriteString(`"/></svg>` + "\n")
	return b.Bytes()
}

// Text renders the code for a terminal, two modules a character cell.
func (q *QR) Text() string {
	var b bytes.Buffer
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < q.Size && y < q.Size && q.Dark(x, y)
	}
	d := q.Size + 2*quiet
	for y := 0; y < d; y += 2 {
		for x := range d {
			top, bottom := dark(x, y), dark(x, y+1)
			switch {
			case top && bottom:
				b.WriteString(" ")
			case top:
				b.WriteString("▄")
			case bottom:
				b.WriteString("▀")
			default:
				b.WriteString("█")
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// CheckFits reports whether a code for payload, issued under origin into a
// log that will be size records long, is sure to fit in a QR code: as text,
// or as a link to linkBase if that is not empty. It assumes the longest proof
// and numbers such a log can need.
func CheckFits(origin string, size int64, payload []byte, linkBase string) error {
	if len(payload) > MaxPayload {
		return fmt.Errorf("pqqr: payload of %d bytes is over the limit of %d", len(payload), MaxPayload)
	}
	n := 1 + 1 + len(origin) + 3*binary.MaxVarintLen64 + 16 + binary.MaxVarintLen64 + len(payload) +
		bits.Len64(uint64(size))*32
	worst := make([]byte, n)
	text := Prefix + base45Encode(worst)
	if linkBase != "" {
		text = strings.TrimSuffix(linkBase, "#") + URLMarker + base64.RawURLEncoding.EncodeToString(worst)
	}
	if _, err := EncodeQR(text); err != nil {
		return fmt.Errorf("pqqr: its code could be too long for a QR code (%d bytes): shorten the payload", n)
	}
	return nil
}
