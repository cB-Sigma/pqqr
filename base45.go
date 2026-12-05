package pqqr

import "errors"

// Base45 (RFC 9285) uses exactly the 45 characters of a QR code's
// alphanumeric mode, so a code's text packs into the QR almost as densely as
// raw bytes would, and stays text every scanner returns unchanged.
const base45Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

func base45Encode(b []byte) string {
	out := make([]byte, 0, (len(b)+1)/2*3)
	for i := 0; i+1 < len(b); i += 2 {
		n := int(b[i])<<8 | int(b[i+1])
		out = append(out, base45Alphabet[n%45], base45Alphabet[n/45%45], base45Alphabet[n/2025])
	}
	if len(b)%2 == 1 {
		n := int(b[len(b)-1])
		out = append(out, base45Alphabet[n%45], base45Alphabet[n/45])
	}
	return string(out)
}

var base45Values = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := range len(base45Alphabet) {
		t[base45Alphabet[i]] = int8(i)
	}
	return
}()

func base45Decode(s string) ([]byte, error) {
	bad := errors.New("pqqr: not base45")
	if len(s)%3 == 1 {
		return nil, bad
	}
	out := make([]byte, 0, len(s)/3*2+1)
	for i := 0; i < len(s); i += 3 {
		k := min(3, len(s)-i)
		n := 0
		for j := k - 1; j >= 0; j-- {
			v := base45Values[s[i+j]]
			if v < 0 {
				return nil, bad
			}
			n = n*45 + int(v)
		}
		switch {
		case k == 3 && n <= 0xffff:
			out = append(out, byte(n>>8), byte(n))
		case k == 2 && n <= 0xff:
			out = append(out, byte(n))
		default:
			return nil, bad
		}
	}
	return out, nil
}
