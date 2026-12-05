package pqqr

import "testing"

func TestCoverIntervalExhaustive(t *testing.T) {
	for s := int64(0); s < 300; s++ {
		for e := s + 1; e < 600; e++ {
			cv := CoverInterval(s, e)
			for _, c := range cv {
				if !ValidSubtree(c[0], c[1]) {
					t.Fatalf("%d %d: %v invalid", s, e, cv)
				}
			}
			if cv[len(cv)-1][1] != e || cv[0][0] > s || (len(cv) == 2 && cv[0][1] != cv[1][0]) {
				t.Fatalf("%d %d: %v", s, e, cv)
			}
		}
	}
	x := int64(1 << 62)
	if ValidSubtree(x, x+x) {
		t.Fatal("overflow")
	}
}
