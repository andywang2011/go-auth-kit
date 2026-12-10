package refresh

import "testing"

// ADV-003: n configured bytes give 2n hex characters.
func TestNewRawKeepsConfiguredEntropy(t *testing.T) {
	for _, n := range []int{16, 32, 64} {
		raw, _, err := newRaw(n)
		if err != nil || len(raw) != 2*n {
			t.Fatalf("newRaw(%d): len=%d err=%v", n, len(raw), err)
		}
	}
}
