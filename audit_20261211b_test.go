package filesystem_zfs

import (
	"strings"
	"testing"
)

func TestCutToSASize(t *testing.T) {
	data := []byte("abc")
	for _, size := range []uint64{4, 1 << 63, 1<<64 - 1} {
		if _, err := cutToSASize(data, size); err == nil || !strings.Contains(err.Error(), "SA size") {
			t.Fatalf("size %d: err = %v, want SA size error", size, err)
		}
	}
	for size, want := range map[uint64]string{0: "", 3: "abc", 2: "ab"} {
		got, err := cutToSASize(data, size)
		if err != nil || string(got) != want {
			t.Fatalf("size %d: %q, %v; want %q", size, got, err, want)
		}
	}
}

// The refusal must be the bounds error itself, not a later panic.
func TestLz4DecompressOversizedIsBoundsError(t *testing.T) {
	for _, hdr := range [][]byte{{0xFF, 0xFF, 0xFF, 0xFF}, {0x80, 0, 0, 0}, {0, 0, 0, 5}} {
		src := append(append([]byte{}, hdr...), 1, 2, 3, 4)
		if _, err := lz4Decompress(src, 4096); err == nil || !strings.Contains(err.Error(), "exceeds buffer") {
			t.Fatalf("header %v: err = %v, want the bounds error", hdr, err)
		}
	}
}

func TestNVPairStringOversizedIsBoundsError(t *testing.T) {
	for _, hdr := range [][]byte{{0xFF, 0xFF, 0xFF, 0xFF}, {0x80, 0, 0, 0}, {0, 0, 0, 5}} {
		p := &parsedNVPair{name: "x", typ: nvDataTypeString, data: append(append([]byte{}, hdr...), 'a', 'b', 'c', 'd')}
		if _, err := p.stringValue(); err == nil || !strings.Contains(err.Error(), "exceeds data") {
			t.Fatalf("header %v: err = %v, want the bounds error", hdr, err)
		}
	}
}
