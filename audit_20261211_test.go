package filesystem_zfs

import (
	"bytes"
	"strings"
	"testing"
)

// Regression tests for the 2026-12-11 audit (M5, M6, uberblock write error).

func TestTrimToSASizeHostile(t *testing.T) {
	data := []byte("target")
	for _, size := range []uint64{1 << 63, 1<<64 - 1, 1 << 40, uint64(len(data)) + 1} {
		if got := trimToSASize(data, size); !bytes.Equal(got, data) {
			t.Fatalf("size %d: got %q, want data unchanged", size, got)
		}
	}
	if got := trimToSASize(data, 3); string(got) != "tar" {
		t.Fatalf("size 3: got %q", got)
	}
}

// A meta dnode whose nblkptr overruns the slot made parseDnode return nil and
// openObjset dereference it later; it must be refused at open.
func TestOpenObjsetBadMetaDnode(t *testing.T) {
	buf := make([]byte, 4096)
	buf[objsetMetaDnodeOff+3] = 200 // dn_nblkptr far past the 512-byte slot
	bp := makeBlkptr(0, 4096, 4096, zcompressOff, dmotObjset, 0, 1)
	os, err := openObjset(bytes.NewReader(buf), 0, bp)
	if err == nil || os != nil {
		t.Fatalf("openObjset returned objset=%v, err=%v; want an error and no objset", os != nil, err)
	}
}

// failUberblockBackend fails WriteAt at the uberblock ring once armed.
type failUberblockBackend struct {
	*faultMemBackend
	armed bool
	fail  func(off int64) bool
}

func (b *failUberblockBackend) WriteAt(p []byte, off int64) (int, error) {
	if b.armed && b.fail(off) {
		return 0, errInjected
	}
	return b.faultMemBackend.WriteAt(p, off)
}

type injectedErr struct{}

func (injectedErr) Error() string { return "injected uberblock write failure" }

var errInjected = injectedErr{}

func TestCommitUberblockPropagatesWriteError(t *testing.T) {
	img := formatSnapImage(t)
	fb := &failUberblockBackend{faultMemBackend: &faultMemBackend{data: img}}
	fsys, err := OpenFromDeviceDataset(fb, -1, "")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	fs := fsys.(*zfsFS)
	// Uberblock slots live in the first label area (offset < 128 KiB) and the
	// last two labels; data blocks sit past the leading labels.
	fb.fail = func(off int64) bool {
		return off >= fs.labelOffset+uberblockRegionOffset &&
			off < fs.labelOffset+vdevLabelSize &&
			off%uberblockSlotSize == 0
	}
	fb.armed = true
	err = fs.WriteFile("/g", []byte("x"), 0o644)
	if err == nil || !strings.Contains(err.Error(), "uberblock") {
		t.Fatalf("WriteFile with failing uberblock write = %v; want an uberblock error", err)
	}
}

func TestTrimToSASizeBoundaries(t *testing.T) {
	data := []byte("abc")
	if got := trimToSASize(data, uint64(len(data))); string(got) != "abc" {
		t.Fatalf("size==len: %q", got)
	}
	if got := trimToSASize(data, 0); len(got) != 0 {
		t.Fatalf("size 0: %q", got)
	}
}

func TestLz4DecompressHostileCompSize(t *testing.T) {
	for _, n := range []uint32{0xFFFFFFFF, 0x80000000, 5} {
		src := []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n), 1, 2, 3, 4}
		if _, err := lz4Decompress(src, 4096); err == nil {
			t.Fatalf("compSize %#x over a %d-byte buffer: want an error", n, len(src)-4)
		}
	}
	// compSize == remaining bytes is within bounds (decoder may still refuse the payload).
	src := []byte{0, 0, 0, 4, 1, 2, 3, 4}
	if _, err := lz4Decompress(src, 4096); err != nil && strings.Contains(err.Error(), "exceeds buffer") {
		t.Fatalf("exact-fit compSize refused as oversized: %v", err)
	}
}

func TestNVPairStringHostileLength(t *testing.T) {
	for _, n := range []byte{0xFF, 0x80, 5} {
		p := &parsedNVPair{name: "x", typ: nvDataTypeString, data: []byte{n, 0, 0, 0, 'a', 'b', 'c', 'd'}}
		p.data[0], p.data[3] = 0, n // big-endian length n in the last byte
		if n == 0xFF || n == 0x80 {
			p.data = []byte{n, 0, 0, 0, 'a', 'b', 'c', 'd'} // length >= 2^31
		}
		if _, err := p.stringValue(); err == nil {
			t.Fatalf("length prefix %v over 4 data bytes: want an error", p.data[:4])
		}
	}
	ok := &parsedNVPair{name: "x", typ: nvDataTypeString, data: []byte{0, 0, 0, 4, 'a', 'b', 'c', 'd'}}
	if s, err := ok.stringValue(); err != nil || s != "abcd" {
		t.Fatalf("exact fit: %q, %v", s, err)
	}
}

func TestCommitUberblockSyncAndSecondLabelErrors(t *testing.T) {
	img := formatSnapImage(t)
	// Second label's uberblock write fails.
	fb := &failUberblockBackend{faultMemBackend: &faultMemBackend{data: img}}
	fsys, err := OpenFromDeviceDataset(fb, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	fs := fsys.(*zfsFS)
	fb.fail = func(off int64) bool {
		return off >= fs.labelOffset+vdevLabelSize+uberblockRegionOffset &&
			off < fs.labelOffset+2*vdevLabelSize && off%uberblockSlotSize == 0
	}
	fb.armed = true
	if err := fs.WriteFile("/g", []byte("x"), 0o644); err == nil || !strings.Contains(err.Error(), "label 1") {
		t.Fatalf("label 1 failure = %v", err)
	}
	// Sync failure before the uberblock.
	sb := &syncFailBackend{faultMemBackend: &faultMemBackend{data: formatSnapImage(t)}}
	fsys2, err := OpenFromDeviceDataset(sb, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	sb.armed = true
	if err := fsys2.(*zfsFS).WriteFile("/g", []byte("x"), 0o644); err == nil || !strings.Contains(err.Error(), "sync") {
		t.Fatalf("sync failure = %v", err)
	}
}

type syncFailBackend struct {
	*faultMemBackend
	armed bool
}

func (b *syncFailBackend) Sync() error {
	if b.armed {
		return errInjected
	}
	return nil
}
